/*
 * shanhai-hosts-bypass — Zygisk module (v9)
 *
 * Per-app DNS bypass for xiezhi's global /system/etc/hosts pollution.
 *
 * xiezhi bind-mounts a polluted /system/etc/hosts globally. netd resolves
 * every app's getaddrinfo() through /dev/socket/dnsproxyd, so unmounting
 * hosts inside an app's mount namespace does not help. Android's eBPF blocks
 * UDP 53 from untrusted_app uids, so the app process cannot query DNS itself.
 * This module hooks libc's android_getaddrinfofornetcontext() — the single
 * convergence point of getaddrinfo(), android_getaddrinfofornet() and Java
 * InetAddress — inside allow-listed apps, and asks a root companion to do a
 * raw UDP DNS query, returning the real A records.
 *
 * v9 fixes (v5-v8 engineering bugs):
 *  F1: a failed IPC used to permanently set fd=-1 (app processes cannot call
 *      connectCompanion() again) -> all later queries silently fell back to
 *      the polluted original resolver.  FIXED: a small pool of companion
 *      connections; a broken one is retired and the next one is used.
 *  H1: IPC held one global mutex for up to 3.5s (ANR risk). FIXED: per-fd
 *      mutexes and a short absolute deadline.
 *  H2/H3: dup() the companion fd to survive ZN's auto-close, clear CLOEXEC.
 *  H4: pass the caller's netcontext through unchanged to the original.
 *  H5: named services (http/https) are supported via getservbyname().
 *  IPC: fixed-length response frames + seq matching -> no partial-frame
 *      desynchronisation / stale-response corruption.
 *
 * Build: GitHub Actions (NDK r26d, CMake). Never call
 *        setOption(DLCLOSE_MODULE_LIBRARY) — the hook proxy lives in this .so.
 */
#include <sys/types.h>   /* dev_t / ino_t required by zygisk.hpp */

#include "zygisk.hpp"
#include "shadowhook/include/shadowhook.h"

#include <android/log.h>

#include <cstring>
#include <cstdlib>
#include <cstdint>
#include <cctype>
#include <string>
#include <vector>
#include <mutex>
#include <atomic>
#include <fstream>

#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <strings.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <poll.h>
#include <chrono>

#define TAG "SHBypass"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)

/* ------------------------------------------------------------------ */
/* Allow list                                                          */
/* ------------------------------------------------------------------ */
static const char *ALLOW_LIST_PATH =
    "/data/adb/modules/shanhai_hosts_bypass/allow_apps.list";

static std::vector<std::string> load_allow_list() {
    std::vector<std::string> out;
    std::ifstream f(ALLOW_LIST_PATH);
    if (!f.is_open()) {
        /* Fallback: built-in list so the module works even if the file is
           missing. Edit allow_apps.list on the module to change this. */
        out.push_back("com.dshzrw.pop");
        return out;
    }
    std::string line;
    while (std::getline(f, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ' ||
                                 line.back() == '\t'))
            line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        out.push_back(line);
    }
    return out;
}

static bool is_allowed(const std::string &pkg) {
    if (pkg.empty()) return false;
    static const std::vector<std::string> list = load_allow_list();
    for (const auto &p : list) {
        if (p == pkg) return true;
        /* wildcard suffix: ".foo" matches any package ending in ".foo" */
        if (p.size() > 1 && p[0] == '.' &&
            pkg.size() >= p.size() &&
            pkg.compare(pkg.size() - p.size(), p.size(), p) == 0)
            return true;
    }
    return false;
}

/* ------------------------------------------------------------------ */
/* Raw UDP DNS query (root companion only — never called in app)        */
/* ------------------------------------------------------------------ */
static uint16_t dns_rand16() {
    return (uint16_t)arc4random();
}

static int build_dns_query(const char *host, uint8_t *buf, size_t cap,
                           size_t *len) {
    if (!host || cap < 18) return -1;
    uint8_t *p = buf;
    uint8_t *end = buf + cap - 6;          /* room for QTYPE/QCLASS */
    uint16_t id = dns_rand16();
    *p++ = (uint8_t)(id >> 8);
    *p++ = (uint8_t)(id & 0xff);
    *p++ = 0x01; *p++ = 0x00;              /* RD=1 */
    *p++ = 0x00; *p++ = 0x01;              /* QDCOUNT=1 */
    *p++ = 0; *p++ = 0;                    /* ANCOUNT=0 */
    *p++ = 0; *p++ = 0;                    /* NSCOUNT=0 */
    *p++ = 0; *p++ = 0;                    /* ARCOUNT=0 */
    const char *s = host;
    while (*s) {
        const char *dot = strchr(s, '.');
        size_t l = dot ? (size_t)(dot - s) : strlen(s);
        if (l == 0 || l > 63 || (size_t)(end - p) < l + 1) return -1;
        *p++ = (uint8_t)l;
        memcpy(p, s, l);
        p += l;
        s = dot ? dot + 1 : s + l;
    }
    *p++ = 0;                              /* root label */
    *p++ = 0x00; *p++ = 0x01;              /* QTYPE=A */
    *p++ = 0x00; *p++ = 0x01;              /* QCLASS=IN */
    *len = (size_t)(p - buf);
    return 0;
}

/* Decode a DNS name, following compression pointers. Returns false on a
   malformed name. *next is the position right after the name in the
   original byte stream (after the first pointer, if any). */
static bool decode_name(const uint8_t *msg, size_t msglen,
                        const uint8_t *p, const uint8_t *end,
                        char *out, size_t outcap, const uint8_t **next) {
    if (!p || p < msg || p >= end || outcap == 0) return false;
    size_t outlen = 0;
    const uint8_t *cur = p;
    const uint8_t *after = nullptr;
    int jumps = 0;
    for (;;) {
        if (cur < msg || cur >= end) return false;
        uint8_t l = *cur;
        if ((l & 0xc0) == 0xc0) {
            if (cur + 1 >= end) return false;
            if (!after) after = cur + 2;
            size_t off = ((size_t)(l & 0x3f) << 8) | cur[1];
            if (off >= msglen) return false;
            cur = msg + off;
            if (++jumps > 32) return false;
            continue;
        }
        if (l & 0xc0) return false;        /* reserved label type */
        cur++;
        if (l == 0) break;
        if (cur + l > end) return false;
        if (outlen) {
            if (outlen + 1 >= outcap) return false;
            out[outlen++] = '.';
        }
        if (outlen + l >= outcap) return false;
        for (size_t i = 0; i < l; i++) {
            uint8_t c = cur[i];
            if (c == 0 || c == '.') return false;
            out[outlen++] = (char)c;
        }
        cur += l;
    }
    out[outlen] = '\0';
    if (next) *next = after ? after : cur;
    return true;
}

static bool valid_answer_ip(uint32_t net_ip) {
    const uint8_t *b = (const uint8_t *)&net_ip;
    if (b[0] == 0 || b[0] == 127 || b[0] >= 224) return false;
    return true;
}

/* Parse a response to the exact query we sent. The transaction ID and
   question must match, so stray/spoofed datagrams are ignored. A records
   from the answer section are accepted (covers CNAME chains); the caller
   verifies that at least one usable address remains. */
static int parse_dns_response(const uint8_t *query, size_t qlen,
                              const uint8_t *buf, size_t len,
                              const char *host,
                              std::vector<uint32_t> &ips) {
    if (len < 12 || qlen < 12) return -1;
    if (memcmp(buf, query, 2) != 0) return -1;      /* txid */
    uint16_t flags = (uint16_t)((buf[2] << 8) | buf[3]);
    if (!(flags & 0x8000)) return -1;               /* QR must be 1 */
    if (flags & 0x0200) return -1;                  /* TC: truncated */
    if ((flags & 0x000f) != 0) return -1;           /* rcode NOERROR */
    uint16_t qd = (uint16_t)((buf[4] << 8) | buf[5]);
    uint16_t an = (uint16_t)((buf[6] << 8) | buf[7]);
    if (qd != 1 || an == 0 || an > 64) return -1;

    const uint8_t *end = buf + len;
    const uint8_t *p = buf + 12;
    char name[256];
    const uint8_t *next = nullptr;
    if (!decode_name(buf, len, p, end, name, sizeof(name), &next)) return -1;
    p = next;
    if (p + 4 > end) return -1;
    size_t hlen = strlen(host);
    while (hlen > 0 && host[hlen - 1] == '.') hlen--;
    if (strlen(name) != hlen || strncasecmp(name, host, hlen) != 0) return -1;
    uint16_t qtype = (uint16_t)((p[0] << 8) | p[1]);
    uint16_t qclass = (uint16_t)((p[2] << 8) | p[3]);
    if (qtype != 1 || qclass != 1) return -1;
    p += 4;

    for (int i = 0; i < an; i++) {
        if (!decode_name(buf, len, p, end, name, sizeof(name), &next)) return -1;
        p = next;
        if (p + 10 > end) return -1;
        uint16_t type = (uint16_t)((p[0] << 8) | p[1]);
        uint16_t cls = (uint16_t)((p[2] << 8) | p[3]);
        uint16_t rdlen = (uint16_t)((p[8] << 8) | p[9]);
        p += 10;
        if (p + rdlen > end) return -1;
        if (type == 1 && cls == 1 && rdlen == 4) {
            uint32_t ip;
            memcpy(&ip, p, 4);             /* network byte order */
            if (valid_answer_ip(ip)) ips.push_back(ip);
        }
        p += rdlen;
    }
    return ips.empty() ? -1 : 0;
}

/* DNS servers tried in order (root companion has network access).
   Shorter per-server timeout keeps the app-facing IPC latency bounded. */
static const char *DNS_SERVERS[] = {
    "223.5.5.5", "114.114.114.114", "8.8.8.8"
};
static const int64_t DNS_SERVER_TIMEOUT_MS = 700;

static int64_t now_ms() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(
        steady_clock::now().time_since_epoch()).count();
}

static int query_udp_dns(const char *host, uint32_t *out, int max) {
    uint8_t query[512], resp[4096];
    size_t qlen = 0;
    if (build_dns_query(host, query, sizeof(query), &qlen) != 0) return -1;

    for (const char *dns : DNS_SERVERS) {
        int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (fd < 0) continue;
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(53);
        if (inet_pton(AF_INET, dns, &addr.sin_addr) != 1) { close(fd); continue; }
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            close(fd);
            continue;
        }
        int64_t deadline = now_ms() + DNS_SERVER_TIMEOUT_MS;
        if (send(fd, query, qlen, MSG_NOSIGNAL) != (ssize_t)qlen) {
            close(fd);
            continue;
        }
        for (;;) {
            int64_t rem = deadline - now_ms();
            if (rem <= 0) break;
            struct pollfd pfd;
            pfd.fd = fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            int pr = poll(&pfd, 1, (int)rem);
            if (pr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (pr == 0) break;
            ssize_t n = recv(fd, resp, sizeof(resp), 0);
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            std::vector<uint32_t> ips;
            if (parse_dns_response(query, qlen, resp, (size_t)n, host, ips) == 0) {
                int c = 0;
                for (uint32_t ip : ips) {
                    if (c >= max) break;
                    out[c++] = ip;
                }
                close(fd);
                return c;
            }
            /* wrong txid/question or unusable answer: keep waiting until
               the deadline for the real reply */
        }
        close(fd);
    }
    return -1;
}

/* ------------------------------------------------------------------ */
/* Root companion IPC                                                   */
/* request  = u32 BE seq + hostname NUL                                 */
/* response = FIXED 8 + 16*4 bytes: u32 BE seq + u32 BE count +         */
/*            16 * 4-byte IPv4 (network order, unused entries zero).    */
/* Fixed-length frames + seq matching make partial/stale frames safe.   */
/* ------------------------------------------------------------------ */
static constexpr size_t MAX_IPS_PER_QUERY = 16;
static constexpr size_t RESP_FRAME_LEN = 8 + MAX_IPS_PER_QUERY * 4;

static bool read_exact_blocking(int fd, void *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t r = read(fd, (uint8_t *)buf + off, len - off);
        if (r > 0) { off += (size_t)r; continue; }
        if (r == 0) return false;
        if (errno == EINTR) continue;
        return false;
    }
    return true;
}

static bool write_all_blocking(int fd, const void *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t w = send(fd, (const uint8_t *)buf + off, len - off, MSG_NOSIGNAL);
        if (w > 0) { off += (size_t)w; continue; }
        if (w < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

static void companion_handler(int fd) {
    LOGI("companion handler started fd=%d", fd);
    for (;;) {
        uint8_t hdr[4];
        if (!read_exact_blocking(fd, hdr, sizeof(hdr))) break;
        uint32_t seq_be;
        memcpy(&seq_be, hdr, 4);
        char host[256];
        size_t off = 0;
        bool complete = false;
        while (off < sizeof(host) - 1) {
            ssize_t n = read(fd, host + off, 1);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            if (host[off] == '\0') { complete = true; break; }
            off++;
        }
        if (!complete) break;
        host[off] = '\0';
        uint32_t ips[MAX_IPS_PER_QUERY];
        int cnt = (off > 0) ? query_udp_dns(host, ips, (int)MAX_IPS_PER_QUERY) : -1;
        uint8_t resp[RESP_FRAME_LEN];
        memset(resp, 0, sizeof(resp));
        memcpy(resp, &seq_be, 4);                       /* echo seq (BE) */
        uint32_t be_cnt = htonl(cnt > 0 ? (uint32_t)cnt : 0u);
        memcpy(resp + 4, &be_cnt, 4);
        if (cnt > 0) memcpy(resp + 8, ips, (size_t)cnt * 4);
        if (!write_all_blocking(fd, resp, sizeof(resp))) break;
    }
    close(fd);
}
REGISTER_ZYGISK_COMPANION(companion_handler)

/* ------------------------------------------------------------------ */
/* DNS hook (runs inside allow-listed app)                              */
/*                                                                      */
/* getaddrinfo(), android_getaddrinfofornet() and Java InetAddress all  */
/* funnel through android_getaddrinfofornetcontext(). ABI confirmed by  */
/* disassembling libc.so: res is the FIFTH argument (x4).                */
/* ------------------------------------------------------------------ */
using getaddrc_t = int (*)(const char *, const char *,
                           const struct addrinfo *, const void *,
                           struct addrinfo **);
static getaddrc_t orig_gai = nullptr;
static void *g_hook_stub = nullptr;

/* Pool of companion connections. Only fds [0, g_fd_count) are valid. */
static constexpr int MAX_COMPANION_FDS = 3;
static std::atomic<int> g_companion_fds[MAX_COMPANION_FDS];
static std::mutex g_fd_mutex[MAX_COMPANION_FDS];
static std::atomic<int> g_fd_count{0};
static std::atomic<uint32_t> g_ipc_seq{1};
static std::atomic<uint64_t> g_hook_hits{0};
static std::atomic<uint64_t> g_bypass_ok{0};
static std::atomic<uint64_t> g_ipc_fail{0};
static thread_local bool t_in_hook = false;

static void retire_fd(int idx) {
    int fd = g_companion_fds[idx].exchange(-1);
    if (fd >= 0) {
        LOGE("retire companion fd slot=%d fd=%d", idx, fd);
        close(fd);
    }
}

/* bionic's freeaddrinfo() frees ai_canonname separately and frees the
   addrinfo object itself, but does NOT free ai_addr separately. Our
   addrinfo and its sockaddr_in are therefore one allocation, while
   ai_canonname is its own allocation. */
static void free_ai(struct addrinfo *ai) {
    while (ai) {
        struct addrinfo *next = ai->ai_next;
        free(ai->ai_canonname);
        free(ai);
        ai = next;
    }
}

static int socktype_variant(int socktype, int idx) {
    if (socktype != 0) return idx == 0 ? socktype : -1;
    if (idx == 0) return SOCK_STREAM;
    if (idx == 1) return SOCK_DGRAM;
    return -1;
}

static int proto_for_socktype(int socktype) {
    if (socktype == SOCK_STREAM) return IPPROTO_TCP;
    if (socktype == SOCK_DGRAM) return IPPROTO_UDP;
    return 0;
}

static struct addrinfo *build_ai(const uint32_t *ips, int cnt,
                                 const struct addrinfo *hints,
                                 const char *host, const char *service) {
    struct addrinfo *head = nullptr, *cur = nullptr;
    int port = 0;
    if (service && *service) {
        char *endp = nullptr;
        long v = strtol(service, &endp, 10);
        if (endp && *endp == '\0' && v >= 0 && v <= 65535) {
            port = (int)v;
        } else {
            struct servent *se = getservbyname(service, "tcp");
            if (!se) return nullptr;            /* let caller fall back */
            port = ntohs((uint16_t)se->s_port);
        }
    }
    bool want_canon = hints && (hints->ai_flags & AI_CANONNAME);
    int hint_socktype = hints ? hints->ai_socktype : 0;
    int hint_protocol = hints ? hints->ai_protocol : 0;
    bool first = true;

    for (int i = 0; i < cnt; i++) {
        for (int v = 0; v < 2; v++) {
            int st = socktype_variant(hint_socktype, v);
            if (st < 0) break;
            int proto = hint_protocol ? hint_protocol : proto_for_socktype(st);
            if (hint_protocol && proto_for_socktype(st) != hint_protocol)
                continue;
            size_t total = sizeof(struct addrinfo) + sizeof(struct sockaddr_in);
            uint8_t *block = (uint8_t *)calloc(1, total);
            if (!block) { free_ai(head); return nullptr; }
            struct addrinfo *ai = (struct addrinfo *)block;
            struct sockaddr_in *sa =
                (struct sockaddr_in *)(block + sizeof(struct addrinfo));
            sa->sin_family = AF_INET;
            sa->sin_port = htons((uint16_t)port);
            sa->sin_addr.s_addr = ips[i];
            ai->ai_family = AF_INET;
            ai->ai_socktype = st;
            ai->ai_protocol = proto;
            ai->ai_addrlen = sizeof(struct sockaddr_in);
            ai->ai_addr = (struct sockaddr *)sa;
            if (want_canon && first) {
                ai->ai_canonname = strdup(host);
                if (!ai->ai_canonname) {
                    free(block);
                    free_ai(head);
                    return nullptr;
                }
            }
            first = false;
            if (!head) head = ai; else cur->ai_next = ai;
            cur = ai;
        }
    }
    return head;
}

/* Read/write with an absolute deadline. read_exact_deadline returns 0 on
   success, 1 on timeout (with *got < len), -1 on error/EOF. */
static int wait_fd(int fd, short events, int64_t deadline) {
    for (;;) {
        int64_t rem = deadline - now_ms();
        if (rem <= 0) return 0;
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = events;
        pfd.revents = 0;
        int r = poll(&pfd, 1, (int)rem);
        if (r > 0) return 1;
        if (r == 0) return 0;
        if (errno == EINTR) continue;
        return -1;
    }
}

static int read_exact_deadline(int fd, void *buf, size_t len,
                               int64_t deadline, size_t *got) {
    size_t off = 0;
    *got = 0;
    while (off < len) {
        int w = wait_fd(fd, POLLIN, deadline);
        if (w == 0) return 1;              /* timeout: *got tells how far */
        if (w < 0) return -1;
        ssize_t r = recv(fd, (uint8_t *)buf + off, len - off, 0);
        if (r > 0) { off += (size_t)r; *got = off; continue; }
        if (r == 0) return -1;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
        return -1;
    }
    return 0;
}

static int write_all_deadline(int fd, const void *buf, size_t len,
                              int64_t deadline) {
    size_t off = 0;
    while (off < len) {
        int w = wait_fd(fd, POLLOUT, deadline);
        if (w <= 0) return -1;
        ssize_t n = send(fd, (const uint8_t *)buf + off, len - off, MSG_NOSIGNAL);
        if (n > 0) { off += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        return -1;
    }
    return 0;
}

/* Bounded total so a hanging companion cannot stall an app thread.
   DNS_SERVER_TIMEOUT_MS * 3 servers = 2100ms, plus IPC slack. */
static const int64_t IPC_TIMEOUT_MS = 2500;

static int ipc_query(const char *host, uint32_t *out, int max) {
    size_t hl = strlen(host);
    if (hl == 0 || hl >= 256) return -1;
    int nfd = g_fd_count.load();
    for (int idx = 0; idx < nfd; idx++) {
        std::lock_guard<std::mutex> lock(g_fd_mutex[idx]);
        int fd = g_companion_fds[idx].load();
        if (fd < 0) continue;

        uint32_t seq = g_ipc_seq.fetch_add(1);
        uint8_t req[4 + 256];
        uint32_t be_seq = htonl(seq);
        memcpy(req, &be_seq, 4);
        memcpy(req + 4, host, hl + 1);

        int64_t deadline = now_ms() + IPC_TIMEOUT_MS;
        if (write_all_deadline(fd, req, 4 + hl + 1, deadline) != 0) {
            LOGE("IPC write failed host=%s fd=%d errno=%d", host, fd, errno);
            retire_fd(idx);
            continue;
        }
        for (;;) {
            uint8_t resp[RESP_FRAME_LEN];
            size_t got = 0;
            int r = read_exact_deadline(fd, resp, sizeof(resp), deadline, &got);
            if (r != 0) {
                LOGE("IPC read failed host=%s fd=%d r=%d got=%zu errno=%d",
                     host, fd, r, got, errno);
                /* EOF or a partial frame desynchronises the stream; retire
                   this one connection. A pure timeout (got==0) keeps it. */
                if (r < 0 || got > 0) retire_fd(idx);
                break;
            }
            uint32_t rseq_be, rcnt_be;
            memcpy(&rseq_be, resp, 4);
            memcpy(&rcnt_be, resp + 4, 4);
            uint32_t rseq = ntohl(rseq_be);
            uint32_t rcnt = ntohl(rcnt_be);
            if (rcnt > MAX_IPS_PER_QUERY) {
                retire_fd(idx);
                break;
            }
            if (rseq != seq) continue;         /* stale frame: skip */
            g_ipc_fail.fetch_add(1);
            if (rcnt == 0) return -1;          /* valid reply, no A record */
            int c = (rcnt > (uint32_t)max) ? max : (int)rcnt;
            memcpy(out, resp + 8, (size_t)c * 4);
            return c;
        }
    }
    g_ipc_fail.fetch_add(1);
    return -1;
}

/* Call through to the original resolver, passing the caller's netcontext
   unchanged (H4). */
static int call_orig(const char *node, const char *service,
                     const struct addrinfo *hints, const void *netctx,
                     struct addrinfo **res) {
    if (!orig_gai) return EAI_SYSTEM;
    if (t_in_hook) return orig_gai(node, service, hints, netctx, res);
    t_in_hook = true;
    int rc = orig_gai(node, service, hints, netctx, res);
    t_in_hook = false;
    return rc;
}

static bool is_numeric_host(const char *node) {
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, node, &a4) == 1) return true;
    if (inet_pton(AF_INET6, node, &a6) == 1) return true;
    return false;
}

static bool skip_for_bypass(const char *node, const char *service,
                            const struct addrinfo *hints) {
    if (!node || !*node) return true;
    if (is_numeric_host(node)) return true;
    if (hints) {
        if (hints->ai_family == AF_INET6) return true;
        if (hints->ai_family != AF_UNSPEC && hints->ai_family != AF_INET)
            return true;
        if (hints->ai_flags & AI_NUMERICHOST) return true;
    }
    if (service && *service) {
        char *endp = nullptr;
        long v = strtol(service, &endp, 10);
        if (!endp || *endp != '\0' || v < 0 || v > 65535) {
            /* named service: only bypass if resolvable */
            if (!getservbyname(service, "tcp")) return true;
        }
    }
    size_t nl = strlen(node);
    if (nl >= 256 || nl == 0) return true;
    if (strcasecmp(node, "localhost") == 0) return true;
    if (nl >= 6 && strcasecmp(node + nl - 6, ".local") == 0) return true;
    /* single-label names may be resolved via local/hosts machinery */
    if (strchr(node, '.') == nullptr) return true;
    return false;
}

static int my_getaddrinfo_fc(const char *node, const char *service,
                             const struct addrinfo *hints,
                             const void *netctx, struct addrinfo **res) {
    SHADOWHOOK_STACK_SCOPE();
    uint64_t n = ++g_hook_hits;
    if (n <= 5 || n % 200 == 0)
        LOGI("HOOK hit #%llu node=%s", (unsigned long long)n,
             node ? node : "(null)");

    if (!orig_gai) return EAI_SYSTEM;
    if (!res) return call_orig(node, service, hints, netctx, res);
    if (t_in_hook) return orig_gai(node, service, hints, netctx, res);
    if (skip_for_bypass(node, service, hints))
        return call_orig(node, service, hints, netctx, res);
    if (g_fd_count.load() <= 0)
        return call_orig(node, service, hints, netctx, res);

    uint32_t ips[MAX_IPS_PER_QUERY];
    int cnt = ipc_query(node, ips, (int)MAX_IPS_PER_QUERY);
    if (cnt <= 0)
        return call_orig(node, service, hints, netctx, res);

    struct addrinfo *ai = build_ai(ips, cnt, hints, node, service);
    if (!ai)
        return call_orig(node, service, hints, netctx, res);

    char ipstr[256] = {0};
    size_t off = 0;
    for (int i = 0; i < cnt && off < sizeof(ipstr) - 24; i++) {
        char abuf[INET_ADDRSTRLEN] = {0};
        struct in_addr in;
        in.s_addr = ips[i];
        const char *s = inet_ntop(AF_INET, &in, abuf, sizeof(abuf));
        if (!s) continue;
        size_t l = strlen(s);
        if (off + l + 1 >= sizeof(ipstr)) break;
        memcpy(ipstr + off, s, l);
        off += l;
        if (i < cnt - 1) ipstr[off++] = ',';
        ipstr[off] = 0;
    }
    uint64_t ok = ++g_bypass_ok;
    LOGI("BYPASS #%llu host=%s -> %s (count=%d)", (unsigned long long)ok,
         node, ipstr, cnt);
    *res = ai;
    return 0;
}

/* ------------------------------------------------------------------ */
/* Zygisk module                                                       */
/* ------------------------------------------------------------------ */
class BypassModule : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        api_ = api;
        env_ = env;
        for (int i = 0; i < MAX_COMPANION_FDS; i++)
            g_companion_fds[i].store(-1);
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        std::string pkg;
        if (args->app_data_dir) {
            const char *dir = env_->GetStringUTFChars(args->app_data_dir, nullptr);
            if (dir) {
                std::string s(dir);
                size_t p = s.rfind('/');
                if (p != std::string::npos) pkg = s.substr(p + 1);
                env_->ReleaseStringUTFChars(args->app_data_dir, dir);
            }
        }
        if (pkg.empty() && args->nice_name) {
            const char *nn = env_->GetStringUTFChars(args->nice_name, nullptr);
            if (nn) { pkg = nn; env_->ReleaseStringUTFChars(args->nice_name, nn); }
        }
        allow_ = is_allowed(pkg);
        if (!allow_) return;
        LOGI("allow app=%s", pkg.c_str());

        /* Zygisk Next >=1.3.4 tracks and closes the exact fd returned by
           connectCompanion() before specialize. Proven pattern
           (Zygisk-Assistant commit 414c69c): dup() an untracked copy, close
           the original immediately to satisfy the leak checker, then exempt
           the copy so it survives fork. */
        int made = 0;
        for (int i = 0; i < MAX_COMPANION_FDS; i++) {
            int raw = api_->connectCompanion();
            if (raw < 0) {
                LOGE("connectCompanion #%d failed errno=%d", i, errno);
                break;
            }
            int d = dup(raw);
            int dup_errno = errno;
            close(raw);                 /* satisfy ZN 1.3.4+ leak checker */
            if (d < 0) {
                LOGE("dup companion fd failed errno=%d", dup_errno);
                break;
            }
            /* dup() does not inherit FD_CLOEXEC; clear it defensively. */
            int fl = fcntl(d, F_GETFD, 0);
            if (fl >= 0) fcntl(d, F_SETFD, fl & ~FD_CLOEXEC);

            if (!api_->exemptFd(d))
                LOGE("exemptFd(%d) returned false", d);

            socklen_t sl = sizeof(int);
            int socktype = 0;
            if (getsockopt(d, SOL_SOCKET, SO_TYPE, &socktype, &sl) != 0 ||
                (socktype != SOCK_STREAM && socktype != SOCK_DGRAM)) {
                LOGE("dup fd=%d not a socket (type=%d errno=%d)", d, socktype, errno);
                close(d);
                break;
            }
            g_companion_fds[i].store(d);
            made++;
        }
        g_fd_count.store(made);
        LOGI("companion fd pool ready count=%d app=%s", made, pkg.c_str());
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs *) override {
        if (!allow_ || g_fd_count.load() <= 0) {
            LOGE("skip hook: allow=%d fdcount=%d", allow_ ? 1 : 0,
                 g_fd_count.load());
            return;
        }
        /* Verify at least one pooled fd is still open after fork.
           NOTE: do NOT use getsockopt(SO_TYPE) here. The inherited companion
           socket is labelled u:r:zygote:s0, and untrusted_app is denied
           { getopt } by SELinux (avc permissive=0), so getsockopt() returns
           EACCES even when the fd is a perfectly live companion socket.
           fcntl(F_GETFD) only tests whether the descriptor is open and is not
           subject to that per-socket permission. */
        int alive = 0;
        for (int i = 0; i < g_fd_count.load(); i++) {
            int fd = g_companion_fds[i].load();
            if (fd < 0) continue;
            if (fcntl(fd, F_GETFD) < 0) {
                LOGE("companion fd slot=%d fd=%d closed after specialize errno=%d",
                     i, fd, errno);
                g_companion_fds[i].store(-1);
            } else {
                alive++;
            }
        }
        if (alive <= 0) {
            LOGE("no live companion fd after specialize, skip hook");
            return;
        }
        LOGI("companion fd alive count=%d after specialize", alive);

        int rc = shadowhook_init(SHADOWHOOK_MODE_SHARED, false);
        if (rc != 0) {
            LOGE("shadowhook_init failed rc=%d errno=%d", rc, shadowhook_get_errno());
            return;
        }
        g_hook_stub = shadowhook_hook_sym_name(
            "libc.so", "android_getaddrinfofornetcontext",
            (void *)my_getaddrinfo_fc, (void **)&orig_gai);
        if (g_hook_stub && orig_gai) {
            LOGI("HOOK_READY android_getaddrinfofornetcontext orig=%p fdalive=%d",
                 (void *)orig_gai, alive);
        } else {
            LOGE("hook fornetcontext failed errno=%d: %s",
                 shadowhook_get_errno(), shadowhook_to_errmsg(shadowhook_get_errno()));
        }
        /* IMPORTANT: do NOT call setOption(DLCLOSE_MODULE_LIBRARY) */
    }

private:
    zygisk::Api *api_ = nullptr;
    JNIEnv *env_ = nullptr;
    bool allow_ = false;
};

REGISTER_ZYGISK_MODULE(BypassModule)
