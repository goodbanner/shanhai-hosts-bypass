/*
 * shanhai-hosts-bypass — Zygisk module
 *
 * Per-app DNS bypass for xiezhi's global /system/etc/hosts pollution.
 *
 * xiezhi pollutes /system/etc/hosts globally; netd resolves every app's
 * getaddrinfo() via /dev/socket/dnsproxyd, so unmounting hosts inside the
 * app's mount namespace does not help. Android's netd eBPF blocks UDP 53
 * from untrusted_app uids, so the app process cannot query DNS directly.
 * This module hooks libc's android_getaddrinfofornetcontext() (the single
 * convergence point used by getaddrinfo(), android_getaddrinfofornet() and
 * Java InetAddress) in allow-listed apps and asks a root companion to do a
 * raw UDP DNS query, returning the real A records.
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

/* DNS servers tried in order (root companion has network access). */
static const char *DNS_SERVERS[] = {
    "223.5.5.5", "8.8.8.8", "114.114.114.114"
};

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
        int64_t deadline = now_ms() + 900;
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
/* response = u32 BE seq + u32 BE count + count * 4-byte IPv4 (network)  */
/* ------------------------------------------------------------------ */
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
        uint32_t ips[16];
        int cnt = (off > 0) ? query_udp_dns(host, ips, 16) : -1;
        uint8_t resp[8 + 16 * 4];
        memcpy(resp, &seq_be, 4);
        uint32_t be_cnt = htonl(cnt > 0 ? (uint32_t)cnt : 0u);
        memcpy(resp + 4, &be_cnt, 4);
        if (cnt > 0) memcpy(resp + 8, ips, (size_t)cnt * 4);
        size_t total = 8 + (cnt > 0 ? (size_t)cnt * 4 : 0);
        if (!write_all_blocking(fd, resp, total)) break;
    }
    close(fd);
}
REGISTER_ZYGISK_COMPANION(companion_handler)

/* ------------------------------------------------------------------ */
/* DNS hook (runs inside allow-listed app)                              */
/*                                                                      */
/* getaddrinfo(), android_getaddrinfofornet() and Java InetAddress all  */
/* funnel through android_getaddrinfofornetcontext(). ABI confirmed by  */
/* disassembling libc.so: the wrapper does mov x4,x3 and the real       */
/* implementation stores *res through [x4]. res is the FIFTH argument.  */
/* ------------------------------------------------------------------ */
using getaddrc_t = int (*)(const char *, const char *,
                           const struct addrinfo *, const void *,
                           struct addrinfo **);
static getaddrc_t orig_gai = nullptr;
static void *g_hook_stub = nullptr;
static std::atomic<int> g_companion_fd{-1};
static std::mutex g_gai_mutex;
static std::atomic<uint32_t> g_ipc_seq{1};
static thread_local bool t_in_hook = false;
static std::atomic<uint64_t> g_hook_hits{0};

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
        if (!endp || *endp != '\0' || v < 0 || v > 65535) return nullptr;
        port = (int)v;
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

static void disable_companion_locked() {
    int fd = g_companion_fd.exchange(-1);
    if (fd >= 0) close(fd);
}

static int ipc_query(const char *host, uint32_t *out, int max) {
    std::lock_guard<std::mutex> lock(g_gai_mutex);
    int fd = g_companion_fd.load();
    if (fd < 0) return -1;
    size_t hl = strlen(host);
    if (hl == 0 || hl >= 256) return -1;
    uint32_t seq = g_ipc_seq.fetch_add(1);
    uint8_t req[4 + 256];
    uint32_t be_seq = htonl(seq);
    memcpy(req, &be_seq, 4);
    memcpy(req + 4, host, hl + 1);
    int64_t deadline = now_ms() + 3500;
    if (write_all_deadline(fd, req, 4 + hl + 1, deadline) != 0) {
        LOGE("IPC write failed host=%s fd=%d errno=%d", host, fd, errno);
        disable_companion_locked();
        return -1;
    }
    for (;;) {
        uint8_t hdr[8];
        size_t got = 0;
        int r = read_exact_deadline(fd, hdr, sizeof(hdr), deadline, &got);
        if (r != 0) {
            LOGE("IPC read failed host=%s fd=%d r=%d got=%zu errno=%d",
                 host, fd, r, got, errno);
            if (r < 0 || got > 0) disable_companion_locked();
            return -1;
        }
        uint32_t rseq_be, rcnt_be;
        memcpy(&rseq_be, hdr, 4);
        memcpy(&rcnt_be, hdr + 4, 4);
        uint32_t rseq = ntohl(rseq_be);
        uint32_t rcnt = ntohl(rcnt_be);
        if (rcnt > 16) {
            /* Stream is desynchronised or corrupt: force a reconnect. */
            disable_companion_locked();
            return -1;
        }
        uint8_t body[16 * 4];
        if (rcnt > 0) {
            size_t bgot = 0;
            r = read_exact_deadline(fd, body, (size_t)rcnt * 4, deadline, &bgot);
            if (r != 0) {
                /* Header was consumed, so an unfinished body can never be
                   skipped safely; drop the connection to resynchronise. */
                disable_companion_locked();
                return -1;
            }
        }
        if (rseq != seq) continue;         /* stale response from a timeout */
        if (rcnt == 0) return -1;
        int c = (int)rcnt;
        if (c > max) c = max;
        memcpy(out, body, (size_t)c * 4);
        return c;
    }
}

/* Call through to the original resolver. */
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
        if (!endp || *endp != '\0' || v < 0 || v > 65535) return true;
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
    if (g_companion_fd.load() < 0)
        return call_orig(node, service, hints, netctx, res);

    uint32_t ips[16];
    int cnt = ipc_query(node, ips, 16);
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
    LOGI("BYPASS host=%s -> %s (count=%d)", node, ipstr, cnt);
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

        int fd = api_->connectCompanion();
        if (fd < 0) { LOGE("connectCompanion failed errno=%d", errno); return; }
        bool exempt = api_->exemptFd(fd);
        LOGI("connectCompanion fd=%d exemptFd=%d", fd, exempt ? 1 : 0);

        /* Zygisk Next >=1.3.4 tracks the fd returned by connectCompanion()
           and closes it before fork (the Wiki "FD leaking" page confirms
           it), even when exemptFd() returns false. Whatever we do, `fd`
           will be gone (or reused) in the child. dup() produces a NEW fd
           that ZN does not track, which survives specialize. Verify it is
           really a socket before trusting it: previously fd was reused as
           an eventfd and fcntl(F_GETFD) still succeeded. */
        int dup_fd = dup(fd);
        if (dup_fd < 0) {
            LOGE("dup companion fd failed errno=%d", errno);
            return;
        }
        socklen_t sl = sizeof(int);
        int socktype = 0;
        if (getsockopt(dup_fd, SOL_SOCKET, SO_TYPE, &socktype, &sl) != 0 ||
            (socktype != SOCK_STREAM && socktype != SOCK_DGRAM)) {
            LOGE("dup fd=%d is not a socket (socktype=%d errno=%d)",
                 dup_fd, socktype, errno);
            close(dup_fd);
            return;
        }
        LOGI("companion dup fd=%d socket type=%d", dup_fd, socktype);
        g_companion_fd.store(dup_fd);
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs *) override {
        int cfd = g_companion_fd.load();
        if (!allow_ || cfd < 0) return;
        /* fcntl(F_GETFD) alone is not enough: a closed socket fd can be
           reused by an eventfd and still pass. Check SO_TYPE again. */
        socklen_t sl = sizeof(int);
        int socktype = 0;
        if (getsockopt(cfd, SOL_SOCKET, SO_TYPE, &socktype, &sl) != 0 ||
            (socktype != SOCK_STREAM && socktype != SOCK_DGRAM)) {
            LOGE("companion fd=%d not a socket after specialize (type=%d errno=%d)",
                 cfd, socktype, errno);
            g_companion_fd.store(-1);
            return;
        }
        LOGI("companion fd=%d alive after specialize socktype=%d", cfd, socktype);
        int rc = shadowhook_init(SHADOWHOOK_MODE_SHARED, false);
        if (rc != 0) {
            LOGE("shadowhook_init failed rc=%d errno=%d", rc, shadowhook_get_errno());
            return;
        }
        g_hook_stub = shadowhook_hook_sym_name(
            "libc.so", "android_getaddrinfofornetcontext",
            (void *)my_getaddrinfo_fc, (void **)&orig_gai);
        if (g_hook_stub && orig_gai)
            LOGI("android_getaddrinfofornetcontext hooked orig=%p", (void *)orig_gai);
        else LOGE("hook fornetcontext failed errno=%d: %s",
                  shadowhook_get_errno(), shadowhook_to_errmsg(shadowhook_get_errno()));
        /* IMPORTANT: do NOT call setOption(DLCLOSE_MODULE_LIBRARY) */
    }

private:
    zygisk::Api *api_ = nullptr;
    JNIEnv *env_ = nullptr;
    bool allow_ = false;
};

REGISTER_ZYGISK_MODULE(BypassModule)
