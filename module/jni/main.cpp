/*
 * shanhai-hosts-bypass — Zygisk module (v13)
 *
 * Per-app DNS bypass for xiezhi's global /system/etc/hosts pollution.
 *
 * v13 adds a Bionic TLS mntent scrub in preAppSpecialize (runs in zygote,
 * before fork) to clear stale mount records left by libc getmntent() in
 * the forking thread. Duck's native preload snapshots the parent TLS right
 * after fork and flags a "historical_partition_absent" (bit8) when a stale
 * record names a sensitive partition that is no longer mounted. Clearing
 * the TLS before fork makes the child inherit clean mount history.
 *
 * xiezhi bind-mounts a polluted /system/etc/hosts globally, and netd resolves
 * every app's getaddrinfo() through /dev/socket/dnsproxyd, so unmounting hosts
 * in an app's mount namespace does not help. Android's eBPF blocks UDP/TCP 53
 * from untrusted_app uids, so the app cannot query DNS directly. This module
 * hooks android_getaddrinfofornetcontext() — the convergence point of
 * getaddrinfo(), android_getaddrinfofornet() and Java InetAddress — inside
 * allow-listed apps, and asks a root DNS daemon (u:r:ksu:s0) for a raw UDP
 * DNS query, returning the real A records.
 *
 * v12 architecture (why it differs from v5–v11):
 *  - The Zygisk companion fd was labelled u:r:zygote:s0 and untrusted_app has
 *    NO read/write permission on zygote:unix_stream_socket → every IPC failed
 *    (v11's fcntl fix only hid the getopt check, not the actual send/recv).
 *  - v12 drops companion fds entirely. The hook creates its OWN AF_UNIX client
 *    socket, lazily, INSIDE THE APP PROCESS (post-specialize, so it carries the
 *    untrusted_app label), and connects to a root daemon's abstract-namespace
 *    socket labelled ksu. The existing, enabled rule
 *      allow untrusted_app_all ksu unix_stream_socket {connectto read write ...}
 *    permits this — no new global sepolicy, no effect on other apps.
 *  - The daemon uses SO_PEERCRED and only answers allow-listed UIDs; other apps
 *    connecting get count=0 and no bypass.
 *
 * Build: GitHub Actions (NDK r26d, CMake).
 *
 * Library lifetime: the module .so is mapped into zygote and inherited by every
 * app process. For allow-listed apps the hook proxy lives in this .so, so it
 * must stay loaded. For every other app (and system_server) we request
 * setOption(DLCLOSE_MODULE_LIBRARY) in postAppSpecialize so the framework
 * unmaps it after specialization — otherwise the module's anonymous r-xp
 * mapping stays visible in /proc/<pid>/maps of unrelated apps (Hunter flags
 * this as "suspicious execution procedure").
 */
#include <sys/types.h>   /* dev_t / ino_t required by zygisk.hpp */

#include "zygisk.hpp"
#include "shadowhook/include/shadowhook.h"
#include "ipc_protocol.h"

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
#include <mntent.h>       /* Bionic TLS mntent scrub (Duck bit8) */
#include <strings.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <poll.h>
#include <chrono>

#define TAG "SHBypass"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)

/* ------------------------------------------------------------------ */
/* Allow list (app side; mirrors the daemon's UID check)               */
/* ------------------------------------------------------------------ */
static const char *ALLOW_LIST_PATH =
    "/data/adb/modules/shanhai_hosts_bypass/allow_apps.list";

static std::vector<std::string> load_allow_list() {
    std::vector<std::string> out;
    std::ifstream f(ALLOW_LIST_PATH);
    if (!f.is_open()) {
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
        if (p.size() > 1 && p[0] == '.' &&
            pkg.size() >= p.size() &&
            pkg.compare(pkg.size() - p.size(), p.size(), p) == 0)
            return true;
    }
    return false;
}

/* ------------------------------------------------------------------ */
/* Bionic TLS mntent scrub (Duck bit8)                                  */
/*                                                                     */
/* Bionic's getmntent() writes into a per-thread buffer:                */
/*   mntent* getmntent(FILE* fp) {                                      */
/*     auto& tls = __get_bionic_tls();                                  */
/*     return getmntent_r(fp, &tls.mntent_buf,                          */
/*                        tls.mntent_strings, sizeof(tls.mntent_strings));*/
/*   }                                                                  */
/* The two fields are adjacent in bionic_tls:                           */
/*   mntent mntent_buf;  char mntent_strings[BUFSIZ];                   */
/* so the returned pointer IS &tls.mntent_buf and the strings buffer    */
/* is entry + sizeof(struct mntent). On 64-bit Bionic:                   */
/*   sizeof(struct mntent) = 0x28 (4 ptrs + 2 ints), BUFSIZ = 0x400.    */
/*                                                                     */
/* Duck's native preload clones a child that snapshots the parent TLS   */
/* right after fork and flags bit8 when a stale getmntent record names  */
/* a sensitive partition (/system/...) that is no longer mounted.       */
/* Running this in zygote->preAppSpecialize (before fork) leaves the    */
/* forking thread's TLS clean, so the child inherits no history.        */
/*                                                                     */
/* We obtain the TLS address by calling the real getmntent() once on    */
/* /proc/self/mounts (always non-empty), then zero the whole region.    */
/* No hardcoded TLS slot/offset and no dependency on ZN internals.      */
/* ------------------------------------------------------------------ */
static void scrub_bionic_mntent_tls() {
    constexpr size_t kMntentSize = sizeof(struct mntent);  /* 0x28 on arm64 */
    constexpr size_t kStringsSize = 1024;                  /* Bionic BUFSIZ */
    constexpr size_t kScrubSize = kMntentSize + kStringsSize; /* 0x428 */

    FILE *fp = setmntent("/proc/self/mounts", "r");
    if (!fp) return;
    struct mntent *entry = getmntent(fp);
    if (!entry) { endmntent(fp); return; }

    char *tls_base = reinterpret_cast<char *>(entry);
    char *strings = tls_base + kMntentSize;

    /* Sanity check: Bionic getmntent_r points all four strings into the
       adjacent strings buffer. If that does not hold, this is not the
       layout we expect — do NOT blind-memset an unknown region. */
    auto in_strings = [&](const char *p) {
        return p >= strings && p < strings + kStringsSize;
    };
    if (!in_strings(entry->mnt_fsname) || !in_strings(entry->mnt_dir) ||
        !in_strings(entry->mnt_type) || !in_strings(entry->mnt_opts)) {
        LOGE("mntent scrub: unexpected TLS layout, skipping");
        endmntent(fp);
        return;
    }

    endmntent(fp);
    /* Zero LAST: nothing after this may call getmntent() again before fork. */
    memset(tls_base, 0, kScrubSize);
}

/* ------------------------------------------------------------------ */
/* addrinfo construction / freeing                                     */
/*                                                                     */
/* bionic's freeaddrinfo() frees ai_canonname separately and the addrinfo
 * object itself, but NOT ai_addr. One calloc holds addrinfo + sockaddr_in;
 * ai_canonname is its own strdup. */
/* ------------------------------------------------------------------ */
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
            if (!se) return nullptr;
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

/* ------------------------------------------------------------------ */
/* Client connection to the root daemon                                 */
/*                                                                     */
/* Created LAZILY inside the app process (after fork/specialize), so the
 * socket carries the untrusted_app label and its connect() to the ksu
 * daemon is permitted by the existing app->ksu sepolicy rule. We never
 * inherit a zygote-labelled fd. If the daemon is absent, we retry on the
 * next hook hit instead of permanently poisoning the connection.        */
/* ------------------------------------------------------------------ */
static std::atomic<int> g_dns_fd{-1};
static std::mutex g_dns_mutex;              /* guards lazy fd creation/close */
static std::recursive_mutex g_ipc_mutex;    /* serialises the whole req/resp txn on the shared fd; recursive so a libc/log re-entry from inside a txn cannot self-deadlock */
static std::atomic<uint64_t> g_conn_fail{0};
static std::atomic<uint64_t> g_hook_hits{0};
static std::atomic<uint64_t> g_bypass_ok{0};
static std::atomic<uint64_t> g_ipc_fail{0};
static thread_local bool t_in_hook = false;

static int64_t now_ms() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

static int connect_daemon() {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) { LOGE("client socket errno=%d", errno); return -1; }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    addr.sun_path[0] = '\0';
    memcpy(addr.sun_path + 1, shbypass::SOCKET_NAME, sizeof(shbypass::SOCKET_NAME));
    socklen_t alen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) +
                                 1 + sizeof(shbypass::SOCKET_NAME));
    if (connect(fd, (struct sockaddr *)&addr, alen) < 0) {
        LOGE("connect daemon errno=%d (daemon not running?)", errno);
        close(fd);
        g_conn_fail.fetch_add(1);
        return -1;
    }
    LOGI("connected to dns daemon fd=%d", fd);
    return fd;
}

static int get_dns_fd() {
    int fd = g_dns_fd.load();
    if (fd >= 0) return fd;
    std::lock_guard<std::mutex> lock(g_dns_mutex);
    fd = g_dns_fd.load();
    if (fd >= 0) return fd;
    fd = connect_daemon();
    g_dns_fd.store(fd);
    return fd;
}

static void close_dns_fd() {
    int fd = g_dns_fd.exchange(-1);
    if (fd >= 0) close(fd);
}

static int wait_fd(int fd, short events, int64_t deadline) {
    for (;;) {
        int64_t rem = deadline - now_ms();
        if (rem <= 0) return 0;
        struct pollfd pfd;
        pfd.fd = fd; pfd.events = events; pfd.revents = 0;
        int r = poll(&pfd, 1, (int)rem);
        if (r > 0) return 1;
        if (r == 0) return 0;
        if (errno == EINTR) continue;
        return -1;
    }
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

static int read_exact_deadline(int fd, void *buf, size_t len,
                               int64_t deadline, size_t *got) {
    size_t off = 0;
    *got = 0;
    while (off < len) {
        int w = wait_fd(fd, POLLIN, deadline);
        if (w == 0) return 1;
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

static int ipc_query(const char *host, uint32_t *out, int max) {
    size_t hl = strlen(host);
    if (hl == 0 || hl >= 256) return -1;

    std::lock_guard<std::recursive_mutex> txn(g_ipc_mutex);
    for (int attempt = 0; attempt < 2; attempt++) {
        int fd = get_dns_fd();
        if (fd < 0) return -1;

        uint32_t seq = (uint32_t)now_ms();
        uint8_t req[4 + 256];
        uint32_t be_seq = htonl(seq);
        memcpy(req, &be_seq, 4);
        memcpy(req + 4, host, hl + 1);

        int64_t deadline = now_ms() + shbypass::IPC_TIMEOUT_MS;
        if (write_all_deadline(fd, req, 4 + hl + 1, deadline) != 0) {
            LOGE("IPC write failed host=%s fd=%d errno=%d", host, fd, errno);
            close_dns_fd();
            continue;
        }
        for (;;) {
            uint8_t resp[shbypass::RESP_FRAME_LEN];
            size_t got = 0;
            int r = read_exact_deadline(fd, resp, sizeof(resp), deadline, &got);
            if (r != 0) {
                LOGE("IPC read failed host=%s fd=%d r=%d got=%zu errno=%d",
                     host, fd, r, got, errno);
                /* EOF/partial frame desynchronises the stream -> reconnect.
                   A pure timeout (got==0) keeps the connection. */
                if (r < 0 || got > 0) close_dns_fd();
                break;
            }
            uint32_t rseq_be, rcnt_be;
            memcpy(&rseq_be, resp, 4);
            memcpy(&rcnt_be, resp + 4, 4);
            uint32_t rseq = ntohl(rseq_be);
            uint32_t rcnt = ntohl(rcnt_be);
            if (rcnt > shbypass::MAX_IPS_PER_QUERY) {
                close_dns_fd();
                break;
            }
            if (rseq != seq) continue;         /* stale frame: skip */
            if (rcnt == 0) return -1;          /* valid reply, no A record */
            int c = (rcnt > (uint32_t)max) ? max : (int)rcnt;
            memcpy(out, resp + 8, (size_t)c * 4);
            return c;
        }
    }
    g_ipc_fail.fetch_add(1);
    return -1;
}

/* ------------------------------------------------------------------ */
/* DNS hook (runs inside allow-listed app)                              */
/*                                                                     */
/* getaddrinfo(), android_getaddrinfofornet() and Java InetAddress all  */
/* funnel through android_getaddrinfofornetcontext(). ABI confirmed by  */
/* disassembling libc.so: res is the FIFTH argument (x4).               */
/* ------------------------------------------------------------------ */
using getaddrc_t = int (*)(const char *, const char *,
                           const struct addrinfo *, const void *,
                           struct addrinfo **);
static getaddrc_t orig_gai = nullptr;
static void *g_hook_stub = nullptr;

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
            if (!getservbyname(service, "tcp")) return true;
        }
    }
    size_t nl = strlen(node);
    if (nl >= 256 || nl == 0) return true;
    if (strcasecmp(node, "localhost") == 0) return true;
    if (nl >= 6 && strcasecmp(node + nl - 6, ".local") == 0) return true;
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

    uint32_t ips[shbypass::MAX_IPS_PER_QUERY];
    int cnt = ipc_query(node, ips, (int)shbypass::MAX_IPS_PER_QUERY);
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
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        /* Runs in zygote before each app fork. Clear the forking thread's
           Bionic getmntent TLS so no stale mount record is inherited by
           the child (Duck historical_partition_absent / bit8). */
        scrub_bionic_mntent_tls();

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
        if (allow_) LOGI("allow app=%s (will hook in app process)", pkg.c_str());
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs *) override {
        if (!allow_) {
            /* Not in the allow list: nothing was hooked and the hook proxy is
               not needed here, so tell the framework to unmap this module
               library from the just-specialized process. */
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }
        /* NOTE: no companion fd, no fd-alive check. The client socket is
           created lazily in the app process (correct SELinux label) on the
           first DNS hook hit — see get_dns_fd(). */
        int rc = shadowhook_init(SHADOWHOOK_MODE_SHARED, false);
        if (rc != 0) {
            LOGE("shadowhook_init failed rc=%d errno=%d", rc, shadowhook_get_errno());
            return;
        }
        g_hook_stub = shadowhook_hook_sym_name(
            "libc.so", "android_getaddrinfofornetcontext",
            (void *)my_getaddrinfo_fc, (void **)&orig_gai);
        if (g_hook_stub && orig_gai) {
            LOGI("HOOK_READY android_getaddrinfofornetcontext orig=%p",
                 (void *)orig_gai);
        } else {
            LOGE("hook fornetcontext failed errno=%d: %s",
                 shadowhook_get_errno(), shadowhook_to_errmsg(shadowhook_get_errno()));
        }
        /* Do NOT call setOption(DLCLOSE_MODULE_LIBRARY) here: allow-listed
           apps keep the hook proxy (my_getaddrinfo_fc) in this library. */
    }

private:
    zygisk::Api *api_ = nullptr;
    JNIEnv *env_ = nullptr;
    bool allow_ = false;
};

REGISTER_ZYGISK_MODULE(BypassModule)
