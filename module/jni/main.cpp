/*
 * shanhai-hosts-bypass — Zygisk module
 *
 * Per-app DNS bypass for xiezhi's global /system/etc/hosts pollution.
 *
 * Why a root companion is required:
 *   xiezhi pollutes /system/etc/hosts globally; netd (pid 1 mnt ns, 76726-line
 *   hosts) resolves every app's getaddrinfo() via /dev/socket/dnsproxyd.
 *   umount-ing hosts inside the app's mount ns does NOT help (proven).
 *   Android's netd eBPF skfilter blocks UDP 53 / DoH from untrusted_app uids,
 *   so the app process itself cannot do a direct DNS query. Therefore the
 *   Zygisk module inline-hooks libc getaddrinfo() in allow-listed apps and
 *   asks a ROOT companion (Zygisk REGISTER_ZYGISK_COMPANION) to do a raw UDP
 *   DNS query and return real A records.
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
#include <fstream>

#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/time.h>
#include <ctime>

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
        /* trim CR / whitespace */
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
        /* wildcard suffix: ".foo" matches any subdomain-ish package ending */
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
    return (uint16_t)(((unsigned)rand() & 0xffff));
}

static int build_dns_query(const char *host, uint8_t *buf, size_t *len) {
    uint8_t *p = buf;
    uint16_t id = dns_rand16();
    *p++ = (uint8_t)(id >> 8);
    *p++ = (uint8_t)(id & 0xff);
    *p++ = 0x01; *p++ = 0x00;              /* RD=1 */
    *p++ = 0x00; *p++ = 0x01;              /* QDCOUNT=1 */
    *p++ = 0; *p++ = 0; *p++ = 0; *p++ = 0;/* AN/NS/AR = 0 */
    const char *s = host;
    while (*s) {
        const char *dot = strchr(s, '.');
        size_t l = dot ? (size_t)(dot - s) : strlen(s);
        if (l == 0 || l > 63) return -1;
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

static const uint8_t *skip_name(const uint8_t *buf, const uint8_t *end,
                                const uint8_t *p) {
    int jumps = 0;
    while (p < end && jumps++ < 32) {
        uint8_t l = *p;
        if (l & 0xc0) return p + 2;        /* compression pointer */
        if (l == 0) return p + 1;
        p += 1 + l;
    }
    return nullptr;
}

static int parse_dns_response(const uint8_t *buf, size_t len,
                              std::vector<uint32_t> &ips) {
    if (len < 12) return -1;
    uint16_t flags = (uint16_t)((buf[2] << 8) | buf[3]);
    if (!(flags & 0x8000)) return -1;      /* QR must be 1 */
    if ((flags & 0x000f) != 0) return -1;  /* rcode must be NOERROR */
    uint16_t qd = (uint16_t)((buf[4] << 8) | buf[5]);
    uint16_t an = (uint16_t)((buf[6] << 8) | buf[7]);
    const uint8_t *p = buf + 12;
    const uint8_t *end = buf + len;
    for (int i = 0; i < qd; i++) {
        p = skip_name(buf, end, p);
        if (!p || p + 4 > end) return -1;
        p += 4;
    }
    for (int i = 0; i < an && p < end; i++) {
        p = skip_name(buf, end, p);
        if (!p || p + 10 > end) break;
        uint16_t type = (uint16_t)((p[0] << 8) | p[1]);
        uint16_t cls = (uint16_t)((p[2] << 8) | p[3]);
        uint16_t rdlen = (uint16_t)((p[8] << 8) | p[9]);
        p += 10;
        if (type == 1 && cls == 1 && rdlen == 4 && p + 4 <= end) {
            uint32_t ip;
            memcpy(&ip, p, 4);             /* network byte order */
            uint8_t b0 = (uint8_t)(ip & 0xff);
            if (b0 != 0 && b0 != 127) ips.push_back(ip);  /* drop 0.0.0.0/127 */
        }
        p += rdlen;
    }
    return ips.empty() ? -1 : 0;
}

/* DNS servers tried in order (root companion has network access).
   Keep the list short: each server is a blocking 1s-timeout query. */
static const char *DNS_SERVERS[] = {
    "223.5.5.5", "8.8.8.8", "114.114.114.114"
};

static int query_udp_dns(const char *host, uint32_t *out, int max) {
    uint8_t query[512], resp[4096];
    size_t qlen;
    if (build_dns_query(host, query, &qlen) != 0) return -1;

    for (const char *dns : DNS_SERVERS) {
        int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (fd < 0) continue;
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(53);
        if (inet_pton(AF_INET, dns, &addr.sin_addr) != 1) { close(fd); continue; }
        struct timeval tv = {1, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        ssize_t sent = sendto(fd, query, qlen, 0,
                              (struct sockaddr *)&addr, sizeof(addr));
        if (sent > 0) {
            ssize_t n = recv(fd, resp, sizeof(resp), 0);
            if (n > (ssize_t)12) {
                std::vector<uint32_t> ips;
                if (parse_dns_response(resp, (size_t)n, ips) == 0) {
                    int c = 0;
                    for (uint32_t ip : ips) {
                        if (c >= max) break;
                        out[c++] = ip;
                    }
                    close(fd);
                    return c;
                }
            }
        }
        close(fd);
    }
    return -1;
}

/* ------------------------------------------------------------------ */
/* Root companion: request = hostname\0, response = u32 count(BE) + ips */
/* ------------------------------------------------------------------ */
static void companion_handler(int fd) {
    LOGI("companion handler started fd=%d", fd);
    char host[256];
    for (;;) {
        /* one request = hostname\0; read until the NUL arrives */
        size_t off = 0;
        bool complete = false;
        while (off < sizeof(host) - 1) {
            ssize_t n = recv(fd, host + off, 1, 0);
            if (n <= 0) break;
            if (host[off] == '\0') { complete = true; break; }
            off++;
        }
        if (!complete) break;
        host[off] = '\0';
        uint32_t ips[16];
        int cnt = query_udp_dns(host, ips, 16);
        uint8_t resp[4 + 16 * 4];
        uint32_t be_cnt = htonl(cnt > 0 ? (uint32_t)cnt : 0u);
        memcpy(resp, &be_cnt, 4);
        if (cnt > 0) memcpy(resp + 4, ips, (size_t)cnt * 4);
        size_t total = 4 + (cnt > 0 ? (size_t)cnt * 4 : 0);
        size_t woff = 0;
        while (woff < total) {
            ssize_t w = send(fd, resp + woff, total - woff, 0);
            if (w <= 0) break;
            woff += (size_t)w;
        }
    }
    close(fd);
}
REGISTER_ZYGISK_COMPANION(companion_handler)

/* ------------------------------------------------------------------ */
/* getaddrinfo hook (runs inside allow-listed app)                      */
/* ------------------------------------------------------------------ */
using getaddrinfo_t = int (*)(const char *, const char *,
                              const struct addrinfo *, struct addrinfo **);
static getaddrinfo_t orig_gai = nullptr;
static void *g_hook_stub = nullptr;
static int g_companion_fd = -1;
static std::mutex g_gai_mutex;

static void free_ai(struct addrinfo *ai) {
    while (ai) {
        struct addrinfo *next = ai->ai_next;
        free(ai->ai_addr);
        free(ai->ai_canonname);
        free(ai);
        ai = next;
    }
}

static struct addrinfo *build_ai(const uint32_t *ips, int cnt,
                                 const struct addrinfo *hints,
                                 const char *host, const char *service) {
    struct addrinfo *head = nullptr, *cur = nullptr;
    int port = service ? atoi(service) : 0;
    for (int i = 0; i < cnt; i++) {
        struct addrinfo *ai =
            (struct addrinfo *)calloc(1, sizeof(struct addrinfo));
        struct sockaddr_in *sa =
            (struct sockaddr_in *)calloc(1, sizeof(struct sockaddr_in));
        if (!ai || !sa) { free(ai); free(sa); break; }
        sa->sin_family = AF_INET;
        sa->sin_port = htons((uint16_t)port);
        sa->sin_addr.s_addr = ips[i];
        ai->ai_family = AF_INET;
        ai->ai_socktype = hints ? hints->ai_socktype : SOCK_STREAM;
        ai->ai_protocol = hints ? hints->ai_protocol : IPPROTO_TCP;
        if (ai->ai_socktype == 0) ai->ai_socktype = SOCK_STREAM;
        if (ai->ai_protocol == 0) ai->ai_protocol = IPPROTO_TCP;
        ai->ai_addrlen = sizeof(struct sockaddr_in);
        ai->ai_addr = (struct sockaddr *)sa;
        ai->ai_canonname = strdup(host);
        if (!head) head = ai; else cur->ai_next = ai;
        cur = ai;
    }
    return head;
}

static ssize_t read_full(int fd, void *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t r = read(fd, (uint8_t *)buf + off, len - off);
        if (r > 0) { off += (size_t)r; continue; }
        if (r == 0) return (ssize_t)off;
        if (errno == EINTR) continue;
        return -1;
    }
    return (ssize_t)off;
}

static int my_getaddrinfo(const char *node, const char *service,
                          const struct addrinfo *hints, struct addrinfo **res) {
    if (!orig_gai) return EAI_SYSTEM;
    if (!node || !*node || isdigit((unsigned char)*node))
        return orig_gai(node, service, hints, res);
    if (g_companion_fd < 0) return orig_gai(node, service, hints, res);
    /* IPv6-only requests: let original handle (we only return A records). */
    if (hints && hints->ai_family == AF_INET6 && hints->ai_family != AF_UNSPEC)
        return orig_gai(node, service, hints, res);

    size_t nl = strlen(node);
    if (nl >= 256) return orig_gai(node, service, hints, res);

    std::lock_guard<std::mutex> lock(g_gai_mutex);
    /* Bound the time the app can block on the companion (3s total). */
    struct timeval tv = {3, 0};
    setsockopt(g_companion_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    /* request: hostname\0 */
    if (write(g_companion_fd, node, nl + 1) != (ssize_t)(nl + 1))
        return orig_gai(node, service, hints, res);

    uint8_t hdr[4];
    if (read_full(g_companion_fd, hdr, 4) != 4)
        return orig_gai(node, service, hints, res);
    uint32_t be_cnt;
    memcpy(&be_cnt, hdr, 4);
    int cnt = (int)ntohl(be_cnt);
    if (cnt <= 0 || cnt > 16) return orig_gai(node, service, hints, res);

    uint8_t body[16 * 4];
    if (read_full(g_companion_fd, body, (size_t)cnt * 4) != (ssize_t)cnt * 4)
        return orig_gai(node, service, hints, res);

    struct addrinfo *ai = build_ai((uint32_t *)body, cnt, hints, node, service);
    if (!ai) return orig_gai(node, service, hints, res);
    /* Log what we returned — this is the primary verification signal. */
    char ips[256] = {0};
    size_t off = 0;
    for (int i = 0; i < cnt && off < sizeof(ips) - 24; i++) {
        struct in_addr in;
        in.s_addr = ((uint32_t *)body)[i];
        const char *s = inet_ntoa(in);
        if (!s) continue;
        size_t l = strlen(s);
        if (off + l + 1 >= sizeof(ips)) break;
        memcpy(ips + off, s, l);
        off += l;
        if (i < cnt - 1) ips[off++] = ',';
        ips[off] = 0;
    }
    LOGI("BYPASS host=%s -> %s (count=%d)", node, ips, cnt);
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
        if (fd < 0) { LOGE("connectCompanion failed"); return; }
        // connectCompanion() fd is already exempted by the framework in
        // preAppSpecialize. Zygisk Next returns false here for an already
        // exempted fd; treating that as fatal used to close the socket and
        // skip the hook entirely (module effectively did nothing).
        bool exempt = api_->exemptFd(fd);
        LOGI("exemptFd=%d fd=%d", exempt ? 1 : 0, fd);
        g_companion_fd = fd;
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs *) override {
        if (!allow_ || g_companion_fd < 0) return;
        // Verify the companion fd survived specialization (fcntl also clears
        // errno on success). If zygote did close it, fall back to the
        // original getaddrinfo by disabling the hook path.
        if (fcntl(g_companion_fd, F_GETFD) < 0) {
            LOGE("companion fd=%d closed after specialize errno=%d",
                 g_companion_fd, errno);
            g_companion_fd = -1;
            return;
        }
        LOGI("companion fd=%d alive after specialize", g_companion_fd);
        int rc = shadowhook_init(SHADOWHOOK_MODE_SHARED, false);
        if (rc != 0) { LOGE("shadowhook_init failed rc=%d errno=%d", rc, shadowhook_get_errno()); return; }
        g_hook_stub = shadowhook_hook_sym_name(
            "libc.so", "getaddrinfo", (void *)my_getaddrinfo, (void **)&orig_gai);
        if (g_hook_stub && orig_gai) LOGI("getaddrinfo hooked orig=%p", (void *)orig_gai);
        else LOGE("hook failed errno=%d: %s", shadowhook_get_errno(),
                  shadowhook_to_errmsg(shadowhook_get_errno()));
        /* IMPORTANT: do NOT call setOption(DLCLOSE_MODULE_LIBRARY) */
    }

private:
    zygisk::Api *api_ = nullptr;
    JNIEnv *env_ = nullptr;
    bool allow_ = false;
};

REGISTER_ZYGISK_MODULE(BypassModule)
