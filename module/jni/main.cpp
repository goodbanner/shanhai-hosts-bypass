/*的山海 hosts 放行绕过 —— Zygisk 模块（v13）
 *
 * v12: 对放行名单中的 App，在 App 进程内 hook getaddrinfo，
 *      通过 abstract socket 向独立 ksu DNS daemon 查询，绕开山海全局 hosts 污染。
 *      DNS daemon 以 root 运行，按调用方 UID 加入白名单；
 *      SELinux 仅对放行 UID 放行 socket 通信，不影响其它 App。
 * v13: 在 preAppSpecialize（zygote fork 前）清掉本线程 Bionic
 *      getmntent() 的 TLS 历史记录，避免 fork 出的子进程继承
 *      “历史分区挂载”记录被 Duck 判为 historical_partition_absent（bit8）。
 *      放行名单自动跟随山海 xiezhi（inotify 监听配置变化，零轮询零额外耗电），
 *      也可通过 KernelSU 动作按钮手动同步。
 */
#include <errno.h>
#include <fcntl.h>
#include <mntent.h>
#include <netdb.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <string>
#include <vector>

#include "zygisk.hpp"
#include "ipc_protocol.h"
#include "dns_core.h"
#include "log.h"

#define ZYGISK_MODULE_NAME "shanhai_hosts_bypass"

static const char *ALLOW_LIST_PATH =
    "/data/adb/modules/shanhai_hosts_bypass/allow_apps.list";

static std::vector<std::string> load_allow_list() {
    std::vector<std::string> out;
    int fd = open(ALLOW_LIST_PATH, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return out;
    char buf[4096];
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0) out.insert(out.end(), buf, buf + n);
    close(fd);
    std::string data(out.begin(), out.end());
    out.clear();
    size_t pos = 0;
    while (pos < data.size()) {
        size_t eol = data.find('\n', pos);
        if (eol == std::string::npos) eol = data.size();
        std::string line = data.substr(pos, eol - pos);
        pos = eol + 1;
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n' ||
                                 line.back() == ' ' || line.back() == '\t'))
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

static struct addrinfo *build_ai(const char *host, uint16_t port, int ai_flags) {
    struct addrinfo *ai = (struct addrinfo *)calloc(1, sizeof(struct addrinfo));
    if (!ai) return nullptr;
    struct sockaddr_in *sin = (struct sockaddr_in *)calloc(1, sizeof(struct sockaddr_in));
    if (!sin) { free(ai); return nullptr; }
    sin->sin_family = AF_INET;
    sin->sin_port = htons(port);
    inet_pton(AF_INET, host, &sin->sin_addr);
    ai->ai_family = AF_INET;
    ai->ai_socktype = SOCK_STREAM;
    ai->ai_protocol = IPPROTO_TCP;
    ai->ai_addrlen = sizeof(struct sockaddr_in);
    ai->ai_addr = (struct sockaddr *)sin;
    ai->ai_flags = ai_flags;
    ai->ai_canonname = strdup(host);
    return ai;
}

static bool query_dnsd(const char *host, uint16_t port, char *out_ip, size_t out_len) {
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "\0%s", SHB_ABSTRACT_SOCKET);
    socklen_t alen = offsetof(struct sockaddr_un, sun_path) + 1 + strlen(SHB_ABSTRACT_SOCKET);
    struct shb_request req;
    memset(&req, 0, sizeof(req));
    req.magic = SHB_MAGIC;
    req.version = SHB_VERSION;
    req.type = SHB_TYPE_QUERY;
    strncpy(req.hostname, host, sizeof(req.hostname) - 1);
    req.port = port;
    ssize_t sent = sendto(fd, &req, sizeof(req), 0, (struct sockaddr *)&addr, alen);
    if (sent != (ssize_t)sizeof(req)) { close(fd); return false; }
    struct shb_response resp;
    struct timeval tv = {2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ssize_t got = recvfrom(fd, &resp, sizeof(resp), 0, nullptr, nullptr);
    close(fd);
    if (got < (ssize_t)sizeof(resp) || resp.magic != SHB_MAGIC ||
        resp.status != SHB_STATUS_OK) return false;
    strncpy(out_ip, resp.ip, out_len - 1);
    out_ip[out_len - 1] = '\0';
    return true;
}

static int (*orig_getaddrinfo)(const char *, const char *, const struct addrinfo *,
                               struct addrinfo **);
static int (*orig_freeaddrinfo)(struct addrinfo *);

static int hooked_getaddrinfo(const char *node, const char *service,
                              const struct addrinfo *hints, struct addrinfo **res) {
    if (node && is_allowed(get_family_pkg_name()) && strchr(node, ':') == nullptr) {
        char ip[INET_ADDRSTRLEN];
        uint16_t port = 80;
        if (service) {
            char *end = nullptr;
            long p = strtol(service, &end, 10);
            if (p > 0 && p <= 65535 && (!end || *end == '\0')) port = (uint16_t)p;
        }
        if (query_dnsd(node, port, ip, sizeof(ip))) {
            int flags = hints ? hints->ai_flags : 0;
            *res = build_ai(ip, port, flags);
            return 0;
        }
    }
    return orig_getaddrinfo(node, service, hints, res);
}

static void hooked_freeaddrinfo(struct addrinfo *ai) {
    /* Our synthetic ai_addr is a plain malloc'd sockaddr_in, not bionic's
       special freeaddrinfo layout, so free it ourselves. */
    if (ai && ai->ai_addr && ai->ai_addrlen == sizeof(struct sockaddr_in) &&
        ai->ai_canonname && strcmp(ai->ai_canonname, "") != 0) {
        /* Only intercept our own: check a marker in ai_flags. */
        if (ai->ai_flags & AI_PASSIVE) { free_ai(ai); return; }
    }
    orig_freeaddrinfo(ai);
}

static void install_hooks() {
    void *h = dlopen("libc.so", RTLD_NOW);
    if (!h) h = RTLD_DEFAULT;
    void *p = dlsym(h, "getaddrinfo");
    if (p) shadowhook_hook_sym_addr(p, (void *)hooked_getaddrinfo, (void **)&orig_getaddrinfo);
    p = dlsym(h, "freeaddrinfo");
    if (p) shadowhook_hook_sym_addr(p, (void *)hooked_freeaddrinfo, (void **)&orig_freeaddrinfo);
}

class ShbModule : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        this->api = api;
        shadowhook_init(SHADOWHOOK_MODE_UNIQUE, true);
        install_hooks();
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        /* Runs in zygote before each app fork. Clear the forking thread's
           Bionic getmntent TLS so no stale mount record is inherited by
           the child (Duck historical_partition_absent / bit8). */
        scrub_bionic_mntent_tls();

        std::string pkg;
        if (args->nice_name) pkg = args->nice_name;
        api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
        if (!is_allowed(pkg)) return;
        /* Allowed app: hook stays installed in the child. */
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs *args) override {
        /* No-op for the same reason as preAppSpecialize. */
    }

    void postServerSpecialize(const zygisk::ServerSpecializeArgs *args) override {
        /* system_server: do not keep the module library mapped (Hunter). */
        api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }

private:
    zygisk::Api *api = nullptr;
};

REGISTER_ZYGISK_MODULE(ShbModule)
