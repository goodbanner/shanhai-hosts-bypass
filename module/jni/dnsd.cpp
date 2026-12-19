/* dnsd.cpp — root DNS daemon for shanhai-hosts-bypass v12.
 *
 * Runs as root in the u:r:ksu:s0 SELinux domain (started by KSU service.sh).
 * Listens on an abstract AF_UNIX stream socket. Accepts DNS requests from
 * app processes, but ONLY services callers whose real UID is in the allow
 * list (SO_PEERCRED). Non-allowlisted apps can connect (the kernel/SELinux
 * rule permits it) but receive count=0 — they get no DNS bypass and no
 * side effects. This is what keeps the bypass strictly per-app without
 * adding any global sepolicy rule.
 *
 * The daemon itself does the raw UDP DNS query (root can reach UDP 53;
 * untrusted apps cannot, per the device's eBPF uid filter).
 *
 * Concurrency: each accepted connection is handled in a detached thread so
 * one long/held-open client can never block other apps — the v12 first draft
 * handled clients serially, which silently broke every app after the first.
 * A receive timeout retires idle connections so threads do not accumulate.
 */
#include "dns_core.h"
#include "ipc_protocol.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>
#include <set>
#include <fstream>
#include <mutex>

#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <netinet/in.h>

#define TAG "SHBypassD"
#ifndef ANDROID_LOG_INFO
#define ANDROID_LOG_INFO 4
#define ANDROID_LOG_ERROR 6
#endif
extern "C" int __android_log_print(int, const char *, const char *, ...);
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)

static const char *ALLOW_LIST_PATH =
    "/data/adb/modules/shanhai_hosts_bypass/allow_apps.list";
static const char *PKG_UID_MAP_PATH =
    "/data/system/packages.list";

/* Idle timeout for a client connection: a cached fd that is not used for this
   long is closed by the daemon; the app reconnects lazily on its next query. */
static const int CLIENT_IDLE_TIMEOUT_S = 120;

/* ------------------------------------------------------------------ */
/* UID allow list: map package names in allow_apps.list -> uids from     */
/* /data/system/packages.list. No uid outside this set is ever served.   */
/* Reloaded when allow_apps.list mtime changes (action.sh sync), so a     */
/* freshly added app takes effect without rebooting the device.          */
/* ------------------------------------------------------------------ */
static std::set<uid_t> g_allowed_uids;
static std::mutex g_uid_mutex;
static time_t g_list_mtime = 0;

static std::string trim(const std::string &s) {
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r')) a++;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r')) b--;
    return s.substr(a, b - a);
}

static bool endswith(const std::string &s, const std::string &suffix) {
    return s.size() >= suffix.size() &&
           s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

static void load_allowed_uids_locked() {
    std::set<uid_t> next;
    std::ifstream af(ALLOW_LIST_PATH);
    std::vector<std::string> patterns;
    if (af.is_open()) {
        std::string line;
        while (std::getline(af, line)) {
            line = trim(line);
            if (line.empty() || line[0] == '#') continue;
            patterns.push_back(line);
        }
    }
    if (patterns.empty()) {
        patterns.push_back("com.dshzrw.pop");   /* safe fallback */
        LOGE("allow_apps.list empty/missing; using fallback com.dshzrw.pop");
    }
    std::ifstream pf(PKG_UID_MAP_PATH);
    if (!pf.is_open()) {
        LOGE("cannot open %s; no uids will be allowed", PKG_UID_MAP_PATH);
        return;
    }
    std::string line;
    while (std::getline(pf, line)) {
        /* format: <pkg> <uid> <debug> <dataDir> ... */
        size_t p1 = line.find_first_of(" \t");
        if (p1 == std::string::npos) continue;
        std::string pkg = line.substr(0, p1);
        size_t p2 = line.find_first_not_of(" \t", p1);
        if (p2 == std::string::npos) continue;
        size_t p3 = line.find_first_of(" \t", p2);
        std::string uidstr = line.substr(p2, p3 == std::string::npos ? std::string::npos : p3 - p2);
        char *endp = nullptr;
        long uid = strtol(uidstr.c_str(), &endp, 10);
        if (endp == uidstr.c_str() || *endp != '\0' || uid < 0) continue;
        bool match = false;
        for (const auto &pat : patterns) {
            if (!pat.empty() && pat[0] == '.') {
                if (endswith(pkg, pat)) { match = true; break; }
            } else if (pkg == pat) {
                match = true; break;
            }
        }
        if (match) {
            next.insert((uid_t)uid);
            LOGI("allow uid=%ld pkg=%s", uid, pkg.c_str());
        }
    }
    g_allowed_uids.swap(next);
    LOGI("loaded %zu allowed uids", g_allowed_uids.size());
}

static bool is_uid_allowed(uid_t uid) {
    std::lock_guard<std::mutex> lock(g_uid_mutex);
    return g_allowed_uids.count(uid) != 0;
}

static void maybe_reload_list() {
    struct stat st;
    if (stat(ALLOW_LIST_PATH, &st) != 0) return;
    std::lock_guard<std::mutex> lock(g_uid_mutex);
    if (st.st_mtime == g_list_mtime) return;
    /* Only commit the mtime after a successful load. If packages.list is
       temporarily unreadable, load keeps the old set and leaves mtime
       unchanged so the next request retries instead of permanently
       serving a stale list. */
    load_allowed_uids_locked();
    g_list_mtime = st.st_mtime;
}

/* ------------------------------------------------------------------ */
/* socket IO                                                           */
/* ------------------------------------------------------------------ */
static bool read_exact(int fd, void *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t r = read(fd, (uint8_t *)buf + off, len - off);
        if (r > 0) { off += (size_t)r; continue; }
        if (r == 0) return false;
        if (errno == EINTR) continue;
        return false;                       /* includes EAGAIN (idle timeout) */
    }
    return true;
}

static bool write_all(int fd, const void *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t w = send(fd, (const uint8_t *)buf + off, len - off, MSG_NOSIGNAL);
        if (w > 0) { off += (size_t)w; continue; }
        if (w < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

static void handle_client(int cfd, uid_t peer_uid) {
    /* Idle timeout: retire cached connections that go unused. */
    struct timeval tv;
    tv.tv_sec = CLIENT_IDLE_TIMEOUT_S;
    tv.tv_usec = 0;
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    uint8_t resp[shbypass::RESP_FRAME_LEN];
    for (;;) {
        uint8_t hdr[4];
        if (!read_exact(cfd, hdr, sizeof(hdr))) break;
        uint32_t seq_be;
        memcpy(&seq_be, hdr, 4);
        char host[256];
        size_t off = 0;
        bool complete = false;
        while (off < sizeof(host) - 1) {
            ssize_t n = read(cfd, host + off, 1);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            if (host[off] == '\0') { complete = true; break; }
            off++;
        }
        if (!complete) break;
        host[off] = '\0';

        maybe_reload_list();
        bool permitted = is_uid_allowed(peer_uid);
        if (!permitted)
            LOGE("denied DNS request from non-allowlisted uid=%d", (int)peer_uid);

        int cnt = -1;
        uint32_t ips[shbypass::MAX_IPS_PER_QUERY];
        if (permitted && off > 0) {
            cnt = dns_core::query_udp(host, ips, (int)shbypass::MAX_IPS_PER_QUERY);
            LOGI("uid=%d host=%s -> count=%d", (int)peer_uid, host, cnt);
        }
        memset(resp, 0, sizeof(resp));
        memcpy(resp, &seq_be, 4);
        uint32_t be_cnt = htonl(cnt > 0 ? (uint32_t)cnt : 0u);
        memcpy(resp + 4, &be_cnt, 4);
        if (cnt > 0) memcpy(resp + 8, ips, (size_t)cnt * 4);
        if (!write_all(cfd, resp, sizeof(resp))) break;
    }
    close(cfd);
}

struct ClientCtx {
    int fd;
    uid_t uid;
};

static void *client_thread(void *arg) {
    ClientCtx *ctx = static_cast<ClientCtx *>(arg);
    handle_client(ctx->fd, ctx->uid);
    delete ctx;
    return nullptr;
}

int main() {
    /* Ignore SIGPIPE so a dead client cannot kill the daemon (process-wide,
       inherited by all client threads). */
    signal(SIGPIPE, SIG_IGN);
    {
        std::lock_guard<std::mutex> lock(g_uid_mutex);
        struct stat st;
        if (stat(ALLOW_LIST_PATH, &st) == 0) g_list_mtime = st.st_mtime;
        load_allowed_uids_locked();
    }

    int sfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sfd < 0) { LOGE("socket failed errno=%d", errno); return 1; }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    /* Abstract namespace: first byte NUL -> no filesystem node, socket keeps
       the creating process's ksu type. */
    addr.sun_path[0] = '\0';
    memcpy(addr.sun_path + 1, shbypass::SOCKET_NAME, sizeof(shbypass::SOCKET_NAME));
    socklen_t alen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) +
                                 1 + sizeof(shbypass::SOCKET_NAME));
    if (bind(sfd, (struct sockaddr *)&addr, alen) < 0) {
        LOGE("bind abstract socket failed errno=%d", errno);
        close(sfd);
        return 1;
    }
    if (listen(sfd, 32) < 0) {
        LOGE("listen failed errno=%d", errno);
        close(sfd);
        return 1;
    }
    LOGI("dnsd ready abstract=%s (threaded)", shbypass::SOCKET_NAME);

    for (;;) {
        struct pollfd pfd;
        pfd.fd = sfd; pfd.events = POLLIN; pfd.revents = 0;
        int pr = poll(&pfd, 1, -1);
        if (pr < 0) { if (errno == EINTR) continue; break; }
        int cfd = accept4(sfd, nullptr, nullptr, SOCK_CLOEXEC);
        if (cfd < 0) { if (errno == EINTR) continue; LOGE("accept4 errno=%d", errno); continue; }
        struct ucred cred;
        socklen_t clen = sizeof(cred);
        uid_t uid = (uid_t)-1;
        if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) == 0 &&
            clen == sizeof(cred)) {
            uid = cred.uid;
        } else {
            LOGE("SO_PEERCRED failed errno=%d; denying", errno);
        }
        ClientCtx *ctx = new ClientCtx{cfd, uid};
        pthread_t th;
        int rc = pthread_create(&th, nullptr, client_thread, ctx);
        if (rc != 0) {
            LOGE("pthread_create failed rc=%d", rc);
            close(cfd);
            delete ctx;
            continue;
        }
        pthread_detach(th);
    }
    close(sfd);
    return 0;
}
