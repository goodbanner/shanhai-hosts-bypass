/* dns_core.h — shared DNS query/decoder used by both the app-side Zygisk
 * hook and the root DNS daemon. Pure C++17, no Android/JNI/Zygisk deps.
 *
 * The root daemon calls query_udp_dns() (it has network permission). The
 * app side never calls it — it only formats/parses the IPC frames defined
 * in ipc_protocol.h.
 */
#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <cstdlib>
#include <vector>
#include <chrono>

#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <strings.h>
#include <poll.h>

namespace dns_core {

inline uint16_t rand16() {
    return (uint16_t)arc4random_uniform(0x10000);
}

inline int64_t now_ms() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

inline int build_query(const char *host, uint8_t *buf, size_t cap, size_t *len) {
    if (!host || !*host || cap < 18) return -1;
    uint8_t *p = buf;
    uint8_t *end = buf + cap - 6;              /* room for QTYPE/QCLASS */
    uint16_t id = rand16();
    *p++ = (uint8_t)(id >> 8);
    *p++ = (uint8_t)(id & 0xff);
    *p++ = 0x01; *p++ = 0x00;                  /* RD=1 */
    *p++ = 0x00; *p++ = 0x01;                  /* QDCOUNT=1 */
    *p++ = 0; *p++ = 0;                        /* ANCOUNT=0 */
    *p++ = 0; *p++ = 0;                        /* NSCOUNT=0 */
    *p++ = 0; *p++ = 0;                        /* ARCOUNT=0 */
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
    *p++ = 0;                                  /* root label */
    *p++ = 0x00; *p++ = 0x01;                  /* QTYPE=A */
    *p++ = 0x00; *p++ = 0x01;                  /* QCLASS=IN */
    *len = (size_t)(p - buf);
    return 0;
}

inline bool decode_name(const uint8_t *msg, size_t msglen,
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
        if (l & 0xc0) return false;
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

inline bool valid_answer_ip(uint32_t net_ip) {
    const uint8_t *b = (const uint8_t *)&net_ip;
    if (b[0] == 0 || b[0] == 127 || b[0] >= 224) return false;
    return true;
}

inline int parse_response(const uint8_t *query, size_t qlen,
                          const uint8_t *buf, size_t len,
                          const char *host, std::vector<uint32_t> &ips) {
    if (len < 12 || qlen < 12) return -1;
    if (memcmp(buf, query, 2) != 0) return -1;
    uint16_t flags = (uint16_t)((buf[2] << 8) | buf[3]);
    if (!(flags & 0x8000)) return -1;
    if (flags & 0x0200) return -1;             /* TC */
    if ((flags & 0x000f) != 0) return -1;      /* rcode */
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
            memcpy(&ip, p, 4);
            if (valid_answer_ip(ip)) ips.push_back(ip);
        }
        p += rdlen;
    }
    return ips.empty() ? -1 : 0;
}

static const char *SERVERS[] = {
    "223.5.5.5", "114.114.114.114", "8.8.8.8"
};
static const int64_t SERVER_TIMEOUT_MS = 700;

/* Called only in the root daemon. */
inline int query_udp(const char *host, uint32_t *out, int max) {
    uint8_t query[512], resp[4096];
    size_t qlen = 0;
    if (build_query(host, query, sizeof(query), &qlen) != 0) return -1;
    for (const char *dns : SERVERS) {
        int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (fd < 0) continue;
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(53);
        if (inet_pton(AF_INET, dns, &addr.sin_addr) != 1) { close(fd); continue; }
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            close(fd); continue;
        }
        int64_t deadline = now_ms() + SERVER_TIMEOUT_MS;
        if (send(fd, query, qlen, MSG_NOSIGNAL) != (ssize_t)qlen) {
            close(fd); continue;
        }
        for (;;) {
            int64_t rem = deadline - now_ms();
            if (rem <= 0) break;
            struct pollfd pfd;
            pfd.fd = fd; pfd.events = POLLIN; pfd.revents = 0;
            int pr = poll(&pfd, 1, (int)rem);
            if (pr < 0) { if (errno == EINTR) continue; break; }
            if (pr == 0) break;
            ssize_t n = recv(fd, resp, sizeof(resp), 0);
            if (n < 0) { if (errno == EINTR) continue; break; }
            std::vector<uint32_t> ips;
            if (parse_response(query, qlen, resp, (size_t)n, host, ips) == 0) {
                int c = 0;
                for (uint32_t ip : ips) { if (c >= max) break; out[c++] = ip; }
                close(fd);
                return c;
            }
        }
        close(fd);
    }
    return -1;
}

}  /* namespace dns_core */
