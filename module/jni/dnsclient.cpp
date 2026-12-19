/* dnsclient.cpp — small IPC test client (verification aid, not shipped to
 * apps). Connects to the v12 root daemon's abstract socket, sends one DNS
 * request and prints the returned IPv4 addresses as ahex. Run as different
 * UIDs (su 10043 vs su 10733) to verify SO_PEERCRED allow-listing.
 */
#include "ipc_protocol.h"

#include <cstdio>
#include <cstring>
#include <cstdint>
#include <cstdlib>

#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <arpa/inet.h>

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <hostname>\n", argv[0]);
        return 2;
    }
    const char *host = argv[1];
    size_t hl = strlen(host);
    if (hl == 0 || hl >= 256) return 2;

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) { perror("socket"); return 1; }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    addr.sun_path[0] = '\0';
    memcpy(addr.sun_path + 1, shbypass::SOCKET_NAME, sizeof(shbypass::SOCKET_NAME));
    socklen_t alen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) +
                                 1 + sizeof(shbypass::SOCKET_NAME));
    if (connect(fd, (struct sockaddr *)&addr, alen) < 0) {
        perror("connect"); return 1;
    }

    uint8_t req[4 + 256];
    uint32_t be_seq = htonl(1);
    memcpy(req, &be_seq, 4);
    memcpy(req + 4, host, hl + 1);
    if (send(fd, req, 4 + hl + 1, MSG_NOSIGNAL) != (ssize_t)(4 + hl + 1)) {
        perror("send"); return 1;
    }

    uint8_t resp[shbypass::RESP_FRAME_LEN];
    size_t off = 0;
    while (off < sizeof(resp)) {
        ssize_t n = recv(fd, resp + off, sizeof(resp) - off, 0);
        if (n < 0) { if (errno == EINTR) continue; perror("recv"); return 1; }
        if (n == 0) break;
        off += (size_t)n;
    }
    close(fd);
    if (off != sizeof(resp)) {
        fprintf(stderr, "short response: %zu/%zu bytes\n", off, sizeof(resp));
        return 1;
    }
    uint32_t rcnt = ntohl(*(uint32_t *)(resp + 4));
    printf("uid=%d host=%s count=%u\n", (int)getuid(), host, rcnt);
    for (uint32_t i = 0; i < rcnt && i < shbypass::MAX_IPS_PER_QUERY; i++) {
        struct in_addr in;
        memcpy(&in, resp + 8 + i * 4, 4);
        char buf[INET_ADDRSTRLEN];
        printf("  %s\n", inet_ntop(AF_INET, &in, buf, sizeof(buf)));
    }
    printf("seq_echo=%u\n", ntohl(*(uint32_t *)resp));
    return rcnt > 0 ? 0 : 3;
}
