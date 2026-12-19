#include "build_main.cpp"
#include <cassert>
#include <cstdio>
#include <sys/socket.h>
#include <thread>
#include <cstring>
#include <csignal>

extern "C" {
int shadowhook_init(int, bool) { return 0; }
int shadowhook_get_errno(void) { return 0; }
const char *shadowhook_to_errmsg(int) { return "stub"; }
void *shadowhook_hook_sym_name(const char *, const char *, void *, void **orig) { if (orig) *orig = nullptr; return nullptr; }
void shadowhook_pop_stack(void *) {}
}

static int fails = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } else { printf("ok %d\n", __LINE__); } } while(0)

// helper: build a DNS response for query with given answers
static size_t make_resp(const uint8_t *q, size_t qlen, uint16_t ancount, const uint8_t *ans, size_t anslen, uint8_t flags_hi = 0x81, uint8_t flags_lo = 0x80) {
    static uint8_t buf[2048];
    memset(buf, 0, sizeof(buf));
    memcpy(buf, q, qlen);
    buf[2] = flags_hi; buf[3] = flags_lo;
    buf[6] = (uint8_t)(ancount >> 8); buf[7] = (uint8_t)(ancount & 0xff);
    memcpy(buf + qlen, ans, anslen);
    return qlen + anslen;
}

int main() {
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, nullptr, _IONBF, 0);
    // 1. build_dns_query: full 12-byte header incl ARCOUNT, proper labels
    uint8_t q[512]; size_t qlen = 0;
    CHECK(build_dns_query("example.com", q, sizeof(q), &qlen) == 0);
    CHECK(qlen == 12 + 13 + 4); // 12 hdr + (1+7)+(1+3)+1 + 4
    CHECK(q[4] == 0 && q[5] == 1); // QDCOUNT
    CHECK(q[6] == 0 && q[7] == 0); // AN
    CHECK(q[8] == 0 && q[9] == 0); // NS
    CHECK(q[10] == 0 && q[11] == 0); // AR
    CHECK(q[12] == 7 && memcmp(q + 13, "example", 7) == 0);
    CHECK(q[20] == 3 && memcmp(q + 21, "com", 3) == 0);
    CHECK(q[24] == 0);
    CHECK(q[25] == 0 && q[26] == 1 && q[27] == 0 && q[28] == 1);
    // invalid: empty, too long label, cap too small
    CHECK(build_dns_query("", q, sizeof(q), &qlen) == 0); // empty host produces root query; caller rejects empty? build doesn't; check
    CHECK(build_dns_query(nullptr, q, sizeof(q), &qlen) == -1);
    CHECK(build_dns_query("a..b", q, sizeof(q), &qlen) == -1);
    char longlabel[80]; memset(longlabel, 'a', 64); longlabel[64] = '.'; longlabel[65] = 'c'; longlabel[66] = 0;
    CHECK(build_dns_query(longlabel, q, sizeof(q), &qlen) == -1);
    CHECK(build_dns_query("a.b", q, 17, &qlen) == -1);

    // 2. parse_dns_response: A record
    build_dns_query("ads.example.com", q, sizeof(q), &qlen);
    uint8_t ans[64]; size_t alen = 0;
    // name pointer to 12 (0xc00c)
    ans[alen++] = 0xc0; ans[alen++] = 0x0c;
    ans[alen++] = 0x00; ans[alen++] = 0x01; // A
    ans[alen++] = 0x00; ans[alen++] = 0x01; // IN
    ans[alen++] = 0; ans[alen++] = 0; ans[alen++] = 0; ans[alen++] = 60; // TTL
    ans[alen++] = 0; ans[alen++] = 4;
    ans[alen++] = 93; ans[alen++] = 184; ans[alen++] = 216; ans[alen++] = 34;
    uint8_t resp[1024];
    size_t rlen = make_resp(q, qlen, 1, ans, alen);
    memcpy(resp, q, qlen); // make_resp wrote into its own static; rebuild here
    resp[2] = 0x81; resp[3] = 0x80; resp[6] = 0; resp[7] = 1;
    memcpy(resp + qlen, ans, alen); rlen = qlen + alen;
    std::vector<uint32_t> ips;
    CHECK(parse_dns_response(q, qlen, resp, rlen, "ads.example.com", ips) == 0);
    CHECK(ips.size() == 1 && ips[0] == inet_addr("93.184.216.34"));
    // txid mismatch
    ips.clear(); resp[0] ^= 0xff;
    CHECK(parse_dns_response(q, qlen, resp, rlen, "ads.example.com", ips) == -1);
    resp[0] ^= 0xff;
    // wrong question name
    ips.clear();
    CHECK(parse_dns_response(q, qlen, resp, rlen, "other.example.com", ips) == -1);
    // rcode NXDOMAIN
    ips.clear(); resp[3] |= 0x03;
    CHECK(parse_dns_response(q, qlen, resp, rlen, "ads.example.com", ips) == -1);
    resp[3] &= ~0x03;
    // QR=0
    ips.clear(); resp[2] &= ~0x80;
    CHECK(parse_dns_response(q, qlen, resp, rlen, "ads.example.com", ips) == -1);
    resp[2] |= 0x80;
    // truncated
    ips.clear(); resp[2] |= 0x02;
    CHECK(parse_dns_response(q, qlen, resp, rlen, "ads.example.com", ips) == -1);
    resp[2] &= ~0x02;
    // 0.0.0.0 answer rejected
    ips.clear(); resp[qlen + 10 + 2 + 1] = 0; // first ip byte -> 0
    // recompute offset: rdata starts qlen+alen-4
    resp[qlen + alen - 4] = 0; resp[qlen + alen - 3] = 0; resp[qlen + alen - 2] = 0; resp[qlen + alen - 1] = 0;
    CHECK(parse_dns_response(q, qlen, resp, rlen, "ads.example.com", ips) == -1);
    // CNAME + A chain
    uint8_t ans2[128]; size_t a2 = 0;
    ans2[a2++] = 0xc0; ans2[a2++] = 0x0c;
    ans2[a2++] = 0; ans2[a2++] = 5; // CNAME
    ans2[a2++] = 0; ans2[a2++] = 1;
    ans2[a2++] = 0; ans2[a2++] = 0; ans2[a2++] = 0; ans2[a2++] = 60;
    ans2[a2++] = 0; ans2[a2++] = 7; // rdlen: 1+3+1+2+1? "x.example.com" = 1+1+7+1+3+1 = 14? compute
    // target: \x01x\x07example\x03com\x00 = 1+1+7+1+3+1+1 = 15
    ans2[a2 - 1] = 15;
    ans2[a2++] = 1; ans2[a2++] = 'x'; ans2[a2++] = 7; memcpy(ans2 + a2, "example", 7); a2 += 7;
    ans2[a2++] = 3; memcpy(ans2 + a2, "com", 3); a2 += 3; ans2[a2++] = 0;
    ans2[a2++] = 0xc0; ans2[a2++] = 0x0c; // A record for original name
    ans2[a2++] = 0; ans2[a2++] = 1; ans2[a2++] = 0; ans2[a2++] = 1;
    ans2[a2++] = 0; ans2[a2++] = 0; ans2[a2++] = 0; ans2[a2++] = 60;
    ans2[a2++] = 0; ans2[a2++] = 4;
    ans2[a2++] = 1; ans2[a2++] = 2; ans2[a2++] = 3; ans2[a2++] = 4;
    uint8_t resp2[1024];
    memcpy(resp2, q, qlen); resp2[2] = 0x81; resp2[3] = 0x80; resp2[6] = 0; resp2[7] = 2;
    memcpy(resp2 + qlen, ans2, a2);
    ips.clear();
    CHECK(parse_dns_response(q, qlen, resp2, qlen + a2, "ads.example.com", ips) == 0);
    CHECK(ips.size() == 1 && ips[0] == inet_addr("1.2.3.4"));
    // trailing-dot FQDN must match response question
    {
        uint8_t q2[512]; size_t q2len = 0;
        CHECK(build_dns_query("ads.example.com.", q2, sizeof(q2), &q2len) == 0);
        CHECK(q2len == qlen);
        uint8_t r3[1024];
        memcpy(r3, q2, q2len); r3[2] = 0x81; r3[3] = 0x80; r3[6] = 0; r3[7] = 1;
        memcpy(r3 + q2len, ans, alen);
        ips.clear();
        CHECK(parse_dns_response(q2, q2len, r3, q2len + alen, "ads.example.com.", ips) == 0);
        CHECK(ips.size() == 1 && ips[0] == inet_addr("93.184.216.34"));
    }
    // malformed compression loop
    ips.clear();
    resp2[qlen] = 0xc0; resp2[qlen + 1] = (uint8_t)qlen; // self pointer loop in answer name
    CHECK(parse_dns_response(q, qlen, resp2, qlen + a2, "ads.example.com", ips) == -1);

    // 3. decode_name
    char dname_out[64]; const uint8_t *next = nullptr;
    uint8_t nm[20] = {3, 'w', 'w', 'w', 0, 0xc0, 0x00};
    CHECK(decode_name(nm, 7, nm + 5, nm + 7, dname_out, sizeof(dname_out), &next) == true);
    CHECK(strcmp(dname_out, "www") == 0 && next == nm + 7);
    // self pointer -> loop, expect false
    uint8_t nm2[4] = {0xc0, 0x00, 0, 0};
    CHECK(decode_name(nm2, 2, nm2, nm2 + 2, dname_out, sizeof(dname_out), &next) == false);

    // 4. build_ai / free_ai
    uint32_t list[2] = {inet_addr("1.1.1.1"), inet_addr("2.2.2.2")};
    struct addrinfo hints; memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    struct addrinfo *ai = build_ai(list, 2, &hints, "x.com", "443");
    CHECK(ai != nullptr);
    int n = 0; for (struct addrinfo *p = ai; p; p = p->ai_next) n++;
    CHECK(n == 4); // 2 ips x (stream,dgram) since socktype 0
    CHECK(ai->ai_family == AF_INET && ai->ai_socktype == SOCK_STREAM && ai->ai_protocol == IPPROTO_TCP);
    CHECK(((struct sockaddr_in *)ai->ai_addr)->sin_port == htons(443));
    free_ai(ai);
    hints.ai_socktype = SOCK_DGRAM; hints.ai_protocol = IPPROTO_UDP;
    ai = build_ai(list, 2, &hints, "x.com", "53");
    CHECK(ai != nullptr && ai->ai_next != nullptr && ai->ai_socktype == SOCK_DGRAM && ai->ai_protocol == IPPROTO_UDP);
    free_ai(ai);
    hints.ai_flags = AI_CANONNAME; hints.ai_socktype = 0; hints.ai_protocol = 0;
    ai = build_ai(list, 1, &hints, "x.com", nullptr);
    CHECK(ai && ai->ai_canonname && strcmp(ai->ai_canonname, "x.com") == 0 && ai->ai_next && ai->ai_next->ai_canonname == nullptr);
    free_ai(ai);
    CHECK(build_ai(list, 1, &hints, "x.com", "notaport") == nullptr);
    CHECK(build_ai(list, 1, &hints, "x.com", "70000") == nullptr);
    CHECK(build_ai(list, 0, &hints, "x.com", "80") == nullptr);

    // 5. skip_for_bypass
    CHECK(skip_for_bypass(nullptr, nullptr, nullptr) == true);
    CHECK(skip_for_bypass("", "80", nullptr) == true);
    CHECK(skip_for_bypass("1.2.3.4", "80", nullptr) == true);
    CHECK(skip_for_bypass("::1", "80", nullptr) == true);
    CHECK(skip_for_bypass("localhost", "80", nullptr) == true);
    CHECK(skip_for_bypass("foo.local", "80", nullptr) == true);
    CHECK(skip_for_bypass("singlelabel", "80", nullptr) == true);
    CHECK(skip_for_bypass("example.com", "80", nullptr) == false);
    // v9: named services like "http" are resolved via getservbyname and
    // carried through to the replaced result, so bypass applies.
    CHECK(skip_for_bypass("example.com", "http", nullptr) == false);
    CHECK(skip_for_bypass("example.com", "65536", nullptr) == true);
    CHECK(skip_for_bypass("example.com", "0", nullptr) == false);
    struct addrinfo h6; memset(&h6, 0, sizeof(h6)); h6.ai_family = AF_INET6;
    CHECK(skip_for_bypass("example.com", "80", &h6) == true);
    struct addrinfo hnum; memset(&hnum, 0, sizeof(hnum)); hnum.ai_family = AF_INET; hnum.ai_flags = AI_NUMERICHOST;
    CHECK(skip_for_bypass("example.com", "80", &hnum) == true);

    // 6. ipc_query over socketpair (v9: fd pool slot 0, FIXED 72-byte frames,
    //    2500ms deadline). Helpers reset the pool and build a valid frame.
    auto set_fd = [&](int fd) {
        for (int i = 0; i < MAX_COMPANION_FDS; i++) g_companion_fds[i].store(-1);
        g_companion_fds[0].store(fd);
        g_fd_count.store(1);
    };
    auto frame = [&](uint8_t *resp, uint32_t seq, int cnt, const uint32_t *ips) {
        memset(resp, 0, RESP_FRAME_LEN);
        uint32_t be = htonl(seq);              memcpy(resp, &be, 4);
        be = htonl(cnt > 0 ? (uint32_t)cnt : 0u); memcpy(resp + 4, &be, 4);
        for (int i = 0; i < cnt && i < (int)MAX_IPS_PER_QUERY; i++)
            memcpy(resp + 8 + i * 4, &ips[i], 4);
    };
    uint32_t out[16];

    // normal response -> two IPs returned
    int sv[2]; CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    set_fd(sv[0]);
    std::thread t1([&]{
        uint8_t req[300]; recv(sv[1], req, sizeof(req), 0);
        uint8_t resp[RESP_FRAME_LEN];
        uint32_t ips[2] = { inet_addr("9.9.9.9"), inet_addr("8.8.4.4") };
        frame(resp, ntohl(*(uint32_t*)req), 2, ips);
        send(sv[1], resp, RESP_FRAME_LEN, 0);
    });
    int c = ipc_query("ads.example.com", out, 16);
    t1.join();
    CHECK(c == 2 && out[0] == inet_addr("9.9.9.9") && out[1] == inet_addr("8.8.4.4"));

    // stale seq frame first, then correct seq -> stale skipped, good used
    set_fd(sv[0]);
    std::thread t2([&]{
        uint8_t req[300]; recv(sv[1], req, sizeof(req), 0);
        uint8_t resp[RESP_FRAME_LEN];
        uint32_t seq = ntohl(*(uint32_t*)req), ip = inet_addr("5.6.7.8");
        frame(resp, seq + 77, 1, &ip); send(sv[1], resp, RESP_FRAME_LEN, 0);
        frame(resp, seq,     1, &ip); send(sv[1], resp, RESP_FRAME_LEN, 0);
    });
    c = ipc_query("ads.example.com", out, 16);
    t2.join();
    CHECK(c == 1 && out[0] == inet_addr("5.6.7.8"));

    // corrupt count > 16 -> fd retired
    set_fd(sv[0]);
    std::thread t3([&]{
        uint8_t req[300]; recv(sv[1], req, sizeof(req), 0);
        uint8_t resp[RESP_FRAME_LEN];
        memset(resp, 0, RESP_FRAME_LEN);
        uint32_t be = htonl(ntohl(*(uint32_t*)req));
        memcpy(resp, &be, 4);
        be = htonl(999); memcpy(resp + 4, &be, 4);
        send(sv[1], resp, RESP_FRAME_LEN, 0);
    });
    c = ipc_query("ads.example.com", out, 16);
    t3.join();
    CHECK(c == -1 && g_companion_fds[0].load() == -1);
    close(sv[0]); close(sv[1]);

    // timeout with no reply -> fd kept (got==0, not retired), ~2500ms
    int sv2[2]; CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv2) == 0);
    set_fd(sv2[0]);
    int64_t t0 = now_ms();
    c = ipc_query("ads.example.com", out, 16);
    int64_t dt = now_ms() - t0;
    CHECK(c == -1 && g_companion_fds[0].load() == sv2[0]);
    CHECK(dt >= 2400 && dt <= 3200);
    close(sv2[0]); close(sv2[1]);

    // partial frame then EOF -> fd retired
    {
        int svb[2]; CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, svb) == 0);
        set_fd(svb[0]);
        std::thread tb([&]{
            uint8_t req[300]; recv(svb[1], req, sizeof(req), 0);
            uint8_t resp[8]; uint32_t seq = ntohl(*(uint32_t*)req), cnt = htonl(2);
            memcpy(resp, &seq, 4); memcpy(resp + 4, &cnt, 4);
            send(svb[1], resp, 8, 0); // header only, then close
            close(svb[1]);
        });
        c = ipc_query("ads.example.com", out, 16);
        tb.join();
        CHECK(c == -1 && g_companion_fds[0].load() == -1);
        close(svb[0]);
    }

    // max clamp: 2 IPs in frame but caller asks for 1
    int sv3[2]; CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv3) == 0);
    set_fd(sv3[0]);
    std::thread t4([&]{
        uint8_t req[300]; recv(sv3[1], req, sizeof(req), 0);
        uint8_t resp[RESP_FRAME_LEN];
        uint32_t ips[2] = { inet_addr("9.9.9.9"), inet_addr("8.8.4.4") };
        frame(resp, ntohl(*(uint32_t*)req), 2, ips);
        send(sv3[1], resp, RESP_FRAME_LEN, 0);
    });
    c = ipc_query("ads.example.com", out, 1);
    t4.join();
    CHECK(c == 1);
    close(sv3[0]); close(sv3[1]);

    for (int i = 0; i < MAX_COMPANION_FDS; i++) g_companion_fds[i].store(-1);
    g_fd_count.store(0);

    // 7. companion_handler: request/response round-trip with invalid host (DNS fails -> count 0)
    int c2[2]; CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, c2) == 0);
    std::thread t5([&]{
        uint8_t req[300]; uint32_t seq = htonl(7);
        memcpy(req, &seq, 4); memcpy(req + 4, "invalid..host", 14);
        send(c2[0], req, 18, 0);
        shutdown(c2[0], SHUT_WR);
    });
    companion_handler(c2[1]);
    uint8_t rhdr[8]; ssize_t rn = recv(c2[0], rhdr, 8, 0);
    CHECK(rn == 8 && ntohl(*(uint32_t*)rhdr) == 7 && ntohl(*(uint32_t*)(rhdr + 4)) == 0);
    t5.join();
    close(c2[0]);

    printf(fails ? "FAILED %d\n" : "ALL PASS\n", fails);
    return fails ? 1 : 0;
}
