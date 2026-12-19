#include "build_main.cpp"
#include <cstdio>
extern "C" {
int shadowhook_init(int, bool) { return 0; }
int shadowhook_get_errno(void) { return 0; }
const char *shadowhook_to_errmsg(int) { return "stub"; }
void *shadowhook_hook_sym_name(const char *, const char *, void *, void **orig) { if (orig) *orig = nullptr; return nullptr; }
void shadowhook_pop_stack(void *) {}
}
int main(int argc, char **argv) {
    const char *host = argc > 1 ? argv[1] : "example.com";
    uint32_t ips[16];
    int n = query_udp_dns(host, ips, 16);
    printf("query_udp_dns(%s) = %d\n", host, n);
    for (int i = 0; i < n; i++) {
        struct in_addr a; a.s_addr = ips[i];
        printf("  %s\n", inet_ntoa(a));
    }
    return n > 0 ? 0 : 1;
}
