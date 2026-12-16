/* Managed by clamshield. Explicit nameserver, native libc retry/timeout policy. */
#define _DEFAULT_SOURCE
#include <arpa/inet.h>
#include <netdb.h>
#include <resolv.h>
#include <stdlib.h>
#include <string.h>

int cs_dns_query(const char *server, int port, const char *name, int kind,
                 unsigned char *answer, int capacity, int *error) {
    struct __res_state original = {0}, state = {0};
    struct in_addr v4;
    struct in6_addr v6;
    *error = NO_RECOVERY;
    if (port < 1 || port > 65535 || (kind != ns_t_a && kind != ns_t_ns)) return -1;
    int ipv4 = inet_pton(AF_INET, server, &v4) == 1;
    if (!ipv4 && inet_pton(AF_INET6, server, &v6) != 1) return -1;
    if (res_ninit(&original) != 0) return -1;
    state.retrans = original.retrans;
    state.retry = original.retry;
    state.options = original.options | RES_INIT;
    state.ndots = original.ndots;
    res_nclose(&original);
    state.nscount = 1;
    state._vcsock = -1;
    for (int i = 0; i < MAXNS; ++i) state._u._ext.nssocks[i] = -1;
    if (ipv4) {
        state.nsaddr_list[0].sin_family = AF_INET;
        state.nsaddr_list[0].sin_port = htons(port);
        state.nsaddr_list[0].sin_addr = v4;
    } else {
        struct sockaddr_in6 *address = calloc(1, sizeof(*address));
        if (!address) return -1;
        address->sin6_family = AF_INET6;
        address->sin6_port = htons(port);
        address->sin6_addr = v6;
        state._u._ext.nsaddrs[0] = address;
        state._u._ext.nscount6 = 1;
    }
    int size = res_nquery(&state, name, ns_c_in, kind, answer, capacity);
    *error = state.res_h_errno;
    res_nclose(&state);
    return size;
}
