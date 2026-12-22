/*
 * connect_hook.c - LD_PRELOAD shim to redirect the guest's outbound TLS to a
 * local test server, for exercising the TLS stack end-to-end without a public
 * HTTPS peer.
 *
 * QEMU user-mode (SLIRP) networking opens a real host socket for each guest
 * outbound connection, so overriding libc connect() in the QEMU process
 * reroutes guest traffic at the host level - no guest image change, no root,
 * no /etc/hosts, no iptables. Any guest connection to TCP :443 is sent to
 * 127.0.0.1:4433 instead, where a local `openssl s_server` presents a test
 * certificate. Used to drive the phone's own schannel clients (e.g. the OS
 * background services) against a GCM-only server and confirm the full
 * handshake completes.
 *
 *   gcc -shared -fPIC -o connect_hook.so connect_hook.c -ldl
 *   LD_PRELOAD=./connect_hook.so ./scripts/run-wp81.sh -d overlay.qcow2 -p
 *
 * Adjust the port/target below to taste.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <string.h>
#include <stdio.h>

typedef int (*connect_t)(int, const struct sockaddr *, socklen_t);

int connect(int fd, const struct sockaddr *addr, socklen_t len) {
    static connect_t real = NULL;
    if (!real) real = (connect_t)dlsym(RTLD_NEXT, "connect");
    if (addr && addr->sa_family == AF_INET) {
        struct sockaddr_in *in = (struct sockaddr_in *)addr;
        if (ntohs(in->sin_port) == 443) {
            struct sockaddr_in r;
            memset(&r, 0, sizeof(r));
            r.sin_family = AF_INET;
            r.sin_port = htons(4433);
            r.sin_addr.s_addr = inet_addr("127.0.0.1");
            fprintf(stderr, "[connect_hook] :443 -> 127.0.0.1:4433\n");
            return real(fd, (struct sockaddr *)&r, sizeof(r));
        }
    }
    return real(fd, addr, len);
}
