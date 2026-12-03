/* Test-only LD_PRELOAD fault: fail the mapped peer A backend bind, leave Iroh alone. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <netinet/in.h>
#include <sys/socket.h>

int bind(int fd, const struct sockaddr *address, socklen_t length)
{
    int (*real_bind)(int, const struct sockaddr *, socklen_t) = dlsym(RTLD_NEXT, "bind");
    if (length >= sizeof(struct sockaddr_in) && address->sa_family == AF_INET &&
        ((const struct sockaddr_in *) address)->sin_addr.s_addr == htonl(0x7f000111))
    {
        errno = EADDRNOTAVAIL;
        return -1;
    }
    return real_bind(fd, address, length);
}
