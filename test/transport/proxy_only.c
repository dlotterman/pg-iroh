/* Fixture-only: prevent the forwarder probing the real server around UDP proxy. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <sys/socket.h>
static int blocked(const struct sockaddr *a) {
    if (!a) return 0;
    if(a->sa_family==AF_INET) return ((const struct sockaddr_in*)a)->sin_port==htons(7432);
    if(a->sa_family==AF_INET6) return ((const struct sockaddr_in6*)a)->sin6_port==htons(7432);
    return 0;
}
ssize_t sendmsg(int fd,const struct msghdr *m,int flags) {
    if(blocked(m->msg_name)) {errno=EHOSTUNREACH;return -1;}
    ssize_t (*real)(int,const struct msghdr*,int)=dlsym(RTLD_NEXT,"sendmsg");return real(fd,m,flags);
}
int sendmmsg(int fd,struct mmsghdr *m,unsigned n,int flags) {
    for(unsigned i=0;i<n;i++) if(blocked(m[i].msg_hdr.msg_name)) {errno=EHOSTUNREACH;return -1;}
    int (*real)(int,struct mmsghdr*,unsigned,int)=dlsym(RTLD_NEXT,"sendmmsg");return real(fd,m,n,flags);
}
ssize_t sendto(int fd,const void *b,size_t n,int flags,const struct sockaddr *a,socklen_t len) {
    if(blocked(a)) {errno=EHOSTUNREACH;return -1;}
    ssize_t (*real)(int,const void*,size_t,int,const struct sockaddr*,socklen_t)=dlsym(RTLD_NEXT,"sendto");return real(fd,b,n,flags,a,len);
}
