/* Fixture-only bounded UDP delay proxy. No host routing/firewall changes. */
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#define FLOWS 8
#define QUEUE 4096
#define PACKET 2048
struct packet { unsigned char data[PACKET]; size_t len; int fd; struct sockaddr_in to; int64_t due; };
static struct packet queue[QUEUE];
static int64_t now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (int64_t)t.tv_sec*1000000+t.tv_nsec/1000; }
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    int delay = atoi(argv[1]); if (delay < 0 || delay > 100) return 2;
    int listener = socket(AF_INET, SOCK_DGRAM|SOCK_NONBLOCK, 0);
    struct sockaddr_in local = {.sin_family=AF_INET, .sin_port=htons(7433), .sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    struct sockaddr_in server = local; server.sin_port=htons(7432);
    if (listener < 0 || bind(listener,(void*)&local,sizeof local)) { perror("bind"); return 1; }
    struct pollfd fds[FLOWS+1] = {{.fd=listener,.events=POLLIN}};
    struct sockaddr_in clients[FLOWS]; int flows=0; size_t head=0,tail=0,count=0; unsigned long drops=0;
    for (;;) {
        int wait = count ? (int)((queue[head].due-now()+999)/1000) : 100;
        if (wait < 0) wait=0;
        if (poll(fds,flows+1,wait)<0 && errno!=EINTR) return 1;
        for(int i=0;i<=flows;i++) if(fds[i].revents&POLLIN) {
            unsigned char buf[PACKET]; struct sockaddr_in from; socklen_t len=sizeof from;
            ssize_t n=recvfrom(fds[i].fd,buf,sizeof buf,MSG_TRUNC,(void*)&from,&len);
            if(n<0) continue;
            if(n>PACKET) { fprintf(stderr,"oversized UDP packet\n"); return 1; }
            int fd=listener; struct sockaddr_in to;
            if(i==0) {
                int j; for(j=0;j<flows;j++) if(!memcmp(&from,&clients[j],sizeof from)) break;
                if(j==flows) {
                    if(flows==FLOWS) { fprintf(stderr,"flow limit\n"); return 1; }
                    clients[j]=from; fds[j+1].fd=socket(AF_INET,SOCK_DGRAM|SOCK_NONBLOCK,0); fds[j+1].events=POLLIN; flows++;
                }
                fd=fds[j+1].fd; to=server;
            } else to=clients[i-1];
            if(count==QUEUE) { fprintf(stderr,"queue overflow %lu\n",++drops); return 1; }
            struct packet *p=&queue[tail]; memcpy(p->data,buf,n); p->len=n; p->fd=fd; p->to=to; p->due=now()+delay*1000;
            tail=(tail+1)%QUEUE; count++;
        }
        while(count && queue[head].due<=now()) {
            struct packet *p=&queue[head]; if(sendto(p->fd,p->data,p->len,0,(void*)&p->to,sizeof p->to)!=(ssize_t)p->len) {perror("sendto");return 1;}
            head=(head+1)%QUEUE;count--;
        }
    }
}
