#include <sys/socket.h>
#include <sys/uio.h>
#include <netdb.h>
#include <errno.h>
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>
#include <netinet/in.h>
#include <dns_sd.h>

typedef void (*Hook)(void *, void *, void **);
static int internet(int family) { return family == AF_INET || family == AF_INET6; }
static int blocked(int fd) {
    struct sockaddr_storage a; socklen_t n = sizeof(a); int saved = errno;
    int r = getsockname(fd, (struct sockaddr *)&a, &n);
    errno = saved; return r == 0 && internet(a.ss_family);
}
static int deny(void) { errno = ENETDOWN; return -1; }
static int (*orig_socket)(int,int,int);
static int off_socket(int f,int t,int p) { return internet(f) ? deny() : orig_socket(f,t,p); }
#define FDHOOK(ret,name,args,call) static ret (*orig_##name) args; static ret off_##name args { if (blocked(fd)) return deny(); return orig_##name call; }
FDHOOK(int,connect,(int fd,const struct sockaddr *a,socklen_t n),(fd,a,n))
FDHOOK(int,bind,(int fd,const struct sockaddr *a,socklen_t n),(fd,a,n))
FDHOOK(int,listen,(int fd,int n),(fd,n))
FDHOOK(int,accept,(int fd,struct sockaddr *a,socklen_t *n),(fd,a,n))
FDHOOK(ssize_t,send,(int fd,const void *b,size_t n,int f),(fd,b,n,f))
FDHOOK(ssize_t,recv,(int fd,void *b,size_t n,int f),(fd,b,n,f))
FDHOOK(ssize_t,sendto,(int fd,const void *b,size_t n,int f,const struct sockaddr *a,socklen_t l),(fd,b,n,f,a,l))
FDHOOK(ssize_t,recvfrom,(int fd,void *b,size_t n,int f,struct sockaddr *a,socklen_t *l),(fd,b,n,f,a,l))
FDHOOK(ssize_t,sendmsg,(int fd,const struct msghdr *m,int f),(fd,m,f))
FDHOOK(ssize_t,recvmsg,(int fd,struct msghdr *m,int f),(fd,m,f))
FDHOOK(ssize_t,read,(int fd,void *b,size_t n),(fd,b,n))
FDHOOK(ssize_t,write,(int fd,const void *b,size_t n),(fd,b,n))
FDHOOK(ssize_t,readv,(int fd,const struct iovec *v,int n),(fd,v,n))
FDHOOK(ssize_t,writev,(int fd,const struct iovec *v,int n),(fd,v,n))
FDHOOK(int,connectx,(int fd,const sa_endpoints_t *e,sae_associd_t a,unsigned int flags,const struct iovec *v,unsigned int cnt,size_t *len,sae_connid_t *cid),(fd,e,a,flags,v,cnt,len,cid))
static int (*orig_getaddrinfo)(const char *,const char *,const struct addrinfo *,struct addrinfo **);
static int off_getaddrinfo(const char *n,const char *s,const struct addrinfo *h,struct addrinfo **r) { (void)n;(void)s;(void)h; if(r)*r=NULL; return EAI_AGAIN; }
static DNSServiceErrorType (*orig_DNSServiceGetAddrInfo)(DNSServiceRef *,DNSServiceFlags,uint32_t,DNSServiceProtocol,const char *,DNSServiceGetAddrInfoReply,void *);
static DNSServiceErrorType off_DNSServiceGetAddrInfo(DNSServiceRef *r,DNSServiceFlags f,uint32_t i,DNSServiceProtocol p,const char *h,DNSServiceGetAddrInfoReply cb,void *c) { (void)r;(void)f;(void)i;(void)p;(void)h;(void)cb;(void)c; return kDNSServiceErr_ServiceNotRunning; }
#define INSTALL(n) do { void *p=dlsym(RTLD_DEFAULT,#n); if(p) { hook(p,(void *)off_##n,(void **)&orig_##n); fprintf(stderr,"[LCOffline] installed %s\n",#n); } else fprintf(stderr,"[LCOffline] missing %s\n",#n); } while(0)
__attribute__((constructor)) static void start(void) {
    Hook hook=(Hook)dlsym(RTLD_DEFAULT,"MSHookFunction");
    if(!hook) { fprintf(stderr,"[LCOffline] ERROR: MSHookFunction unavailable; blocker inactive\n"); return; }
    INSTALL(socket); INSTALL(connect); INSTALL(connectx); INSTALL(bind); INSTALL(listen); INSTALL(accept);
    INSTALL(send); INSTALL(recv); INSTALL(sendto); INSTALL(recvfrom); INSTALL(sendmsg); INSTALL(recvmsg);
    INSTALL(getaddrinfo); INSTALL(DNSServiceGetAddrInfo);
    INSTALL(read); INSTALL(write); INSTALL(readv); INSTALL(writev);
    fprintf(stderr,"[LCOffline] v0.1 installation attempted\n");
}
