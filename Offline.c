#include <sys/socket.h>
#include <sys/uio.h>
#include <netdb.h>
#include <errno.h>
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>
#include <netinet/in.h>
#include <dns_sd.h>

#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <string.h>
#include <stdlib.h>
#include <limits.h>
#include <stdbool.h>
#include <stdarg.h>
#include "fishhook.h"
static char logpath[PATH_MAX];
static void logmsg(const char *fmt, ...) { int saved=errno; FILE *f=logpath[0]?fopen(logpath,"a"):NULL; va_list ap; va_start(ap,fmt); if(f){vfprintf(f,fmt,ap); fclose(f);} else vfprintf(stderr,fmt,ap); va_end(ap); errno=saved; }
static int internet(int family) { return family == AF_INET || family == AF_INET6; }
static int blocked(int fd) {
    struct sockaddr_storage a; socklen_t n = sizeof(a); int saved = errno;
    int r = getsockname(fd, (struct sockaddr *)&a, &n);
    errno = saved; return r == 0 && internet(a.ss_family);
}
static int deny(void) { static unsigned count; if (__atomic_fetch_add(&count,1,__ATOMIC_RELAXED)<30) logmsg("blocked socket operation\n"); errno = ENETDOWN; return -1; }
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

static int off_getaddrinfo(const char *n,const char *s,const struct addrinfo *h,struct addrinfo **r) { (void)n;(void)s;(void)h; if(r)*r=NULL; logmsg("blocked getaddrinfo\n"); return EAI_AGAIN; }

static DNSServiceErrorType off_DNSServiceGetAddrInfo(DNSServiceRef *r,DNSServiceFlags f,uint32_t i,DNSServiceProtocol p,const char *h,DNSServiceGetAddrInfoReply cb,void *c) { (void)r;(void)f;(void)i;(void)p;(void)h;(void)cb;(void)c; return kDNSServiceErr_ServiceNotRunning; }

// Resolve originals once, never from potentially lazy import slots.
#define BIND(n) {#n,(void *)off_##n,NULL}
#define RESOLVE(n) do { orig_##n=dlsym(RTLD_DEFAULT,#n); if(!orig_##n){logmsg("missing original: %s\n",#n);return;} } while(0)
static struct rebinding bindings[]={BIND(socket),BIND(connect),BIND(bind),BIND(listen),BIND(accept),BIND(send),BIND(recv),BIND(sendto),BIND(recvfrom),BIND(getaddrinfo)};
static void image_added(const struct mach_header *h,intptr_t slide){
    Dl_info info={0};
    if(!dladdr(h,&info)||!info.dli_fname) return;
    const char *path=info.dli_fname;
    if(!strstr(path,"/Applications/") || !strstr(path,".app/")) return;
    if(h->magic!=MH_MAGIC_64 || (h->cpusubtype & 0x00ffffff)==2){logmsg("skip unsupported image: %s\n",path);return;}
    logmsg("rebinding %s\n",path);
    int rc=rebind_symbols_image((void *)h,slide,bindings,sizeof(bindings)/sizeof(bindings[0]));
    logmsg("rebind returned %d (not a match count)\n",rc);
}
__attribute__((constructor)) static void start(void){
    Dl_info info={0};
    if(dladdr((void *)start,&info)&&info.dli_fname){
        snprintf(logpath,sizeof(logpath),"%s",info.dli_fname);
        char *slash=strrchr(logpath,'/');
        if(slash) snprintf(slash+1,sizeof(logpath)-(size_t)(slash+1-logpath),"LCOffline.log"); else logpath[0]=0;
    }
    logmsg("\nLCOffline 0.1.1 starting\n");
    RESOLVE(socket); RESOLVE(connect); RESOLVE(bind); RESOLVE(listen); RESOLVE(accept);
    RESOLVE(send); RESOLVE(recv); RESOLVE(sendto); RESOLVE(recvfrom);
    _dyld_register_func_for_add_image(image_added);
    logmsg("image callback registered\n");
}
