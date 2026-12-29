/* SPDX-License-Identifier: Apache-2.0
 * Original Linux layout models. Default glibc time and file-offset widths,
 * with neither the time64 nor large-file switches on 32-bit x86.
 */
typedef intptr_t ssize_t;
typedef uintptr_t size_t;
typedef int32_t pid_t, clockid_t;
typedef uint32_t uid_t, gid_t, mode_t, socklen_t, in_addr_t;
typedef uint16_t in_port_t, sa_family_t;
typedef long time_t, suseconds_t, off_t, clock_t;
typedef unsigned long ino_t, nfds_t;
typedef int64_t off64_t;
typedef uint64_t ino64_t, dev_t;

struct timespec { time_t tv_sec; long tv_nsec; };
struct timeval { time_t tv_sec; suseconds_t tv_usec; };
struct itimerspec { struct timespec it_interval, it_value; };
struct iovec { void *iov_base; size_t iov_len; };
struct pollfd { int fd; short events, revents; };
struct sockaddr { sa_family_t sa_family; char sa_data[14]; };
struct sockaddr_un { sa_family_t sun_family; char sun_path[108]; };
struct in_addr { in_addr_t s_addr; };
struct sockaddr_in {
    sa_family_t sin_family;
    in_port_t sin_port;
    struct in_addr sin_addr;
    uint8_t sin_zero[8];
};
struct in6_addr {
    union { uint8_t s6_addr[16]; uint16_t words[8]; uint32_t dwords[4]; };
};
struct sockaddr_in6 {
    sa_family_t sin6_family;
    in_port_t sin6_port;
    uint32_t sin6_flowinfo;
    struct in6_addr sin6_addr;
    uint32_t sin6_scope_id;
};
struct msghdr {
    void *msg_name;
    socklen_t msg_namelen;
    struct iovec *msg_iov;
    size_t msg_iovlen;
    void *msg_control;
    size_t msg_controllen;
    int msg_flags;
};
struct cmsghdr { size_t cmsg_len; int cmsg_level, cmsg_type; };
