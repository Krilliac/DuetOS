#pragma once

/*
 * Cross-TU surface for the Linux BSD socket family. Handlers live
 * in syscall_socket.cpp and are dispatched from syscall.cpp's main
 * switch. The Win32 ws2_32 DLL reaches the same socket pool through
 * the native SYS_SOCKET_OP syscall (handler: kernel/syscall/syscall.cpp,
 * `case SYS_SOCKET_OP:`).
 *
 * Read / write / close on a socket fd dispatch through state==6
 * arms in syscall_io.cpp / syscall_file.cpp respectively.
 */

#include "util/types.h"

namespace duetos::subsystems::linux::internal
{

// AF_INET = 2, SOCK_STREAM = 1, SOCK_DGRAM = 2, SOCK_NONBLOCK = 0x800,
// SOCK_CLOEXEC = 0x80000. The handler masks off the upper SOCK_*
// flags before passing the type to the kernel socket layer.
i64 DoSocket(u64 domain, u64 type, u64 protocol);
i64 DoBind(u64 fd, u64 user_addr, u64 addrlen);
i64 DoListen(u64 fd, u64 backlog);
i64 DoAccept(u64 fd, u64 user_addr, u64 user_addrlen);
i64 DoAccept4(u64 fd, u64 user_addr, u64 user_addrlen, u64 flags);
i64 DoConnect(u64 fd, u64 user_addr, u64 addrlen);
i64 DoSendto(u64 fd, u64 user_buf, u64 len, u64 flags, u64 user_dest_addr, u64 addrlen);
i64 DoRecvfrom(u64 fd, u64 user_buf, u64 len, u64 flags, u64 user_src_addr, u64 user_addrlen);
i64 DoSendmsg(u64 fd, u64 user_msg, u64 flags);
i64 DoRecvmsg(u64 fd, u64 user_msg, u64 flags);
i64 DoShutdown(u64 fd, u64 how);
i64 DoGetsockname(u64 fd, u64 user_addr, u64 user_addrlen);
i64 DoGetpeername(u64 fd, u64 user_addr, u64 user_addrlen);
i64 DoSetsockopt(u64 fd, u64 level, u64 optname, u64 user_optval, u64 optlen);
i64 DoGetsockopt(u64 fd, u64 level, u64 optname, u64 user_optval, u64 user_optlen);
i64 DoSocketpair(u64 domain, u64 type, u64 protocol, u64 user_sv);

// SocketRead / SocketWrite — called from syscall_io.cpp's DoRead /
// DoWrite when state == 6. Honors OFD O_NONBLOCK when `nonblocking` is true.
i64 SocketFdRead(u32 idx, u64 user_dst, u64 len, bool nonblocking = false);
i64 SocketFdWrite(u32 idx, u64 user_src, u64 len, bool nonblocking = false);
// The same from a kernel buffer (sendfile). A blocking stream send returns
// only once all is sent, or with the count so far if it fails later.
i64 SocketFdSendKernel(u32 idx, const u8* data, u64 len, bool nonblocking);

// True when `fd` is a socket with SO_RCVTIMEO set. A receive on such a socket
// is never restarted after a signal (signal(7)).
bool SocketFdHasReceiveTimeout(::duetos::core::Process* p, u64 fd);

// Destroy callback of a socket's KFile: drops what is queued for the socket
// (SCM_RIGHTS) and its pool reference. May run nested inside itself, when a
// queued descriptor was the last one of another socket; the nested call only
// notes the socket and the outermost one releases it, so stack use is bounded.
// Task context, no spinlock held.
void SocketFdRelease(u32 idx);

// A reference to the KFile of socket `idx` was dropped and others may remain.
// When all that remain are queued in sockets nobody can receive from, the
// destroy callback would never run; this finds and releases them. Costs one
// load unless `idx` itself is in flight. Task context, no spinlock held.
void SocketFdHolderDropped(u32 idx);

// Non-blocking readiness probes for poll/select/epoll_wait.
bool SocketFdReadReady(u32 idx);
bool SocketFdWriteReady(u32 idx);
bool SocketFdHangup(u32 idx);
// Edge-trigger tokens (epoll_trigger.h) and EPOLLRDHUP: the peer has stopped
// sending, even if its last bytes are still unread.
void SocketFdPollTokens(u32 idx, u64* in, u64* out);
bool SocketFdPeerFinished(u32 idx);

} // namespace duetos::subsystems::linux::internal
