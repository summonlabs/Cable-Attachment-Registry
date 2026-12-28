// Cable Attachment Registry — portable blocking stream socket.
//
// Copyright 2026 Summon Software Labs.
// Licensed under the Apache License, Version 2.0.

#include "ipc/socket.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <utility>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace cable_registry::detail {
namespace {

#if defined(_WIN32)
constexpr std::intptr_t kInvalidSocket = static_cast<std::intptr_t>(INVALID_SOCKET);
using NativeSocket = SOCKET;
#else
constexpr std::intptr_t kInvalidSocket = -1;
using NativeSocket = int;
#endif

NativeSocket native_of(std::intptr_t handle) noexcept {
#if defined(_WIN32)
  return static_cast<NativeSocket>(handle);
#else
  return static_cast<NativeSocket>(handle);
#endif
}

Error socket_error(const char* operation) {
#if defined(_WIN32)
  return Error(ErrorCode::IoFailure,
               std::string(operation) + " failed (winsock error " + std::to_string(::WSAGetLastError()) + ")");
#else
  return Error(ErrorCode::IoFailure, std::string(operation) + " failed: " + std::strerror(errno));
#endif
}

void set_option(NativeSocket socket, int level, int name, int value) noexcept {
  ::setsockopt(socket, level, name, reinterpret_cast<const char*>(&value), sizeof(value));
}

/// Bytes handed to the operating system in one call.
constexpr std::size_t kMaxTransfer = 0x40000000u;

/// One send. A peer that is gone is an error, never a signal that ends the
/// process, and a call a signal interrupted is repeated.
std::ptrdiff_t send_some(NativeSocket socket, std::span<const std::byte> data) noexcept {
  const std::size_t chunk = std::min(data.size(), kMaxTransfer);
#if defined(_WIN32)
  return ::send(socket, reinterpret_cast<const char*>(data.data()), static_cast<int>(chunk), 0);
#else
#if defined(MSG_NOSIGNAL)
  constexpr int kFlags = MSG_NOSIGNAL;
#else
  constexpr int kFlags = 0;
#endif
  while (true) {
    const std::ptrdiff_t written = ::send(socket, data.data(), chunk, kFlags);
    if (written >= 0 || errno != EINTR) {
      return written;
    }
  }
#endif
}

/// One receive, repeated when a signal interrupted it.
std::ptrdiff_t receive_some(NativeSocket socket, std::span<std::byte> buffer) noexcept {
  const std::size_t chunk = std::min(buffer.size(), kMaxTransfer);
#if defined(_WIN32)
  return ::recv(socket, reinterpret_cast<char*>(buffer.data()), static_cast<int>(chunk), 0);
#else
  while (true) {
    const std::ptrdiff_t got = ::recv(socket, buffer.data(), chunk, 0);
    if (got >= 0 || errno != EINTR) {
      return got;
    }
  }
#endif
}

/// Whether the last call failed only because it would have had to wait.
bool would_block() noexcept {
#if defined(_WIN32)
  return ::WSAGetLastError() == WSAEWOULDBLOCK;
#else
  return errno == EAGAIN || errno == EWOULDBLOCK;
#endif
}

} // namespace

Outcome<void> initialise_sockets() {
#if defined(_WIN32)
  static std::once_flag once;
  static int result = 0;
  std::call_once(once, [] {
    WSADATA data = {};
    result = ::WSAStartup(MAKEWORD(2, 2), &data);
  });
  if (result != 0) {
    return make_error(ErrorCode::IoFailure, "WSAStartup failed with code " + std::to_string(result));
  }
#endif
  return Outcome<void>();
}

Socket::~Socket() {
  close();
}

Socket::Socket(Socket&& other) noexcept : handle_(other.handle_) {
  other.handle_ = kInvalidSocket;
}

Socket& Socket::operator=(Socket&& other) noexcept {
  if (this != &other) {
    close();
    handle_ = other.handle_;
    other.handle_ = kInvalidSocket;
  }
  return *this;
}

bool Socket::valid() const noexcept {
  return handle_ != kInvalidSocket;
}

void Socket::close() noexcept {
  if (!valid()) {
    return;
  }
#if defined(_WIN32)
  ::closesocket(native_of(handle_));
#else
  ::close(native_of(handle_));
#endif
  handle_ = kInvalidSocket;
}

void Socket::shutdown() noexcept {
  if (!valid()) {
    return;
  }
#if defined(_WIN32)
  ::shutdown(native_of(handle_), SD_BOTH);
#else
  ::shutdown(native_of(handle_), SHUT_RDWR);
#endif
}

void Socket::finish_sending() noexcept {
  if (!valid()) {
    return;
  }
#if defined(_WIN32)
  ::shutdown(native_of(handle_), SD_SEND);
#else
  ::shutdown(native_of(handle_), SHUT_WR);
#endif
}

Outcome<void> Socket::set_nonblocking() {
  if (!valid()) {
    return make_error(ErrorCode::Closed, "a closed socket cannot be configured");
  }
#if defined(_WIN32)
  u_long enabled = 1;
  if (::ioctlsocket(native_of(handle_), static_cast<long>(FIONBIO), &enabled) != 0) {
    return make_error(socket_error("ioctlsocket"));
  }
#else
  const int flags = ::fcntl(native_of(handle_), F_GETFL, 0);
  if (flags < 0 || ::fcntl(native_of(handle_), F_SETFL, flags | O_NONBLOCK) != 0) {
    return make_error(socket_error("fcntl"));
  }
#endif
  return Outcome<void>();
}

Outcome<Socket> Socket::connect(const std::string& host, std::uint16_t port) {
  Outcome<void> ready = initialise_sockets();
  if (!ready.has_value()) {
    return make_error<Socket>(ready.error());
  }

  addrinfo hints = {};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_protocol = IPPROTO_TCP;
  addrinfo* resolved = nullptr;
  const std::string service = std::to_string(port);
  if (::getaddrinfo(host.c_str(), service.c_str(), &hints, &resolved) != 0 || resolved == nullptr) {
    return make_error<Socket>(ErrorCode::IoFailure, "could not resolve " + host + ":" + service);
  }

  Socket result;
  for (addrinfo* candidate = resolved; candidate != nullptr; candidate = candidate->ai_next) {
    NativeSocket raw = ::socket(candidate->ai_family, candidate->ai_socktype, candidate->ai_protocol);
    if (raw == static_cast<NativeSocket>(kInvalidSocket)) {
      continue;
    }
    if (::connect(raw, candidate->ai_addr, static_cast<socklen_t>(candidate->ai_addrlen)) == 0) {
      set_option(raw, IPPROTO_TCP, 1 /* TCP_NODELAY */, 1);
#if defined(SO_NOSIGPIPE)
      set_option(raw, SOL_SOCKET, SO_NOSIGPIPE, 1);
#endif
      result.handle_ = static_cast<std::intptr_t>(raw);
      break;
    }
#if defined(_WIN32)
    ::closesocket(raw);
#else
    ::close(raw);
#endif
  }
  ::freeaddrinfo(resolved);
  if (!result.valid()) {
    return make_error<Socket>(ErrorCode::IoFailure, "could not connect to " + host + ":" + service);
  }
  return result;
}

Outcome<Socket> Socket::listen_on(const std::string& address,
                                  std::uint16_t port,
                                  std::uint32_t backlog,
                                  std::uint16_t& bound_port) {
  Outcome<void> ready = initialise_sockets();
  if (!ready.has_value()) {
    return make_error<Socket>(ready.error());
  }

  addrinfo hints = {};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_protocol = IPPROTO_TCP;
  hints.ai_flags = AI_PASSIVE;
  addrinfo* resolved = nullptr;
  const std::string service = std::to_string(port);
  const char* node = address.empty() ? nullptr : address.c_str();
  if (::getaddrinfo(node, service.c_str(), &hints, &resolved) != 0 || resolved == nullptr) {
    return make_error<Socket>(ErrorCode::IoFailure, "could not resolve bind address " + address);
  }

  NativeSocket raw = ::socket(resolved->ai_family, resolved->ai_socktype, resolved->ai_protocol);
  if (raw == static_cast<NativeSocket>(kInvalidSocket)) {
    ::freeaddrinfo(resolved);
    return make_error<Socket>(socket_error("socket"));
  }
#if defined(_WIN32)
  // SO_REUSEADDR on Windows lets a second socket bind a port that is still
  // listening; exclusive use makes that second bind fail instead.
  set_option(raw, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, 1);
#else
  set_option(raw, SOL_SOCKET, SO_REUSEADDR, 1);
#endif
  if (::bind(raw, resolved->ai_addr, static_cast<socklen_t>(resolved->ai_addrlen)) != 0) {
    const Error failure = socket_error("bind");
    ::freeaddrinfo(resolved);
#if defined(_WIN32)
    ::closesocket(raw);
#else
    ::close(raw);
#endif
    return make_error<Socket>(failure);
  }
  ::freeaddrinfo(resolved);

  if (::listen(raw, static_cast<int>(backlog)) != 0) {
    const Error failure = socket_error("listen");
#if defined(_WIN32)
    ::closesocket(raw);
#else
    ::close(raw);
#endif
    return make_error<Socket>(failure);
  }

  sockaddr_in bound = {};
  socklen_t bound_length = static_cast<socklen_t>(sizeof(bound));
  if (::getsockname(raw, reinterpret_cast<sockaddr*>(&bound), &bound_length) == 0) {
    bound_port = ntohs(bound.sin_port);
  }

  Socket result;
  result.handle_ = static_cast<std::intptr_t>(raw);
  return result;
}

Outcome<Socket> Socket::accept() {
  if (!valid()) {
    return make_error<Socket>(ErrorCode::Closed, "accept on a closed socket");
  }
  sockaddr_storage peer = {};
  socklen_t peer_length = static_cast<socklen_t>(sizeof(peer));
  NativeSocket raw = ::accept(native_of(handle_), reinterpret_cast<sockaddr*>(&peer), &peer_length);
  if (raw == static_cast<NativeSocket>(kInvalidSocket)) {
    return make_error<Socket>(socket_error("accept"));
  }
  set_option(raw, IPPROTO_TCP, 1 /* TCP_NODELAY */, 1);
#if defined(SO_NOSIGPIPE)
  set_option(raw, SOL_SOCKET, SO_NOSIGPIPE, 1);
#endif
  Socket result;
  result.handle_ = static_cast<std::intptr_t>(raw);
  return result;
}

Outcome<std::pair<Socket, Socket>> Socket::make_pair() {
  std::uint16_t port = 0;
  Outcome<Socket> listener = listen_on("127.0.0.1", 0, 1, port);
  if (!listener.has_value()) {
    return make_error<std::pair<Socket, Socket>>(listener.error());
  }
  Outcome<Socket> client = connect("127.0.0.1", port);
  if (!client.has_value()) {
    listener.value().close();
    return make_error<std::pair<Socket, Socket>>(client.error());
  }
  sockaddr_in own = {};
  socklen_t own_length = static_cast<socklen_t>(sizeof(own));
  if (::getsockname(native_of(client.value().handle_), reinterpret_cast<sockaddr*>(&own), &own_length) != 0) {
    return make_error<std::pair<Socket, Socket>>(socket_error("getsockname"));
  }
  while (true) {
    Outcome<Socket> server = listener.value().accept();
    if (!server.has_value()) {
      return make_error<std::pair<Socket, Socket>>(server.error());
    }
    // Any local process may connect to this port first. Its connection is not
    // the other end of this pair, and a wakeup sent to it would never arrive.
    sockaddr_in peer = {};
    socklen_t peer_length = static_cast<socklen_t>(sizeof(peer));
    if (::getpeername(native_of(server.value().handle_), reinterpret_cast<sockaddr*>(&peer), &peer_length) == 0 &&
        peer.sin_port == own.sin_port && peer.sin_addr.s_addr == own.sin_addr.s_addr) {
      return std::make_pair(std::move(client).value(), std::move(server).value());
    }
  }
}

Outcome<int> Socket::wait_readable(const Socket& first, const Socket& second) {
  if (!first.valid() || !second.valid()) {
    return make_error<int>(ErrorCode::Closed, "wait_readable on a closed socket");
  }
#if defined(_WIN32)
  fd_set readable;
  FD_ZERO(&readable);
  FD_SET(native_of(first.handle_), &readable);
  FD_SET(native_of(second.handle_), &readable);
  if (::select(0, &readable, nullptr, nullptr, nullptr) < 0) {
    return make_error<int>(socket_error("select"));
  }
  return FD_ISSET(native_of(first.handle_), &readable) != 0 ? 0 : 1;
#else
  // poll() instead of select(): a descriptor above FD_SETSIZE does not fit into
  // an fd_set, and a server with many connections has such descriptors.
  pollfd entries[2] = {};
  entries[0].fd = native_of(first.handle_);
  entries[0].events = POLLIN;
  entries[1].fd = native_of(second.handle_);
  entries[1].events = POLLIN;
  while (::poll(entries, 2, -1) < 0) {
    if (errno != EINTR) {
      return make_error<int>(socket_error("poll"));
    }
  }
  return entries[0].revents != 0 ? 0 : 1;
#endif
}

Outcome<void> Socket::wake() {
  const std::byte marker{1};
  return send_all(std::span<const std::byte>(&marker, 1));
}

Outcome<void> Socket::send_all(std::span<const std::byte> data) {
  if (!valid()) {
    return make_error(ErrorCode::Closed, "send on a closed socket");
  }
  std::size_t sent = 0;
  while (sent < data.size()) {
    const std::ptrdiff_t written = send_some(native_of(handle_), data.subspan(sent));
    if (written <= 0) {
      return make_error(socket_error("send"));
    }
    sent += static_cast<std::size_t>(written);
  }
  return Outcome<void>();
}

Outcome<void> Socket::receive_exact(std::span<std::byte> buffer) {
  if (!valid()) {
    return make_error(ErrorCode::Closed, "receive on a closed socket");
  }
  std::size_t received = 0;
  while (received < buffer.size()) {
    const std::ptrdiff_t got = receive_some(native_of(handle_), buffer.subspan(received));
    if (got == 0) {
      return make_error(ErrorCode::Closed, "the peer closed the connection");
    }
    if (got < 0) {
      return make_error(socket_error("recv"));
    }
    received += static_cast<std::size_t>(got);
  }
  return Outcome<void>();
}

Outcome<bool> Socket::wait_ready(const Socket& socket, bool for_read, int timeout_ms) {
  if (!socket.valid()) {
    return make_error<bool>(ErrorCode::Closed, "wait on a closed socket");
  }
#if defined(_WIN32)
  fd_set readable;
  fd_set writable;
  FD_ZERO(&readable);
  FD_ZERO(&writable);
  if (for_read) {
    FD_SET(native_of(socket.handle_), &readable);
  } else {
    FD_SET(native_of(socket.handle_), &writable);
  }
  timeval timeout = {};
  timeout.tv_sec = timeout_ms / 1000;
  timeout.tv_usec = static_cast<long>((timeout_ms % 1000) * 1000);
  const int ready = ::select(0, for_read ? &readable : nullptr, for_read ? nullptr : &writable, nullptr, &timeout);
  if (ready < 0) {
    return make_error<bool>(socket_error("select"));
  }
  return ready > 0;
#else
  pollfd entry = {};
  entry.fd = native_of(socket.handle_);
  entry.events = static_cast<short>(for_read ? POLLIN : POLLOUT);
  const int ready = ::poll(&entry, 1, timeout_ms);
  if (ready < 0 && errno != EINTR) {
    return make_error<bool>(socket_error("poll"));
  }
  return ready > 0;
#endif
}

Outcome<void> Socket::send_all(std::span<const std::byte> data, const std::atomic<bool>& stop, int poll_ms) {
  if (!valid()) {
    return make_error(ErrorCode::Closed, "send on a closed socket");
  }
  std::size_t sent = 0;
  while (sent < data.size()) {
    const Outcome<bool> ready = wait_ready(*this, false, poll_ms);
    if (!ready.has_value()) {
      return make_error(ready.error());
    }
    if (!ready.value()) {
      if (stop.load()) {
        return make_error(ErrorCode::Closed, "the server is stopping");
      }
      continue;
    }
    const std::ptrdiff_t written = send_some(native_of(handle_), data.subspan(sent));
    if (written < 0 && would_block()) {
      if (stop.load()) {
        return make_error(ErrorCode::Closed, "the server is stopping");
      }
      continue;
    }
    if (written <= 0) {
      return make_error(socket_error("send"));
    }
    sent += static_cast<std::size_t>(written);
  }
  return Outcome<void>();
}

Outcome<void> Socket::receive_exact(std::span<std::byte> buffer, const std::atomic<bool>& stop, int poll_ms) {
  if (!valid()) {
    return make_error(ErrorCode::Closed, "receive on a closed socket");
  }
  std::size_t received = 0;
  while (received < buffer.size()) {
    if (stop.load()) {
      return make_error(ErrorCode::Closed, "the server is stopping");
    }
    const Outcome<bool> ready = wait_ready(*this, true, poll_ms);
    if (!ready.has_value()) {
      return make_error(ready.error());
    }
    if (!ready.value()) {
      continue;
    }
    const std::ptrdiff_t got = receive_some(native_of(handle_), buffer.subspan(received));
    if (got == 0) {
      return make_error(ErrorCode::Closed, "the peer closed the connection");
    }
    if (got < 0 && would_block()) {
      continue;
    }
    if (got < 0) {
      return make_error(socket_error("recv"));
    }
    received += static_cast<std::size_t>(got);
  }
  return Outcome<void>();
}

} // namespace cable_registry::detail
