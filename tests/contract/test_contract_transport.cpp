// Cable Attachment Registry — what the transport and the daemon promise.
//
// Copyright 2026 Summon Software Labs.
// Licensed under the Apache License, Version 2.0.

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "cable_registry/cable_attachment_registry.hpp"
#include "support/registry_fixture.hpp"
#include "support/test_harness.hpp"
#include "support/test_process.hpp"

using namespace cable_registry;
using namespace crtest;

namespace {

constexpr std::uint32_t kFrameBound = 1u << 20;

void require(bool condition, const char* what) {
  if (!condition) {
    ::crtest::fail(__FILE__, __LINE__, what);
  }
}

/// A plain loopback connection: the peer that is not our client or our server.
class Wire {
 public:
#if defined(_WIN32)
  using Native = SOCKET;
  static constexpr Native kNone = INVALID_SOCKET;
#else
  using Native = int;
  static constexpr Native kNone = -1;
#endif

  Wire() {
#if defined(_WIN32)
    WSADATA data = {};
    require(::WSAStartup(MAKEWORD(2, 2), &data) == 0, "the socket layer did not start");
#endif
  }
  ~Wire() { close(); }
  Wire(const Wire&) = delete;
  Wire& operator=(const Wire&) = delete;

  void connect(std::uint16_t port) {
    socket_ = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    const sockaddr_in address = loopback(port);
    require(socket_ != kNone, "no socket");
    require(::connect(socket_, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0,
            "the raw connection was refused");
  }

  /// Listens on an ephemeral loopback port and returns it.
  std::uint16_t listen() {
    socket_ = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in address = loopback(0);
    require(socket_ != kNone, "no socket");
    require(::bind(socket_, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0 &&
                ::listen(socket_, 4) == 0,
            "the raw listener did not start");
    socklen_t length = static_cast<socklen_t>(sizeof(address));
    require(::getsockname(socket_, reinterpret_cast<sockaddr*>(&address), &length) == 0, "no bound port");
    return ntohs(address.sin_port);
  }

  bool accept_from(const Wire& listener) {
    socket_ = ::accept(listener.socket_, nullptr, nullptr);
    return socket_ != kNone;
  }

  bool send(std::span<const std::byte> data) {
    while (!data.empty()) {
      const char* first = reinterpret_cast<const char*>(data.data());
#if defined(_WIN32)
      const std::ptrdiff_t sent = ::send(socket_, first, static_cast<int>(data.size()), 0);
#else
      const std::ptrdiff_t sent = ::send(socket_, first, data.size(), MSG_NOSIGNAL);
#endif
      if (sent <= 0) {
        return false;
      }
      data = data.subspan(static_cast<std::size_t>(sent));
    }
    return true;
  }

  bool receive(std::span<std::byte> data) {
    while (!data.empty()) {
      char* first = reinterpret_cast<char*>(data.data());
#if defined(_WIN32)
      const std::ptrdiff_t got = ::recv(socket_, first, static_cast<int>(data.size()), 0);
#else
      const std::ptrdiff_t got = ::recv(socket_, first, data.size(), 0);
#endif
      if (got <= 0) {
        return false;
      }
      data = data.subspan(static_cast<std::size_t>(got));
    }
    return true;
  }

  /// The next whole frame, or false when the stream ended first.
  bool receive_frame(ipc::Frame& out) {
    std::vector<std::byte> bytes(ipc::kFrameHeaderBytes);
    if (!receive(bytes)) {
      return false;
    }
    std::uint32_t payload = 0;
    if (!ipc::decode_frame_header(bytes, 64u << 20, out.type, out.request_id, payload).has_value()) {
      return false;
    }
    bytes.resize(ipc::kFrameHeaderBytes + payload);
    if (payload != 0 && !receive(std::span<std::byte>(bytes).subspan(ipc::kFrameHeaderBytes))) {
      return false;
    }
    const Outcome<ipc::Frame> frame = ipc::decode_frame(bytes, 64u << 20);
    if (!frame.has_value()) {
      return false;
    }
    out = frame.value();
    return true;
  }

  void close() {
    if (socket_ == kNone) {
      return;
    }
#if defined(_WIN32)
    ::closesocket(socket_);
#else
    ::close(socket_);
#endif
    socket_ = kNone;
  }

 private:
  static sockaddr_in loopback(std::uint16_t port) {
    sockaddr_in address = {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);
    return address;
  }

  Native socket_ = kNone;
};

/// A server of the test's own making: it greets the client and then answers
/// each request with the frame the case hands out.
class ScriptedServer {
 public:
  using Answer = std::function<std::vector<std::byte>(const ipc::Frame& request, int count)>;

  explicit ScriptedServer(Answer answer, std::uint64_t greeting_id = 0) {
    port_ = listener_.listen();
    thread_ = std::thread([this, answer = std::move(answer), greeting_id] {
      Wire peer;
      ipc::Frame request;
      if (!peer.accept_from(listener_) || !peer.receive_frame(request)) {
        return;
      }
      ipc::Hello hello;
      hello.protocol_version = kProtocolVersion;
      hello.max_payload_bytes = kFrameBound;
      hello.identity = "scripted";
      peer.send(ipc::encode_frame(ipc::MessageType::HelloAck, greeting_id, ipc::encode_hello(hello, Limits{}),
                                  kFrameBound));
      for (int count = 1; peer.receive_frame(request); ++count) {
        peer.send(answer(request, count));
      }
    });
  }
  ~ScriptedServer() { thread_.join(); }
  ScriptedServer(const ScriptedServer&) = delete;
  ScriptedServer& operator=(const ScriptedServer&) = delete;

  [[nodiscard]] std::uint16_t port() const noexcept { return port_; }

 private:
  Wire listener_;
  std::uint16_t port_ = 0;
  std::thread thread_;
};

Outcome<std::unique_ptr<ipc::Client>> try_connect(std::uint16_t port) {
  ipc::ClientOptions options;
  options.port = port;
  return ipc::Client::Connect(options);
}

std::unique_ptr<ipc::Client> connect(std::uint16_t port) {
  Outcome<std::unique_ptr<ipc::Client>> client = try_connect(port);
  if (!client.has_value()) {
    ::crtest::fail(__FILE__, __LINE__, "client connect failed: " + client.error().describe());
  }
  return std::move(client).value();
}

std::unique_ptr<ipc::Server> serve(Registry& registry, const ipc::ServerOptions& options = {}) {
  Outcome<std::unique_ptr<ipc::Server>> server = ipc::Server::Start(registry, options);
  if (!server.has_value()) {
    ::crtest::fail(__FILE__, __LINE__, "server start failed: " + server.error().describe());
  }
  return std::move(server).value();
}

std::vector<std::byte> digest_payload() {
  Encoder encoder;
  const std::vector<std::byte> bytes(32, std::byte{7});
  encoder.bytes(bytes);
  return encoder.take();
}

std::vector<std::byte> failure_frame(std::uint64_t request_id, std::uint16_t code) {
  Encoder encoder;
  encoder.u16(code);
  encoder.string("told by the test", 256);
  return ipc::encode_frame(ipc::MessageType::Failure, request_id, encoder.view(), kFrameBound);
}

ErrorCode code_of(const ipc::Frame& failure) {
  Decoder decoder(failure.payload);
  std::uint16_t code = 0;
  if (failure.type != ipc::MessageType::Failure || !decoder.u16(code)) {
    return ErrorCode::Ok;
  }
  return static_cast<ErrorCode>(code);
}

/// Registers one endpoint with many ports and @p objects cables.
void fill(Fixture& fixture, std::uint32_t objects, std::uint32_t ports) {
  Stream source{source_id(700), Authority{AuthorityClass::Observed, 1}};
  fixture.open(source, "filler");
  fixture.ingest(source.make(RegisterEndpointPayload{make_endpoint(endpoint_id(700), "sw-700", ports)}));
  for (std::uint32_t index = 0; index < objects; ++index) {
    fixture.ingest(source.make(
        RegisterObjectPayload{make_object(object_id(70000 + index), "a cable with a long label " + std::to_string(index))}));
  }
}

void rest_a_moment() {
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
}

}  // namespace

CR_TEST_CASE(contract, a_damaged_request_payload_changes_nothing) {
  Fixture fixture;
  const std::unique_ptr<ipc::Server> server = serve(*fixture);

  Encoder encoder;
  const Stream source{source_id(701), Authority{AuthorityClass::Observed, 1}};
  encode_source_descriptor(encoder, source.descriptor("publisher"), Limits{});
  encoder.u64(1);
  std::vector<std::byte> frame =
      ipc::encode_frame(ipc::MessageType::OpenSession, 5, encoder.view(), kFrameBound);
  // One bit of the source identity: still a well formed request, for another source.
  frame[ipc::kFrameHeaderBytes] ^= std::byte{1};

  Wire peer;
  peer.connect(server->port());
  CR_CHECK(peer.send(frame));
  ipc::Frame answer;
  CR_CHECK(peer.receive_frame(answer));
  CR_CHECK(answer.type == ipc::MessageType::Failure);
  CR_CHECK_EQ(answer.request_id, std::uint64_t{5});
  CR_CHECK(code_of(answer) == ErrorCode::ProtocolViolation);
  CR_CHECK_EQ(fixture->Stats().sources, std::uint64_t{0});
  CR_CHECK_EQ(server->stats().frames_rejected, std::uint64_t{1});
}

CR_TEST_CASE(contract, a_damaged_reply_payload_is_not_an_answer) {
  const ScriptedServer server([](const ipc::Frame& request, int) {
    std::vector<std::byte> frame =
        ipc::encode_frame(ipc::MessageType::DigestAck, request.request_id, digest_payload(), kFrameBound);
    frame.back() ^= std::byte{1};
    return frame;
  });
  const std::unique_ptr<ipc::Client> client = connect(server.port());
  const Outcome<Digest256> digest = client->GraphDigest();
  CR_CHECK(!digest.has_value());
  CR_CHECK(digest.error().code() == ErrorCode::ProtocolViolation);
}

CR_TEST_CASE(contract, a_client_does_not_go_on_after_a_broken_exchange) {
  const ScriptedServer server([](const ipc::Frame& request, int count) {
    // The first reply answers another question, the second one is right.
    return ipc::encode_frame(ipc::MessageType::DigestAck, count == 1 ? request.request_id + 1 : request.request_id,
                             digest_payload(), kFrameBound);
  });
  const std::unique_ptr<ipc::Client> client = connect(server.port());
  const Outcome<Digest256> first = client->GraphDigest();
  CR_CHECK(!first.has_value());
  CR_CHECK(first.error().code() == ErrorCode::ProtocolViolation);
  // What the client reads next on this stream was sent for the first request.
  const Outcome<Digest256> second = client->GraphDigest();
  CR_CHECK(!second.has_value());
  CR_CHECK(second.error().code() == ErrorCode::Closed);
}

CR_TEST_CASE(contract, a_greeting_for_another_request_is_refused) {
  const ScriptedServer server([](const ipc::Frame&, int) { return std::vector<std::byte>{}; }, 9);
  const Outcome<std::unique_ptr<ipc::Client>> client = try_connect(server.port());
  CR_CHECK(!client.has_value());
  CR_CHECK(client.error().code() == ErrorCode::ProtocolViolation);
}

CR_TEST_CASE(contract, every_error_code_travels_and_ok_is_no_failure) {
  const ScriptedServer server([](const ipc::Frame& request, int count) {
    return failure_frame(request.request_id,
                         static_cast<std::uint16_t>(count == 1 ? ErrorCode::Internal : ErrorCode::Ok));
  });
  const std::unique_ptr<ipc::Client> client = connect(server.port());
  const Outcome<Digest256> digest = client->GraphDigest();
  CR_CHECK(!digest.has_value());
  CR_CHECK(digest.error().code() == ErrorCode::Internal);
  CR_CHECK_EQ(digest.error().message(), std::string("told by the test"));
  // A failure frame that names no failure is not a success.
  const Outcome<void> closed = client->CloseSession(SourceIncarnationKey{source_id(702), Incarnation{1}});
  CR_CHECK(!closed.has_value());
}

CR_TEST_CASE(contract, a_reply_above_the_frame_bound_is_a_typed_failure) {
  Fixture fixture;
  fill(fixture, 1, 1000);
  ipc::ServerOptions options;
  options.limits.max_frame_payload_bytes = 4096;
  const std::unique_ptr<ipc::Server> server = serve(*fixture, options);
  const std::unique_ptr<ipc::Client> client = connect(server->port());
  const Outcome<EndpointView> all = client->QueryEndpoint(endpoint_id(700), true);
  CR_CHECK(!all.has_value());
  CR_CHECK(all.error().code() == ErrorCode::CapacityExceeded);
  // The same connection goes on.
  const Outcome<EndpointView> bare = client->QueryEndpoint(endpoint_id(700), false);
  CR_CHECK(bare.has_value());
  CR_CHECK_EQ(bare.value().port_count, std::uint32_t{1000});
}

CR_TEST_CASE(contract, a_snapshot_that_fits_one_frame_is_served) {
  Fixture fixture;
  fill(fixture, 20, 8);
  const TopologySnapshot local = fixture.snapshot();
  Encoder encoder;
  encode_topology_snapshot(encoder, local, Limits{});
  CR_CHECK(encoder.ok());
  ipc::ServerOptions options;
  options.limits.max_frame_payload_bytes = static_cast<std::uint32_t>(encoder.size());
  {
    const std::unique_ptr<ipc::Server> server = serve(*fixture, options);
    const std::unique_ptr<ipc::Client> client = connect(server->port());
    const Outcome<TopologySnapshot> remote = client->Snapshot();
    CR_CHECK(remote.has_value());
    CR_CHECK(remote.value().graph_digest() == local.graph_digest());
  }
  options.limits.max_frame_payload_bytes -= 1;
  const std::unique_ptr<ipc::Server> server = serve(*fixture, options);
  const std::unique_ptr<ipc::Client> client = connect(server->port());
  const Outcome<TopologySnapshot> refused = client->Snapshot();
  CR_CHECK(!refused.has_value());
  CR_CHECK(refused.error().code() == ErrorCode::CapacityExceeded);
}

CR_TEST_CASE(contract, a_long_explanation_does_not_hide_the_error_code) {
  Fixture fixture;
  ipc::ServerOptions options;
  options.limits.max_string_bytes = 24;
  const std::unique_ptr<ipc::Server> server = serve(*fixture, options);
  const std::unique_ptr<ipc::Client> client = connect(server->port());
  const Outcome<PortView> missing = client->QueryPort(port_of(endpoint_id(703), 0));
  CR_CHECK(!missing.has_value());
  CR_CHECK(missing.error().code() == ErrorCode::NotFound);
}

CR_TEST_CASE(contract, a_reply_that_cannot_be_encoded_is_a_typed_failure) {
  Fixture fixture;
  fill(fixture, 1, 8);
  ipc::ServerOptions options;
  options.limits.max_string_bytes = 24;
  const std::unique_ptr<ipc::Server> server = serve(*fixture, options);
  const std::unique_ptr<ipc::Client> client = connect(server->port());
  // The label of the object is longer than this server may send.
  const Outcome<ObjectView> object = client->QueryObject(object_id(70000));
  CR_CHECK(!object.has_value());
  CR_CHECK(object.error().code() == ErrorCode::CapacityExceeded);
}

CR_TEST_CASE(contract, a_batch_count_without_records_reserves_nothing) {
  Fixture fixture;
  ipc::ServerOptions options;
  options.limits.max_evidence_batch = 0xFFFFFFFFu;
  const std::unique_ptr<ipc::Server> server = serve(*fixture, options);
  Wire peer;
  peer.connect(server->port());
  Encoder encoder;
  encoder.u32(0xFFFFFFFFu);
  CR_CHECK(peer.send(ipc::encode_frame(ipc::MessageType::PublishBatch, 3, encoder.view(), kFrameBound)));
  ipc::Frame answer;
  CR_CHECK(peer.receive_frame(answer));
  CR_CHECK(code_of(answer) == ErrorCode::ProtocolViolation);
}

CR_TEST_CASE(contract, an_oversized_request_learns_why_it_was_refused) {
  Fixture fixture;
  ipc::ServerOptions options;
  options.limits.max_frame_payload_bytes = 4096;
  const std::unique_ptr<ipc::Server> server = serve(*fixture, options);
  Wire peer;
  peer.connect(server->port());
  const std::vector<std::byte> payload(3u << 20, std::byte{1});
  CR_CHECK(peer.send(ipc::encode_frame(ipc::MessageType::PublishBatch, 77, payload, 4u << 20)));
  ipc::Frame answer;
  CR_CHECK(peer.receive_frame(answer));
  CR_CHECK(code_of(answer) == ErrorCode::CapacityExceeded);
  CR_CHECK_EQ(answer.request_id, std::uint64_t{77});
}

CR_TEST_CASE(contract, a_connection_beyond_the_bound_hears_the_reason) {
  Fixture fixture;
  ipc::ServerOptions options;
  options.max_connections = 1;
  const std::unique_ptr<ipc::Server> server = serve(*fixture, options);
  const std::unique_ptr<ipc::Client> served = connect(server->port());
  for (int round = 0; round < 8; ++round) {
    const Outcome<std::unique_ptr<ipc::Client>> refused = try_connect(server->port());
    CR_CHECK(!refused.has_value());
    CR_CHECK_MSG(refused.error().code() == ErrorCode::CapacityExceeded, refused.error().describe());
  }
  // A peer whose greeting is late hears it as well, and then the end.
  Wire late;
  late.connect(server->port());
  ipc::Frame answer;
  CR_CHECK(late.receive_frame(answer));
  CR_CHECK(code_of(answer) == ErrorCode::CapacityExceeded);
  CR_CHECK(!late.receive_frame(answer));
  CR_CHECK_EQ(server->stats().connections_rejected, std::uint64_t{9});
  CR_CHECK(served->Stats().has_value());
}

CR_TEST_CASE(contract, stop_returns_while_a_peer_never_reads) {
  Fixture fixture;
  fill(fixture, 2500, 8);
  Encoder encoder;
  encode_topology_snapshot(encoder, fixture.snapshot(), Limits{});
  CR_CHECK(encoder.ok() && encoder.size() > 300'000 && encoder.size() < kFrameBound);
  const std::unique_ptr<ipc::Server> server = serve(*fixture);
  Wire peer;
  peer.connect(server->port());
  for (std::uint64_t request = 1; request <= 200; ++request) {
    CR_CHECK(peer.send(ipc::encode_frame(ipc::MessageType::Snapshot, request, {}, kFrameBound)));
  }
  // The answers fill the buffers of both ends; then the server stands still.
  std::uint64_t served = 0;
  int still = 0;
  while (still < 25) {
    rest_a_moment();
    const std::uint64_t now = server->stats().requests_served;
    still = now != 0 && now == served ? still + 1 : 0;
    served = now;
  }
  CR_CHECK(served < 200);
  server->Stop();
}

CR_TEST_CASE(contract, stop_does_not_swallow_the_answer_to_an_applied_record) {
  for (std::uint32_t round = 0; round < 12; ++round) {
    const TempDir directory("transport-stop");
    RegistryOptions options;
    options.store = StoreOptions{};
    options.store->path = directory.file("registry.log");
    Outcome<std::unique_ptr<Registry>> registry = Registry::Open(options);
    CR_CHECK(registry.has_value());
    const std::unique_ptr<ipc::Server> server = serve(*registry.value());
    const std::unique_ptr<ipc::Client> client = connect(server->port());
    Stream source{source_id(704), Authority{AuthorityClass::Observed, 1}};
    CR_CHECK(client->OpenSession(source.descriptor("publisher"), Incarnation{1}).has_value());

    std::atomic<std::uint64_t> confirmed{0};
    std::thread publisher([&client, &source, &confirmed] {
      for (std::uint32_t index = 0;; ++index) {
        const Outcome<IngestResult> result = client->Publish(
            source.make(RegisterObjectPayload{make_object(object_id(80000 + index), "S-" + std::to_string(index))}));
        if (!result.has_value() || !result.value().accepted()) {
          return;
        }
        confirmed.fetch_add(1);
      }
    });
    while (confirmed.load() < 5) {
      std::this_thread::yield();
    }
    // Nearly the whole cycle of a publisher is the flush of its record. The
    // rounds stop at different moments of it.
    const auto moment = std::chrono::steady_clock::now() + std::chrono::microseconds(150 + (130 * round));
    while (std::chrono::steady_clock::now() < moment) {
    }
    server->Stop();
    publisher.join();
    const std::uint64_t applied = registry.value()->Stats().objects;
    CR_CHECK_MSG(applied == confirmed.load(), std::to_string(applied) + " records applied, " +
                                                  std::to_string(confirmed.load()) + " confirmed");
    registry.value()->Close();
  }
}

CR_TEST_CASE(contract, stop_from_several_threads_is_one_stop) {
  Fixture fixture;
  for (int round = 0; round < 40; ++round) {
    const std::unique_ptr<ipc::Server> server = serve(*fixture);
    const std::unique_ptr<ipc::Client> client = connect(server->port());
    std::atomic<int> waiting{0};
    std::vector<std::thread> threads;
    for (int index = 0; index < 8; ++index) {
      threads.emplace_back([&server, &waiting] {
        waiting.fetch_add(1);
        while (waiting.load() < 8) {
        }
        server->Stop();
      });
    }
    for (std::thread& thread : threads) {
      thread.join();
    }
    server->Stop();
    CR_CHECK(!client->Stats().has_value());
  }
}

CR_TEST_CASE(contract, half_a_frame_does_not_keep_the_server) {
  Fixture fixture;
  const std::unique_ptr<ipc::Server> server = serve(*fixture);
  Wire peer;
  peer.connect(server->port());
  const std::vector<std::byte> payload(100, std::byte{1});
  const std::vector<std::byte> frame = ipc::encode_frame(ipc::MessageType::Publish, 1, payload, kFrameBound);
  CR_CHECK(peer.send(std::span<const std::byte>(frame).first(60)));
  while (server->stats().connections_accepted == 0) {
    rest_a_moment();
  }
  server->Stop();
  ipc::Frame answer;
  CR_CHECK(!peer.receive_frame(answer));
}

#if defined(CABLE_REGISTRY_DAEMON_EXE)
namespace {

/// Runs the daemon with options it has to refuse: no readiness line, exit code 2.
void refused_option(const std::string& name, const std::string& value) {
  const TempDir directory("transport-daemon");
  ChildProcess daemon = ChildProcess::spawn(
      CABLE_REGISTRY_DAEMON_EXE, {"--store", directory.file("registry.log"), name, value});
  require(daemon.valid(), "the daemon did not start");
  const std::string output = daemon.read_to_end();
  const int code = daemon.wait();
  CR_CHECK_MSG(output.find("READY") == std::string::npos && code == 2,
               name + " '" + value + "' ended with " + std::to_string(code) + ": " + output);
}

}  // namespace

CR_TEST_CASE(contract, the_daemon_refuses_a_port_that_is_none) {
  refused_option("--port", "70000");
}

CR_TEST_CASE(contract, the_daemon_refuses_a_negative_port) {
  refused_option("--port", "-1");
}

CR_TEST_CASE(contract, the_daemon_refuses_a_negative_connection_bound) {
  refused_option("--max-connections", "-1");
}

CR_TEST_CASE(contract, the_daemon_ends_with_an_error_when_its_port_is_taken) {
  Fixture fixture;
  const std::unique_ptr<ipc::Server> holder = serve(*fixture);
  const TempDir directory("transport-daemon");
  ChildProcess daemon = ChildProcess::spawn(
      CABLE_REGISTRY_DAEMON_EXE,
      {"--store", directory.file("registry.log"), "--port", std::to_string(holder->port())});
  CR_CHECK(daemon.valid());
  CR_CHECK(daemon.read_to_end().find("READY") == std::string::npos);
  CR_CHECK_EQ(daemon.wait(), 1);
}
#endif
