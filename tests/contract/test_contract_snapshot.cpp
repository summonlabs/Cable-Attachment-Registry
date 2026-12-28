// Cable Attachment Registry — what a canonical snapshot and a compacted state
// promise.
//
// Copyright 2026 Summon Software Labs.
// Licensed under the Apache License, Version 2.0.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "cable_registry/cable_attachment_registry.hpp"
#include "support/registry_fixture.hpp"
#include "support/test_harness.hpp"

using namespace cable_registry;
using namespace crtest;

namespace {

const ObjectId kCable = object_id(800);
const ObjectId kOther = object_id(801);
const EndpointId kSwitch = endpoint_id(800);
const Authority kEqual{AuthorityClass::Observed, 5};

/// A hand made snapshot whose encoding is far above the ceiling of one encoder.
TopologySnapshot large_snapshot(const std::string& last_label) {
  constexpr std::uint64_t kObjects = 14000;
  TopologySnapshot snapshot;
  snapshot.registry = RegistryId::from_parts(1, 2);
  for (std::uint64_t index = 0; index < kObjects; ++index) {
    SnapshotObject object;
    object.id = object_id(1000 + index);
    object.kind = ObjectKind::Cable;
    object.physical_label = std::string(240, 'a');
    object.serial_like = std::string(240, 'b');
    object.administrative_location = std::string(240, 'c');
    object.incarnation = ObjectIncarnation{1};
    object.sides.resize(1);
    snapshot.objects.push_back(std::move(object));
  }
  snapshot.objects.back().physical_label = last_label;
  return snapshot;
}

/// The bytes in front of the first count of a snapshot encoding.
std::vector<std::byte> snapshot_head() {
  Encoder encoder;
  encoder.u32(kSnapshotFormatVersion);
  encoder.id128(Id128{1, 2});
  const std::array<std::byte, 32> digest{};
  encoder.bytes(digest);
  for (int index = 0; index < 16; ++index) {
    encoder.u64(0);
  }
  return encoder.take();
}

std::unique_ptr<Registry> open_store(const std::string& path, const Limits& limits) {
  RegistryOptions options;
  options.limits = limits;
  options.store = StoreOptions{};
  options.store->path = path;
  Outcome<std::unique_ptr<Registry>> opened = Registry::Open(options);
  CR_CHECK(opened.has_value());
  return std::move(opened).value();
}

void publish(Registry& registry, const Evidence& evidence) {
  const Outcome<IngestResult> result = registry.Ingest(evidence);
  CR_CHECK(result.has_value());
  CR_CHECK(result.value().accepted());
}

} // namespace

// -- encoding ------------------------------------------------------------------

CR_TEST_CASE(contract, a_large_snapshot_is_encoded_whole) {
  const TopologySnapshot first = large_snapshot("one");
  const TopologySnapshot second = large_snapshot("two");
  const std::vector<std::byte> encoded = first.encode();
  CR_CHECK(encoded.size() > Encoder::kMaxEncodedBytes);
  CR_CHECK(first.digest() != second.digest());
  CR_CHECK(first.graph_digest() != second.graph_digest());
  const Outcome<TopologySnapshot> decoded = decode_snapshot(encoded, Limits{});
  CR_CHECK(decoded.has_value());
  CR_CHECK(decoded.value() == first);
}

CR_TEST_CASE(contract, large_graphs_that_differ_have_different_digests) {
  constexpr std::uint32_t kObjects = 14000;
  auto build = [](Fixture& fixture, const std::string& last) {
    Stream source{source_id(800), kEqual};
    fixture.open(source, "agent");
    for (std::uint32_t index = 0; index < kObjects; ++index) {
      ObjectDescriptor object = make_object(object_id(1000 + index), {}, 1);
      object.serial_like = std::string(240, 'b');
      object.administrative_location = std::string(240, 'c');
      object.capability.capability_code = std::string(60, 'd');
      if (index + 1 == kObjects) {
        object.administrative_location = last;
      }
      fixture.ingest(source.make(RegisterObjectPayload{object}));
    }
  };
  Fixture first;
  Fixture second;
  build(first, "row one");
  build(second, "row two");
  const Outcome<Digest256> one = first->GraphDigest();
  const Outcome<Digest256> two = second->GraphDigest();
  CR_CHECK(one.has_value());
  CR_CHECK(two.has_value());
  CR_CHECK(one.value() != two.value());
  CR_CHECK(first.snapshot().provenance_digest != second.snapshot().provenance_digest);
}

CR_TEST_CASE(contract, a_label_above_the_default_limit_is_part_of_the_digest) {
  Limits limits;
  limits.max_string_bytes = 1024;
  auto digest_of = [&](char fill) {
    Fixture fixture(limits);
    Stream source{source_id(801), kEqual};
    fixture.open(source, "agent");
    ObjectDescriptor object = make_object(kCable, "S-1");
    object.administrative_location = std::string(600, fill);
    fixture.ingest(source.make(RegisterObjectPayload{object}));
    const TopologySnapshot snapshot = fixture.snapshot();
    CR_CHECK(decode_snapshot(snapshot.encode(), limits).has_value());
    return snapshot.graph_digest();
  };
  CR_CHECK(digest_of('x') != digest_of('y'));
}

CR_TEST_CASE(contract, a_snapshot_built_by_hand_is_canonical_in_any_order) {
  Fixture fixture;
  Stream one{source_id(802), kEqual};
  Stream two{source_id(803), kEqual};
  fixture.open(one, "one");
  fixture.open(two, "two");
  fixture.ingest(one.make(RegisterObjectPayload{make_object(kCable, "S-2")}));
  fixture.ingest(one.make(RegisterEndpointPayload{make_endpoint(kSwitch, "sw")}));
  // Both ends of one cable are claimed at the same port and slot.
  fixture.ingest(one.make(attach(kCable, 0, kSwitch, 0)));
  fixture.ingest(two.make(attach(kCable, 1, kSwitch, 0)));
  const TopologySnapshot original = fixture.snapshot();
  TopologySnapshot reversed = original;
  CR_CHECK_EQ(reversed.objects.size(), std::size_t{1});
  CR_CHECK_EQ(reversed.objects[0].attachments.size(), std::size_t{2});
  std::reverse(reversed.objects[0].attachments.begin(), reversed.objects[0].attachments.end());
  CR_CHECK(reversed.encode() == original.encode());
}

CR_TEST_CASE(contract, a_snapshot_that_is_not_canonical_is_refused) {
  Fixture fixture;
  Stream source{source_id(804), kEqual};
  fixture.open(source, "agent");
  fixture.ingest(source.make(RegisterObjectPayload{make_object(kCable, "S-3")}));
  TopologySnapshot snapshot = fixture.snapshot();
  CR_CHECK(decode_snapshot(snapshot.encode(), Limits{}).has_value());
  // The same object twice, once in service and once retired.
  snapshot.objects.push_back(snapshot.objects.front());
  snapshot.objects.back().lifecycle = LifecycleState::Retired;
  const Outcome<TopologySnapshot> decoded = decode_snapshot(snapshot.encode(), Limits{});
  CR_CHECK(!decoded.has_value());
  CR_CHECK(decoded.error().code() == ErrorCode::CorruptStore);
}

CR_TEST_CASE(contract, a_claimed_count_is_checked_against_the_bytes_that_are_there) {
  Limits limits;
  limits.max_snapshot_entries = 0xFFFFFFFFu;
  std::vector<std::byte> hostile = snapshot_head();
  hostile.insert(hostile.end(), 4, std::byte{0xF0});
  bool refused = false;
  try {
    refused = !decode_snapshot(hostile, limits).has_value();
  } catch (const std::exception&) {
    refused = false;
  }
  CR_CHECK(refused);
}

CR_TEST_CASE(contract, a_registry_can_read_its_own_snapshot) {
  Limits limits;
  limits.max_claim_records_per_port = 1;
  Fixture fixture(limits);
  Stream source{source_id(805), kEqual};
  fixture.open(source, "agent");
  // Two attached sides, and two notes about one of them.
  fixture.ingest(source.make(RegisterObjectPayload{
      make_object(kCable, "S-4", 2, ConnectorClass::Lc, MediaClass::SinglemodeFiber)}));
  fixture.ingest(source.make(RegisterEndpointPayload{make_endpoint(kSwitch, "sw")}));
  fixture.ingest(source.make(attach(kCable, 0, kSwitch, 0)));
  fixture.ingest(source.make(attach(kCable, 1, kSwitch, 1)));
  const TopologySnapshot snapshot = fixture.snapshot();
  const Outcome<TopologySnapshot> decoded = decode_snapshot(snapshot.encode(), limits);
  CR_CHECK(decoded.has_value());
  CR_CHECK(decoded.value() == snapshot);
}

CR_TEST_CASE(contract, a_graph_above_the_snapshot_limit_has_no_snapshot) {
  Limits limits;
  limits.max_snapshot_entries = 1;
  Fixture fixture(limits);
  Stream source{source_id(806), kEqual};
  fixture.open(source, "agent");
  fixture.ingest(source.make(RegisterObjectPayload{make_object(kCable, "S-5")}));
  CR_CHECK(decode_snapshot(fixture.snapshot().encode(), limits).has_value());
  fixture.ingest(source.make(RegisterObjectPayload{make_object(kOther, "S-6")}));
  const Outcome<TopologySnapshot> snapshot = fixture->Snapshot();
  CR_CHECK(!snapshot.has_value());
  CR_CHECK(snapshot.error().code() == ErrorCode::CapacityExceeded);
  CR_CHECK(!fixture->SnapshotWithMetadata().has_value());
}

CR_TEST_CASE(contract, many_fenced_sessions_cost_one_pass) {
  // Every restart of an agent leaves a fenced session behind. Counting the
  // claims of each one separately multiplies the sessions by the records.
  Fixture fixture;
  Stream source{source_id(807), kEqual};
  constexpr std::uint64_t kSessions = 60000;
  constexpr std::uint32_t kObjects = 60000;
  for (std::uint64_t incarnation = 1; incarnation <= kSessions; ++incarnation) {
    source.set_incarnation(Incarnation{incarnation});
    fixture.open(source, "agent");
  }
  fixture.ingest(source.make(RegisterEndpointPayload{make_endpoint(kSwitch, "sw", 1)}));
  for (std::uint32_t index = 0; index < kObjects; ++index) {
    fixture.ingest(source.make(detach(object_id(1000 + index), 0, false, kSwitch, 0)));
  }
  const TopologySnapshot snapshot = fixture.snapshot();
  CR_CHECK_EQ(snapshot.fenced_sessions.size(), static_cast<std::size_t>(kSessions - 1));
  CR_CHECK_EQ(snapshot.fenced_sessions.front().claims, std::uint64_t{0});
}

// -- compaction ----------------------------------------------------------------

CR_TEST_CASE(contract, a_compacted_store_opens_after_many_restarts_of_a_source) {
  TempDir directory("snapshot-restarts");
  const std::string path = directory.file("registry.log");
  Limits limits;
  limits.max_sources = 1;
  Stream source{source_id(808), kEqual};
  Digest256 before{};
  {
    const std::unique_ptr<Registry> registry = open_store(path, limits);
    // One source, more incarnations than the image was read with, and every
    // one of them states the plant again.
    for (std::uint64_t incarnation = 1; incarnation <= 70; ++incarnation) {
      source.set_incarnation(Incarnation{incarnation});
      CR_CHECK(registry->OpenSession(source.descriptor("agent"), source.incarnation()).has_value());
      publish(*registry, source.make(RegisterObjectPayload{make_object(kCable, "R-1")}));
      publish(*registry, source.make(RegisterEndpointPayload{make_endpoint(kSwitch, "sw")}));
      publish(*registry, source.make(attach(kCable, 0, kSwitch, 0)));
    }
    before = registry->GraphDigest().value();
    CR_CHECK(registry->Compact().has_value());
    registry->Close();
  }
  const std::unique_ptr<Registry> registry = open_store(path, limits);
  CR_CHECK(registry->GraphDigest().value() == before);
  CR_CHECK(registry->QueryPort(port_of(kSwitch, 0)).value().state == PortAttachmentState::Attached);
  registry->Close();
}

CR_TEST_CASE(contract, a_compacted_store_opens_when_the_port_limits_multiply_to_zero) {
  TempDir directory("snapshot-product");
  const std::string path = directory.file("registry.log");
  Limits limits;
  limits.max_endpoints = 65536;
  limits.max_ports_per_endpoint = 65536;
  Stream source{source_id(809), kEqual};
  {
    const std::unique_ptr<Registry> registry = open_store(path, limits);
    CR_CHECK(registry->OpenSession(source.descriptor("agent"), Incarnation{1}).has_value());
    publish(*registry, source.make(RegisterObjectPayload{make_object(kCable, "R-2")}));
    publish(*registry, source.make(RegisterEndpointPayload{make_endpoint(kSwitch, "sw")}));
    publish(*registry, source.make(attach(kCable, 0, kSwitch, 0)));
    CR_CHECK(registry->Compact().has_value());
    registry->Close();
  }
  const std::unique_ptr<Registry> registry = open_store(path, limits);
  CR_CHECK(registry->QueryPort(port_of(kSwitch, 0)).value().state == PortAttachmentState::Attached);
  registry->Close();
}
