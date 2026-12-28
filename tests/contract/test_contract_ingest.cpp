// Cable Attachment Registry — ingestion, session and store contract tests.
//
// Copyright 2026 Summon Software Labs.
// Licensed under the Apache License, Version 2.0.

#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "cable_registry/cable_attachment_registry.hpp"
#include "support/registry_fixture.hpp"
#include "support/test_harness.hpp"

using namespace cable_registry;
using namespace crtest;

namespace {

const ObjectId kCable = object_id(7001);
const ObjectId kOther = object_id(7002);
const EndpointId kSwitch = endpoint_id(7001);
const EndpointId kPanel = endpoint_id(7002);
const Authority kObserved{AuthorityClass::Observed, 10};

std::unique_ptr<Registry> open_store(const std::string& path, const Limits& limits = Limits{}) {
  RegistryOptions options;
  options.limits = limits;
  options.store = StoreOptions{};
  options.store->path = path;
  Outcome<std::unique_ptr<Registry>> opened = Registry::Open(options);
  if (!opened.has_value()) {
    ::crtest::fail(__FILE__, __LINE__, "open failed: " + opened.error().describe());
  }
  return std::move(opened).value();
}

OpenSessionResult open_session(Registry& registry, const Stream& stream, const std::string& name = "agent") {
  const Outcome<OpenSessionResult> result = registry.OpenSession(stream.descriptor(name), stream.incarnation());
  if (!result.has_value()) {
    ::crtest::fail(__FILE__, __LINE__, "open session failed");
  }
  return result.value();
}

IngestResult feed(Registry& registry, const Evidence& evidence) {
  const Outcome<IngestResult> result = registry.Ingest(evidence);
  if (!result.has_value()) {
    ::crtest::fail(__FILE__, __LINE__, "ingest failed");
  }
  return result.value();
}

void feed_accepted(Registry& registry, const Evidence& evidence) {
  const IngestResult result = feed(registry, evidence);
  if (!result.accepted()) {
    ::crtest::fail(__FILE__, __LINE__, std::string("ingest refused: ") + to_string(result.disposition));
  }
}

SourceSessionView session_of(const Registry& registry, const Stream& stream) {
  for (const SourceSessionView& view : registry.Sessions()) {
    if (view.key == SourceIncarnationKey{stream.id(), stream.incarnation()}) {
      return view;
    }
  }
  ::crtest::fail(__FILE__, __LINE__, "the session is not known");
}

Digest256 digest_of(const Registry& registry) {
  const Outcome<Digest256> digest = registry.GraphDigest();
  if (!digest.has_value()) {
    ::crtest::fail(__FILE__, __LINE__, "digest failed");
  }
  return digest.value();
}

ReincarnateObjectPayload replace_unit(ObjectId object, std::uint64_t from) {
  ReincarnateObjectPayload payload;
  payload.object = object;
  payload.from_incarnation = ObjectIncarnation{from};
  payload.reason = "swap";
  return payload;
}

/// The same record under another identity, as a confused publisher sends it.
Evidence with_payload(const Evidence& evidence, EvidencePayload payload) {
  Evidence other = evidence;
  other.header.id = EvidenceId::from_parts(0xC0111DEull, evidence.header.generation.value);
  other.payload = std::move(payload);
  return other;
}

void wire(Fixture& fixture, Stream& source) {
  fixture.open(source, "agent");
  fixture.ingest(source.make(RegisterObjectPayload{make_object(kCable, "C-7001")}));
  fixture.ingest(source.make(RegisterEndpointPayload{make_endpoint(kSwitch, "sw-7001")}));
}

} // namespace

// -- sessions ---------------------------------------------------------------

CR_TEST_CASE(contract, a_closed_session_accepts_no_evidence_until_it_is_opened_again) {
  Fixture fixture;
  Stream source{source_id(7001), kObserved};
  wire(fixture, source);
  CR_CHECK(fixture->CloseSession(SourceIncarnationKey{source.id(), source.incarnation()}).has_value());
  const Evidence evidence = source.make(attach(kCable, 0, kSwitch, 0));
  CR_CHECK(fixture.try_ingest(evidence).disposition == IngestDisposition::RefusedUnknownSource);
  CR_CHECK(fixture.port(kSwitch, 0).state == PortAttachmentState::Unknown);
  fixture.open(source, "agent");
  CR_CHECK(fixture.try_ingest(evidence).disposition == IngestDisposition::Accepted);
}

CR_TEST_CASE(contract, a_recovered_session_must_be_reopened_before_its_evidence_counts_as_live) {
  TempDir directory("contract-reopen");
  const std::string path = directory.file("registry.log");
  Stream source{source_id(7002), kObserved};
  {
    const std::unique_ptr<Registry> registry = open_store(path);
    open_session(*registry, source);
    feed_accepted(*registry, source.make(RegisterObjectPayload{make_object(kCable, "C-7001")}));
    feed_accepted(*registry, source.make(RegisterEndpointPayload{make_endpoint(kSwitch, "sw-7001")}));
    registry->Close();
  }
  const std::unique_ptr<Registry> registry = open_store(path);
  const Evidence evidence = source.make(attach(kCable, 0, kSwitch, 0));
  CR_CHECK(feed(*registry, evidence).disposition == IngestDisposition::RefusedUnknownSource);
  CR_CHECK(open_session(*registry, source).disposition == OpenSessionResult::Disposition::Reopened);
  CR_CHECK(feed(*registry, evidence).disposition == IngestDisposition::Accepted);
}

CR_TEST_CASE(contract, a_session_keeps_its_opening_time_over_a_restart) {
  TempDir directory("contract-opened-at");
  const std::string path = directory.file("registry.log");
  const Stream source{source_id(7003), kObserved};
  Timestamp before{};
  {
    const std::unique_ptr<Registry> registry = open_store(path);
    open_session(*registry, source);
    before = session_of(*registry, source).opened_at;
    registry->Close();
  }
  const std::unique_ptr<Registry> registry = open_store(path);
  CR_CHECK(session_of(*registry, source).opened_at == before);
}

CR_TEST_CASE(contract, a_late_record_keeps_the_authority_its_incarnation_was_opened_with) {
  TempDir directory("contract-late-authority");
  const std::string path = directory.file("registry.log");
  Stream old_process{source_id(7004), Authority{AuthorityClass::Imported, 1}};
  Stream new_process{source_id(7004), Authority{AuthorityClass::Authoritative, 1}};
  new_process.set_incarnation(Incarnation{2});
  const Evidence stale = old_process.make(RegisterObjectPayload{make_object(kCable, "C-stale")});
  const Evidence current = new_process.make(RegisterObjectPayload{make_object(kCable, "C-current")});
  Digest256 before{};
  {
    const std::unique_ptr<Registry> registry = open_store(path);
    open_session(*registry, old_process);
    open_session(*registry, new_process);
    feed_accepted(*registry, current);
    CR_CHECK(registry->Compact().has_value());
    // The old process is still running and publishes after its successor.
    feed_accepted(*registry, stale);
    const Outcome<ObjectView> view = registry->QueryObject(kCable);
    CR_CHECK(view.has_value() && view.value().physical_label == "C-current");
    before = digest_of(*registry);
    registry->Close();
  }
  // The same evidence in the order it was made gives the same graph.
  Fixture ordered;
  ordered.open(old_process, "agent");
  ordered.ingest(stale);
  ordered.open(new_process, "agent");
  ordered.ingest(current);
  CR_CHECK(digest_of(*ordered) == before);

  const std::unique_ptr<Registry> reopened = open_store(path);
  CR_CHECK(digest_of(*reopened) == before);
}

// -- refusals ---------------------------------------------------------------

CR_TEST_CASE(contract, a_refused_record_moves_no_generation) {
  Limits limits;
  limits.max_objects = 1;
  Fixture fixture(limits);
  Stream source{source_id(7005), kObserved};
  fixture.open(source, "agent");
  fixture.ingest(source.make(RegisterObjectPayload{make_object(kCable, "C-7001")}));
  source.skip(500);
  const IngestResult refused = fixture.try_ingest(source.make(RegisterObjectPayload{make_object(kOther, "C-7002")}));
  CR_CHECK(refused.disposition == IngestDisposition::RefusedCapacity);
  CR_CHECK_EQ(refused.high_water.value, std::uint64_t{1});
  const SourceSessionView session = session_of(*fixture, source);
  CR_CHECK_EQ(session.high_water.value, std::uint64_t{1});
  CR_CHECK_EQ(session.missing_generations, std::uint64_t{0});
}

CR_TEST_CASE(contract, a_malformed_record_is_counted_and_attributed) {
  Fixture fixture;
  Stream source{source_id(7006), kObserved};
  wire(fixture, source);
  const Evidence malformed = source.make(attach(ObjectId{}, 0, kSwitch, 0));
  const IngestResult refused = fixture.try_ingest(malformed);
  CR_CHECK(refused.disposition == IngestDisposition::RefusedInvalid);
  CR_CHECK_EQ(refused.high_water.value, std::uint64_t{2});
  CR_CHECK_EQ(fixture->Stats().evidence_refused, std::uint64_t{1});
  const Outcome<InspectionView> inspection = fixture->Inspect(16);
  CR_CHECK(inspection.has_value() && inspection.value().refusals.size() == 1);
  const RefusalView refusal = inspection.value().refusals.front();
  CR_CHECK(refusal.source == source.id());
  CR_CHECK(refusal.incarnation == source.incarnation());
  CR_CHECK(refusal.generation == malformed.header.generation);
}

CR_TEST_CASE(contract, a_record_without_an_observation_time_is_refused) {
  Fixture fixture;
  Stream source{source_id(7007), kObserved};
  fixture.open(source, "agent");
  Evidence evidence = source.make(RegisterObjectPayload{make_object(kCable, "C-7001")});
  evidence.header.observed_at = kUnsetTimestamp;
  CR_CHECK(fixture.try_ingest(evidence).disposition == IngestDisposition::RefusedInvalid);
}

CR_TEST_CASE(contract, every_record_of_an_oversized_batch_gets_an_answer) {
  Limits limits;
  limits.max_evidence_batch = 2;
  Fixture fixture(limits);
  Stream source{source_id(7008), kObserved};
  fixture.open(source, "agent");
  std::vector<Evidence> batch;
  for (std::uint64_t index = 0; index < 3; ++index) {
    batch.push_back(source.make(
        RegisterObjectPayload{make_object(object_id(7100 + index), "B-" + std::to_string(index))}));
  }
  const std::vector<IngestResult> results = fixture->IngestBatch(batch);
  CR_CHECK_EQ(results.size(), std::size_t{3});
  CR_CHECK(results[1].disposition == IngestDisposition::Accepted);
  CR_CHECK(results[2].disposition == IngestDisposition::RefusedCapacity);
  CR_CHECK(results[2].evidence == batch[2].header.id);
  CR_CHECK(!fixture->QueryObject(object_id(7102)).has_value());
}

// -- one generation, one fact -----------------------------------------------

CR_TEST_CASE(contract, a_generation_cannot_name_two_physical_units) {
  Fixture fixture;
  Stream source{source_id(7009), kObserved};
  wire(fixture, source);
  const Evidence first = source.make(lifecycle(kCable, LifecycleAction::Retired, "scrapped"));
  fixture.ingest(first);
  SetLifecyclePayload other = lifecycle(kCable, LifecycleAction::Retired, "scrapped");
  other.object_incarnation = ObjectIncarnation{2};
  CR_CHECK(fixture.try_ingest(with_payload(first, other)).disposition == IngestDisposition::RefusedConflict);
}

CR_TEST_CASE(contract, a_generation_cannot_empty_two_ports) {
  Fixture fixture;
  Stream source{source_id(7010), kObserved};
  wire(fixture, source);
  const Evidence first = source.make(detach(kCable, 0, true, kSwitch, 0));
  fixture.ingest(first);
  const IngestResult second = fixture.try_ingest(with_payload(first, detach(kCable, 0, true, kSwitch, 1)));
  CR_CHECK(second.disposition == IngestDisposition::RefusedConflict);
  CR_CHECK(fixture.port(kSwitch, 1).state == PortAttachmentState::Unknown);
  CR_CHECK(fixture.try_ingest(first).disposition == IngestDisposition::Duplicate);
}

CR_TEST_CASE(contract, an_older_attachment_is_never_reported_as_effective) {
  Fixture fixture;
  Stream source{source_id(7011), kObserved};
  wire(fixture, source);
  const Evidence older = source.make(attach(kCable, 0, kSwitch, 0));
  const Evidence newer = source.make(attach(kCable, 0, kSwitch, 1));
  fixture.ingest(newer);
  const IngestResult late = fixture.try_ingest(older);
  CR_CHECK(late.disposition == IngestDisposition::AcceptedSuperseded);
  CR_CHECK(!late.effective());
  CR_CHECK(fixture.port(kSwitch, 0).state == PortAttachmentState::Unknown);
  CR_CHECK(fixture.port(kSwitch, 1).state == PortAttachmentState::Attached);
}

CR_TEST_CASE(contract, a_side_the_object_does_not_have_is_pending) {
  Fixture fixture;
  Stream source{source_id(7012), kObserved};
  wire(fixture, source);
  CR_CHECK(fixture.try_ingest(source.make(attach(kCable, 7, kSwitch, 0))).disposition ==
           IngestDisposition::AcceptedPendingReference);
}

// -- reincarnation ----------------------------------------------------------

CR_TEST_CASE(contract, two_reports_of_one_replacement_give_the_same_graph_in_any_order) {
  Stream left{source_id(7013), kObserved};
  Stream right{source_id(7014), kObserved};
  const Evidence object = left.make(RegisterObjectPayload{make_object(kCable, "C-7001")});
  const Evidence from_left = left.make(replace_unit(kCable, 1));
  const Evidence from_right = right.make(replace_unit(kCable, 1));
  Fixture one;
  Fixture two;
  for (Fixture* fixture : {&one, &two}) {
    fixture->open(left, "left");
    fixture->open(right, "right");
    fixture->ingest(object);
  }
  one.ingest(from_left);
  one.ingest(from_right);
  two.ingest(from_right);
  two.ingest(from_left);
  CR_CHECK(digest_of(*one) == digest_of(*two));
}

CR_TEST_CASE(contract, the_furthest_replacement_of_a_source_holds_in_any_order) {
  Stream source{source_id(7015), kObserved};
  const Evidence object = source.make(RegisterObjectPayload{make_object(kCable, "C-7001")});
  const Evidence further = source.make(replace_unit(kCable, 2));
  const Evidence nearer = source.make(replace_unit(kCable, 1));
  Fixture one;
  one.open(source, "agent");
  one.ingest(object);
  one.ingest(further);
  one.ingest(nearer);
  Fixture two;
  two.open(source, "agent");
  two.ingest(object);
  two.ingest(nearer);
  two.ingest(further);
  CR_CHECK_EQ(one.object(kCable).incarnation.value, std::uint64_t{3});
  CR_CHECK_EQ(two.object(kCable).incarnation.value, std::uint64_t{3});
  CR_CHECK(digest_of(*one) == digest_of(*two));
}

CR_TEST_CASE(contract, a_replacement_at_the_end_of_the_range_is_refused) {
  Fixture fixture;
  Stream source{source_id(7016), kObserved};
  wire(fixture, source);
  CR_CHECK(fixture.try_ingest(source.make(replace_unit(kCable, UINT64_MAX))).disposition ==
           IngestDisposition::RefusedInvalid);
  CR_CHECK_EQ(fixture.object(kCable).incarnation.value, std::uint64_t{1});
}

// -- bounds -----------------------------------------------------------------

CR_TEST_CASE(contract, a_move_inside_one_port_respects_the_claim_bound) {
  Limits limits;
  limits.max_claim_records_per_port = 1;
  Fixture fixture(limits);
  Stream source{source_id(7017), kObserved};
  fixture.open(source, "agent");
  MovePayload payload = move(kCable, 0, kSwitch, 0, kSwitch, 0);
  payload.to_slot = AttachmentSlot{1};
  CR_CHECK(fixture.try_ingest(source.make(payload)).disposition == IngestDisposition::RefusedCapacity);
  CR_CHECK_EQ(fixture->Stats().port_records, std::uint64_t{0});
  CR_CHECK_EQ(fixture->Stats().claim_records, std::uint64_t{0});
}

CR_TEST_CASE(contract, claims_about_unregistered_objects_are_bounded) {
  TempDir directory("contract-pending");
  const std::string path = directory.file("registry.log");
  Limits limits;
  limits.max_objects = 2;
  limits.max_sides_per_object = 1;
  Stream source{source_id(7018), kObserved};
  Digest256 before{};
  {
    const std::unique_ptr<Registry> registry = open_store(path, limits);
    open_session(*registry, source);
    std::uint32_t refused = 0;
    for (std::uint64_t index = 0; index < 3; ++index) {
      const ObjectId object = object_id(7200 + index);
      const std::vector<EvidencePayload> payloads = {
          lifecycle(object, LifecycleAction::Removed, "gone"), replace_unit(object, 1),
          PublishObjectCapabilityPayload{object, NominalCapability{}}, detach(object, 0, false, kSwitch, 0)};
      for (const EvidencePayload& payload : payloads) {
        const IngestResult result = feed(*registry, source.make(payload));
        if (result.disposition == IngestDisposition::RefusedCapacity) {
          ++refused;
        }
      }
    }
    CR_CHECK_EQ(refused, std::uint32_t{4});
    before = digest_of(*registry);
    CR_CHECK(registry->Compact().has_value());
    registry->Close();
  }
  CR_CHECK(digest_of(*open_store(path, limits)) == before);
}

// -- store ------------------------------------------------------------------

CR_TEST_CASE(contract, a_superseded_record_sent_again_is_a_duplicate_and_not_stored_again) {
  TempDir directory("contract-resend");
  const std::unique_ptr<Registry> registry = open_store(directory.file("registry.log"));
  Stream source{source_id(7019), kObserved};
  open_session(*registry, source);
  const Evidence older = source.make(attach(kCable, 0, kSwitch, 0));
  feed_accepted(*registry, older);
  feed_accepted(*registry, source.make(move(kCable, 0, kSwitch, 0, kSwitch, 1)));
  const std::uint64_t stored = registry->Stats().store_records;
  for (int attempt = 0; attempt < 3; ++attempt) {
    CR_CHECK(feed(*registry, older).disposition == IngestDisposition::Duplicate);
  }
  CR_CHECK_EQ(registry->Stats().store_records, stored);
}

CR_TEST_CASE(contract, a_compacted_store_opens_after_many_restarts_of_a_source) {
  TempDir directory("contract-restarts");
  const std::string path = directory.file("registry.log");
  Limits limits;
  limits.max_sources = 1;
  Digest256 before{};
  {
    const std::unique_ptr<Registry> registry = open_store(path, limits);
    for (std::uint64_t incarnation = 1; incarnation <= 70; ++incarnation) {
      Stream source{source_id(7020), kObserved};
      source.set_incarnation(Incarnation{incarnation});
      open_session(*registry, source);
      feed_accepted(*registry, source.make(RegisterObjectPayload{make_object(kCable, "C-7001")}));
    }
    before = digest_of(*registry);
    // Whatever the compaction answers, the store must stay readable.
    const Outcome<void> compacted = registry->Compact();
    static_cast<void>(compacted);
    registry->Close();
  }
  CR_CHECK(digest_of(*open_store(path, limits)) == before);
}

CR_TEST_CASE(contract, lowered_limits_never_drop_acknowledged_records) {
  TempDir directory("contract-lowered");
  const std::string path = directory.file("registry.log");
  Stream source{source_id(7021), kObserved};
  Digest256 before{};
  {
    const std::unique_ptr<Registry> registry = open_store(path);
    open_session(*registry, source);
    feed_accepted(*registry, source.make(RegisterObjectPayload{make_object(kCable, "C-7001")}));
    feed_accepted(*registry, source.make(RegisterObjectPayload{make_object(kOther, "C-7002")}));
    feed_accepted(*registry, source.make(RegisterEndpointPayload{make_endpoint(kSwitch, "sw-7001")}));
    feed_accepted(*registry, source.make(RegisterEndpointPayload{make_endpoint(kPanel, "pp-7001")}));
    before = digest_of(*registry);
    registry->Close();
  }
  Limits lowered;
  lowered.max_objects = 1;
  lowered.max_endpoints = 1;
  const std::unique_ptr<Registry> registry = open_store(path, lowered);
  CR_CHECK(registry->QueryObject(kOther).has_value());
  CR_CHECK(digest_of(*registry) == before);
  open_session(*registry, source);
  // New work is still bounded by the limits in force.
  CR_CHECK(feed(*registry, source.make(RegisterObjectPayload{make_object(object_id(7003), "C-7003")})).disposition ==
           IngestDisposition::RefusedCapacity);
}

CR_TEST_CASE(contract, a_store_whose_first_run_was_cut_short_keeps_one_identity) {
  TempDir directory("contract-identity");
  const std::string path = directory.file("registry.log");
  {
    // The first run ended after the header and before the first record.
    StoreOptions options;
    options.path = path;
    RecoveryReport report;
    Outcome<std::unique_ptr<Store>> store = Store::Open(options, report);
    CR_CHECK(store.has_value() && report.created);
    store.value()->Close();
  }
  RegistryId first{};
  {
    const std::unique_ptr<Registry> registry = open_store(path);
    first = registry->id();
    registry->Close();
  }
  CR_CHECK(!first.is_nil());
  CR_CHECK(open_store(path)->id() == first);
}

// -- controls ---------------------------------------------------------------

CR_TEST_CASE(contract, two_opens_of_one_live_incarnation_share_the_session) {
  Fixture fixture;
  Stream source{source_id(7022), kObserved};
  CR_CHECK(fixture.open(source, "agent").disposition == OpenSessionResult::Disposition::Opened);
  CR_CHECK(fixture.open(source, "agent").disposition == OpenSessionResult::Disposition::Resumed);
  CR_CHECK_EQ(fixture->Sessions().size(), std::size_t{1});
}

CR_TEST_CASE(contract, a_closed_registry_refuses_every_change) {
  TempDir directory("contract-closed");
  const std::unique_ptr<Registry> registry = open_store(directory.file("registry.log"));
  Stream source{source_id(7023), kObserved};
  open_session(*registry, source);
  registry->Close();
  registry->Close();
  CR_CHECK(registry->closed());
  CR_CHECK(feed(*registry, source.make(RegisterObjectPayload{make_object(kCable, "C-7001")})).disposition ==
           IngestDisposition::RefusedClosed);
  CR_CHECK(open_session(*registry, source).disposition == OpenSessionResult::Disposition::RefusedClosed);
  CR_CHECK(!registry->CloseSession(SourceIncarnationKey{source.id(), source.incarnation()}).has_value());
  const Outcome<void> compacted = registry->Compact();
  CR_CHECK(!compacted.has_value() && compacted.error().code() == ErrorCode::Closed);
}
