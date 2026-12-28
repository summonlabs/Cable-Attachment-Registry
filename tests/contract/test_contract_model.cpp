// Cable Attachment Registry — contract cases: identities, vocabulary, limits and the encoding of every answer.
//
// Copyright 2026 Summon Software Labs.
// Licensed under the Apache License, Version 2.0.

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "cable_registry/cable_attachment_registry.hpp"
#include "registry_fixture.hpp"
#include "test_harness.hpp"

using namespace cable_registry;
using namespace crtest;

namespace {

const ObjectId kCable = object_id(70);
const EndpointId kSwitch = endpoint_id(70);

ClaimProvenance claim_number(std::uint64_t number) {
  ClaimProvenance claim;
  claim.source = SourceId::from_parts(number, 1);
  claim.incarnation = Incarnation{number + 2};
  claim.generation = Generation{number + 3};
  claim.evidence = EvidenceId::from_parts(number, 4);
  claim.observed_at = Timestamp{-5};
  claim.received_at = Timestamp{6};
  claim.provenance = ProvenanceClass::Synthetic;
  claim.authority = Authority{AuthorityClass::Declared, 7};
  claim.object_incarnation = ObjectIncarnation{8};
  claim.asserted_in_lifetime = true;
  return claim;
}

/// Encodes with one policy and reads back with the same policy, as a server and
/// a client that share their limits do.
template <class T, class EncodeFn, class DecodeFn>
T read_back(const T& value, const Limits& limits, EncodeFn encode, DecodeFn decode) {
  Encoder encoder;
  encode(encoder, value, limits);
  CR_CHECK_MSG(encoder.ok(), "the answer could not be written");
  const std::vector<std::byte> bytes = encoder.take();
  Decoder decoder(std::span<const std::byte>(bytes.data(), bytes.size()));
  T result{};
  CR_CHECK_MSG(decode(decoder, limits, result), "the answer that was written is refused by its reader");
  CR_CHECK(decoder.done());
  return result;
}

InspectionView inspect_and_read_back(const Fixture& fixture, const Limits& limits) {
  const Outcome<InspectionView> view = fixture->Inspect(1024);
  CR_CHECK(view.has_value());
  return read_back(view.value(), limits, encode_inspection_view, decode_inspection_view);
}

} // namespace

CR_TEST_CASE(contract, id_text_carries_no_separator_or_all_four) {
  const Id128 before{7, 9};
  const std::array<std::string_view, 9> refused = {
      "0011223344556-6778899aabbccddeeff",     // one separator after thirteen digits
      "00112233-445566778899aabbccddeeff",     // only the first
      "00112233-445566778-899aabbccddeeff",    // eight, nine, fifteen digits
      "00112233-4455-66778899aabbccddeeff",    // two of four
      "00112233-4455-6677-8899aabbccddeeff",   // three of four
      "00112233--4455-6677-899aabbccddeeff",   // doubled
      "+0112233445566778899aabbccddeeff",
      " 00112233445566778899aabbccddeeff",
      "00112233445566778899aabbccddeeff\n",
  };
  for (const std::string_view text : refused) {
    Id128 value = before;
    CR_CHECK_MSG(!parse_hex_id(text, value), std::string("accepted ") + std::string(text));
    CR_CHECK(value == before);
  }
  Id128 value{};
  CR_CHECK(parse_hex_id("00112233-4455-6677-8899-AABBCCDDEEFF", value));
  CR_CHECK_EQ(to_hex(value), std::string("00112233445566778899aabbccddeeff"));
}

CR_TEST_CASE(contract, inspection_keeps_the_kind_and_the_reason_of_every_refusal) {
  InspectionView view;
  for (std::uint16_t kind = 1; kind <= 9; ++kind) {
    PendingReferenceView pending;
    pending.evidence = EvidenceId::from_parts(kind, 1);
    pending.kind = static_cast<EvidenceKind>(kind);
    pending.source = SourceId::from_parts(kind, 2);
    pending.incarnation = Incarnation{3};
    pending.generation = Generation{4};
    pending.detail = "pending";
    view.pending_references.push_back(pending);
  }
  for (std::uint8_t disposition = 0; disposition <= static_cast<std::uint8_t>(IngestDisposition::RefusedPersistence);
       ++disposition) {
    RefusalView refusal;
    refusal.evidence = EvidenceId::from_parts(disposition, 5);
    refusal.kind = EvidenceKind::Move;
    refusal.source = SourceId::from_parts(disposition, 6);
    refusal.incarnation = Incarnation{7};
    refusal.generation = Generation{8};
    refusal.disposition = static_cast<IngestDisposition>(disposition);
    refusal.detail = "refused";
    view.refusals.push_back(refusal);
  }
  const InspectionView read = read_back(view, Limits{}, encode_inspection_view, decode_inspection_view);
  CR_CHECK_EQ(read.pending_references.size(), view.pending_references.size());
  for (std::size_t index = 0; index < view.pending_references.size(); ++index) {
    CR_CHECK(read.pending_references[index].evidence == view.pending_references[index].evidence);
    CR_CHECK(read.pending_references[index].kind == view.pending_references[index].kind);
    CR_CHECK(read.pending_references[index].source == view.pending_references[index].source);
  }
  CR_CHECK_EQ(read.refusals.size(), view.refusals.size());
  for (std::size_t index = 0; index < view.refusals.size(); ++index) {
    CR_CHECK(read.refusals[index].kind == EvidenceKind::Move);
    CR_CHECK(read.refusals[index].disposition == view.refusals[index].disposition);
    CR_CHECK(read.refusals[index].generation == view.refusals[index].generation);
  }
}

CR_TEST_CASE(contract, a_long_explanation_is_cut_and_the_answer_survives) {
  Limits limits;
  limits.max_string_bytes = 24;
  Fixture fixture(limits);
  Stream first{source_id(71), Authority{AuthorityClass::Observed, 1}};
  Stream second{source_id(72), Authority{AuthorityClass::Observed, 1}};
  fixture.open(first, "first");
  fixture.open(second, "second");
  fixture.ingest(first.make(RegisterObjectPayload{make_object(kCable, "C-70")}));
  fixture.ingest(first.make(RegisterEndpointPayload{make_endpoint(kSwitch, "sw-70", 4)}));

  // The refusal is explained in more than 24 bytes.
  const IngestResult refused = fixture.try_ingest(first.make(RegisterObjectPayload{make_object(object_id(71), "C-70")}));
  CR_CHECK(refused.disposition == IngestDisposition::RefusedLabelConflict);
  CR_CHECK(refused.detail.size() > limits.max_string_bytes);
  const IngestResult read = read_back(refused, limits, encode_ingest_result, decode_ingest_result);
  CR_CHECK(read.disposition == IngestDisposition::RefusedLabelConflict);
  CR_CHECK_EQ(read.detail, refused.detail.substr(0, limits.max_string_bytes));
  CR_CHECK_EQ(inspect_and_read_back(fixture, limits).refusals.size(), std::size_t{1});

  // So is the conflict of a side that two sources see at two ports.
  fixture.ingest(first.make(attach(kCable, 0, kSwitch, 0)));
  fixture.ingest(second.make(attach(kCable, 0, kSwitch, 1)));
  const PortView port = read_back(fixture.port(kSwitch, 0), limits, encode_port_view, decode_port_view);
  CR_CHECK(port.state == PortAttachmentState::Conflicting);
  CR_CHECK(!port.conflicts.empty());

  // A cut never leaves half a character behind.
  IngestResult accented;
  accented.detail = std::string(23, 'a') + "\xC3\xA9";
  CR_CHECK_EQ(read_back(accented, limits, encode_ingest_result, decode_ingest_result).detail, std::string(23, 'a'));
}

CR_TEST_CASE(contract, every_conflict_of_a_port_reaches_the_reader) {
  Limits limits;
  limits.max_claim_records_per_port = 1;
  Fixture fixture(limits);
  Stream source{source_id(73), Authority{AuthorityClass::Observed, 1}};
  fixture.open(source, "agent");
  fixture.ingest(source.make(
      RegisterObjectPayload{make_object(kCable, "C-70", 2, ConnectorClass::Lc, MediaClass::SinglemodeFiber)}));
  fixture.ingest(source.make(RegisterEndpointPayload{make_endpoint(kSwitch, "sw-70", 4)}));
  fixture.ingest(source.make(attach(kCable, 0, kSwitch, 0)));
  const PortView port = fixture.port(kSwitch, 0);
  CR_CHECK_EQ(port.conflicts.size(), std::size_t{2}); // connector and media
  CR_CHECK(read_back(port, limits, encode_port_view, decode_port_view) == port);
}

CR_TEST_CASE(contract, a_side_claimed_by_more_sources_than_one_port_holds_reaches_the_reader) {
  Limits limits;
  limits.max_claim_records_per_port = 2;
  Fixture fixture(limits);
  for (std::uint32_t index = 0; index < 3; ++index) {
    Stream source{source_id(74 + index), Authority{AuthorityClass::Observed, 1}};
    fixture.open(source, "agent-" + std::to_string(index));
    if (index == 0) {
      fixture.ingest(source.make(RegisterObjectPayload{make_object(kCable, "C-70")}));
      fixture.ingest(source.make(RegisterEndpointPayload{make_endpoint(kSwitch, "sw-70", 4)}));
    }
    fixture.ingest(source.make(attach(kCable, 0, kSwitch, index)));
  }
  const ObjectView object = fixture.object(kCable);
  CR_CHECK_EQ(object.sides[0].edges.size(), std::size_t{3});
  CR_CHECK(read_back(object, limits, encode_object_view, decode_object_view) == object);
  const PortView port = fixture.port(kSwitch, 0);
  CR_CHECK(read_back(port, limits, encode_port_view, decode_port_view) == port);
}

CR_TEST_CASE(contract, a_source_that_restarted_often_can_still_be_inspected) {
  Limits limits;
  limits.max_sources = 1;
  Fixture fixture(limits);
  Stream source{source_id(78), Authority{AuthorityClass::Observed, 1}};
  for (std::uint64_t incarnation = 1; incarnation <= 66; ++incarnation) {
    const Outcome<OpenSessionResult> opened =
        fixture->OpenSession(source.descriptor("agent"), Incarnation{incarnation});
    CR_CHECK(opened.has_value());
  }
  const InspectionView read = inspect_and_read_back(fixture, limits);
  CR_CHECK_EQ(read.fenced_sessions.size(), std::size_t{65});
  CR_CHECK(read.fenced_sessions.front().fenced_by == Incarnation{66});
}

CR_TEST_CASE(contract, more_pending_references_than_one_batch_can_be_inspected) {
  Limits limits;
  limits.max_evidence_batch = 1;
  Fixture fixture(limits);
  Stream source{source_id(79), Authority{AuthorityClass::Observed, 1}};
  fixture.open(source, "agent");
  fixture.ingest(source.make(RegisterEndpointPayload{make_endpoint(kSwitch, "sw-70", 4)}));
  fixture.ingest(source.make(attach(object_id(81), 0, kSwitch, 0)));
  fixture.ingest(source.make(attach(object_id(82), 0, kSwitch, 1)));
  CR_CHECK_EQ(inspect_and_read_back(fixture, limits).pending_references.size(), std::size_t{2});
}

CR_TEST_CASE(contract, large_limits_do_not_wrap_to_none) {
  Limits limits;
  limits.max_history_per_key = 65536;
  limits.max_claim_records_per_port = 65536;
  limits.max_sources = 1u << 26;
  CR_CHECK(validate_limits(limits).has_value());

  AttachmentEdge edge;
  edge.subject = ObjectSideRef{kCable, SideIndex{1}};
  edge.port = port_of(kSwitch, 2);
  edge.claims.push_back(claim_number(1));
  edge.overridden.push_back(claim_number(2));
  edge.overridden_total = 1;
  CR_CHECK(read_back(edge, limits, encode_attachment_edge, decode_attachment_edge) == edge);

  InspectionView view;
  view.fenced_sessions.push_back(FencedSessionView{source_id(80), Incarnation{1}, Incarnation{2}, 3});
  CR_CHECK_EQ(read_back(view, limits, encode_inspection_view, decode_inspection_view).fenced_sessions.size(),
              std::size_t{1});
}

CR_TEST_CASE(contract, a_claimed_count_is_refused_before_memory_is_reserved) {
  Limits limits;
  limits.max_snapshot_entries = std::numeric_limits<std::uint32_t>::max();
  CR_CHECK(validate_limits(limits).has_value());
  Encoder encoder;
  encoder.u32(0);           // fenced sessions
  encoder.u32(0);           // fenced objects
  encoder.u32(0xFFFFFFF0u); // unvalidated ports, none of which follows
  const std::vector<std::byte> bytes = encoder.take();
  Decoder decoder(std::span<const std::byte>(bytes.data(), bytes.size()));
  InspectionView view;
  CR_CHECK(!decode_inspection_view(decoder, limits, view));
}

CR_TEST_CASE(contract, every_field_of_history_and_counters_is_read_back) {
  const Limits limits;
  LifecycleEvent event;
  event.kind = LifecycleEventKind::Moved;
  event.observed_at = Timestamp{std::numeric_limits<std::int64_t>::min()};
  event.received_at = Timestamp{std::numeric_limits<std::int64_t>::max()};
  event.source = source_id(1);
  event.incarnation = Incarnation{2};
  event.generation = Generation{std::numeric_limits<std::uint64_t>::max()};
  event.evidence = EvidenceId::from_parts(4, 5);
  event.provenance = ProvenanceClass::Reconciliation;
  event.object_incarnation = ObjectIncarnation{6};
  event.side = SideIndex{7};
  event.port = port_of(kSwitch, 8);
  event.from_port = port_of(kSwitch, 9);
  event.has_from_port = true;
  event.detail = "moved";
  ObjectHistory history;
  history.object = kCable;
  history.events = {event, event};
  history.dropped_events = 10;
  CR_CHECK(read_back(history, limits, encode_object_history, decode_object_history) == history);

  RegistryStats stats;
  stats.registry = RegistryId::from_parts(1, 2);
  stats.opened_at = Timestamp{3};
  std::uint64_t next = 100;
  const std::array<std::uint64_t RegistryStats::*, 19> counters = {
      &RegistryStats::objects,           &RegistryStats::endpoints,           &RegistryStats::ports,
      &RegistryStats::sources,           &RegistryStats::sessions,            &RegistryStats::live_sessions,
      &RegistryStats::claim_records,     &RegistryStats::port_records,        &RegistryStats::lifecycle_records,
      &RegistryStats::capability_records, &RegistryStats::evidence_accepted,  &RegistryStats::evidence_refused,
      &RegistryStats::evidence_duplicate, &RegistryStats::evidence_superseded, &RegistryStats::evidence_fenced,
      &RegistryStats::evidence_pending,  &RegistryStats::store_records,       &RegistryStats::store_bytes,
      &RegistryStats::store_rewrites};
  for (const auto counter : counters) {
    stats.*counter = next++;
  }
  stats.recovery = RecoveryReport{true, false, true, false, 1, 2, 3, 4, 5, RecoveryIssue::ChainBreak, 6, "chain"};
  const RegistryStats stats_read = read_back(stats, limits, encode_registry_stats, decode_registry_stats);
  CR_CHECK(stats_read.registry == stats.registry);
  CR_CHECK(stats_read.opened_at == stats.opened_at);
  for (const auto counter : counters) {
    CR_CHECK_EQ(stats_read.*counter, stats.*counter);
  }
  CR_CHECK(stats_read.recovery == stats.recovery);
}

CR_TEST_CASE(contract, every_session_answer_is_read_back_closed_included) {
  for (std::uint8_t raw = 0; raw <= static_cast<std::uint8_t>(OpenSessionResult::Disposition::RefusedClosed); ++raw) {
    OpenSessionResult session;
    session.disposition = static_cast<OpenSessionResult::Disposition>(raw);
    session.key = SourceIncarnationKey{source_id(2), Incarnation{11}};
    session.previous_incarnation = Incarnation{12};
    session.fenced_claims = 13;
    session.detail = "answer";
    const OpenSessionResult read =
        read_back(session, Limits{}, encode_open_session_result, decode_open_session_result);
    CR_CHECK(read.disposition == session.disposition);
    CR_CHECK(read.key == session.key);
    CR_CHECK(read.previous_incarnation == session.previous_incarnation);
    CR_CHECK_EQ(read.fenced_claims, session.fenced_claims);
    CR_CHECK_EQ(read.detail, session.detail);
  }

  // What a registry that is stopping really answers.
  Fixture fixture;
  fixture->Close();
  const Stream source{source_id(3), Authority{AuthorityClass::Observed, 1}};
  const Outcome<OpenSessionResult> refused = fixture->OpenSession(source.descriptor("agent"), Incarnation{1});
  CR_CHECK(refused.has_value());
  CR_CHECK(read_back(refused.value(), Limits{}, encode_open_session_result, decode_open_session_result).disposition ==
           OpenSessionResult::Disposition::RefusedClosed);
}

CR_TEST_CASE(contract, port_vocabulary_the_store_cannot_read_is_refused_at_once) {
  const TempDir directory("model-port-vocabulary");
  RegistryOptions options;
  options.store = StoreOptions{};
  options.store->path = directory.file("registry.log");
  Stream source{source_id(83), Authority{AuthorityClass::Observed, 1}};
  {
    Outcome<std::unique_ptr<Registry>> opened = Registry::Open(options);
    CR_CHECK(opened.has_value());
    Registry& registry = *opened.value();
    CR_CHECK(registry.OpenSession(source.descriptor("agent"), Incarnation{1}).has_value());
    EndpointDescriptor strange = make_endpoint(kSwitch, "sw-70", 4);
    strange.default_port_capability.accepted_connector = static_cast<ConnectorClass>(200);
    const Outcome<IngestResult> endpoint = registry.Ingest(source.make(RegisterEndpointPayload{strange}));
    CR_CHECK(endpoint.has_value());
    PublishPortCapabilityPayload publication;
    publication.port = port_of(kSwitch, 0);
    publication.capability.accepted_media = static_cast<MediaClass>(200);
    const Outcome<IngestResult> capability = registry.Ingest(source.make(publication));
    CR_CHECK(capability.has_value());
    CR_CHECK(registry.Ingest(source.make(RegisterEndpointPayload{make_endpoint(kSwitch, "sw-70", 4)})).has_value());
    registry.Close();
    // Whatever was acknowledged has to be there again.
    const Outcome<std::unique_ptr<Registry>> again = Registry::Open(options);
    CR_CHECK_MSG(again.has_value(), "the store that was just written is refused");
    CR_CHECK(again.value()->QueryEndpoint(kSwitch).has_value());
    CR_CHECK(endpoint.value().disposition == IngestDisposition::RefusedInvalid);
    CR_CHECK(capability.value().disposition == IngestDisposition::RefusedInvalid);
  }
}

CR_TEST_CASE(contract, a_recorded_refusal_names_the_record_it_refused) {
  Fixture fixture;
  Stream source{source_id(84), Authority{AuthorityClass::Observed, 1}};
  fixture.open(source, "agent");
  source.skip(4);
  const Evidence nameless = source.make(RegisterObjectPayload{make_object(ObjectId{}, "C-70")});
  CR_CHECK(fixture.try_ingest(nameless).disposition == IngestDisposition::RefusedInvalid);
  Stream stranger{source_id(85), Authority{AuthorityClass::Observed, 1}};
  CR_CHECK(fixture.try_ingest(stranger.make(attach(kCable, 0, kSwitch, 0))).disposition ==
           IngestDisposition::RefusedUnknownSource);
  const Outcome<InspectionView> view = fixture->Inspect();
  CR_CHECK(view.has_value());
  CR_CHECK_EQ(view.value().refusals.size(), std::size_t{2});
  CR_CHECK(view.value().refusals[0].source == source.id());
  CR_CHECK(view.value().refusals[0].incarnation == Incarnation{1});
  CR_CHECK(view.value().refusals[0].generation == Generation{5});
  CR_CHECK(view.value().refusals[1].source == stranger.id());
}

CR_TEST_CASE(contract, vocabulary_names_are_exact_inverses) {
  for (std::uint8_t raw = 0; raw <= static_cast<std::uint8_t>(ProvenanceClass::Synthetic); ++raw) {
    ProvenanceClass parsed = ProvenanceClass::Unknown;
    CR_CHECK(parse_provenance_class(to_string(static_cast<ProvenanceClass>(raw)), parsed));
    CR_CHECK_EQ(static_cast<std::uint8_t>(parsed), raw);
  }
  for (std::uint8_t raw = 0; raw <= static_cast<std::uint8_t>(ObjectKind::Other); ++raw) {
    ObjectKind parsed = ObjectKind::Unknown;
    CR_CHECK(parse_object_kind(to_string(static_cast<ObjectKind>(raw)), parsed));
    CR_CHECK_EQ(static_cast<std::uint8_t>(parsed), raw);
  }
  for (std::uint8_t raw = 0; raw <= static_cast<std::uint8_t>(EndpointKind::Other); ++raw) {
    EndpointKind parsed = EndpointKind::Unknown;
    CR_CHECK(parse_endpoint_kind(to_string(static_cast<EndpointKind>(raw)), parsed));
    CR_CHECK_EQ(static_cast<std::uint8_t>(parsed), raw);
  }
  for (std::uint8_t raw = 0; raw <= static_cast<std::uint8_t>(LifecycleAction::Retired); ++raw) {
    LifecycleAction parsed = LifecycleAction::Present;
    CR_CHECK(parse_lifecycle_action(to_string(static_cast<LifecycleAction>(raw)), parsed));
    CR_CHECK_EQ(static_cast<std::uint8_t>(parsed), raw);
  }
  for (std::uint16_t raw = 1; raw <= static_cast<std::uint16_t>(EvidenceKind::ReincarnateObject); ++raw) {
    EvidenceKind parsed = EvidenceKind::RegisterObject;
    CR_CHECK(parse_evidence_kind(to_string(static_cast<EvidenceKind>(raw)), parsed));
    CR_CHECK_EQ(static_cast<std::uint16_t>(parsed), raw);
  }
  ObjectKind untouched = ObjectKind::Trunk;
  CR_CHECK(!parse_object_kind("cable", untouched));
  CR_CHECK(!parse_object_kind("Cable ", untouched));
  CR_CHECK(untouched == ObjectKind::Trunk);
  CR_CHECK_EQ(to_rfc3339_utc(Timestamp{std::numeric_limits<std::int64_t>::max()}),
              std::string("2262-04-11T23:47:16.854775807Z"));
  CR_CHECK_EQ(to_rfc3339_utc(Timestamp{std::numeric_limits<std::int64_t>::min()}),
              std::string("1677-09-21T00:12:43.145224192Z"));
}
