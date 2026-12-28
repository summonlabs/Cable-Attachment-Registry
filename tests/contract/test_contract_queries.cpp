// Cable Attachment Registry — what port, object, topology, history and
// inspection answers promise.
//
// Copyright 2026 Summon Software Labs.
// Licensed under the Apache License, Version 2.0.

#include <algorithm>
#include <atomic>
#include <concepts>
#include <cstdint>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "cable_registry/cable_attachment_registry.hpp"
#include "support/registry_fixture.hpp"
#include "support/test_harness.hpp"

using namespace cable_registry;
using namespace crtest;

namespace {

const ObjectId kCable = object_id(700);
const ObjectId kOther = object_id(701);
const EndpointId kSwitch = endpoint_id(700);
const EndpointId kPanel = endpoint_id(701);
const Authority kEqual{AuthorityClass::Observed, 5};
const Authority kHigher{AuthorityClass::Authoritative, 1};

/// Two sources and a small plant: two cables, a switch and a panel.
struct Plant {
  Fixture fixture;
  Stream left;
  Stream right;

  explicit Plant(Authority left_authority = kEqual, Authority right_authority = kEqual, std::uint32_t attachments = 1,
                 Limits limits = Limits{}, std::uint32_t history = 8)
      : fixture(limits, history), left(source_id(700), left_authority), right(source_id(701), right_authority) {
    fixture.open(left, "left");
    fixture.open(right, "right");
    fixture.ingest(left.make(RegisterObjectPayload{make_object(kCable, "Q-1")}));
    fixture.ingest(left.make(RegisterObjectPayload{make_object(kOther, "Q-2")}));
    fixture.ingest(left.make(RegisterEndpointPayload{make_endpoint(kSwitch, "sw", 8, attachments)}));
    fixture.ingest(left.make(RegisterEndpointPayload{make_endpoint(kPanel, "pp", 8, attachments)}));
  }
};

ReincarnateObjectPayload replace_unit(ObjectId object, std::uint64_t from, std::string serial = {}) {
  ReincarnateObjectPayload payload;
  payload.object = object;
  payload.from_incarnation = ObjectIncarnation{from};
  payload.new_serial_like = std::move(serial);
  payload.reason = "swapped";
  return payload;
}

SetLifecyclePayload assert_state(ObjectId object, LifecycleAction action, std::uint64_t incarnation,
                                 std::string reason = {}) {
  SetLifecyclePayload payload = lifecycle(object, action, std::move(reason));
  payload.object_incarnation = ObjectIncarnation{incarnation};
  return payload;
}

/// The same source after a restart.
Stream restarted(const Stream& stream, Authority authority) {
  Stream next(stream.id(), authority);
  next.set_incarnation(Incarnation{stream.incarnation().value + 1});
  return next;
}

bool has_note(const std::vector<ConflictNote>& notes, ConflictReason reason) {
  return std::any_of(notes.begin(), notes.end(), [&](const ConflictNote& note) { return note.reason == reason; });
}

std::size_t cited(const std::vector<ConflictNote>& notes, ConflictReason reason) {
  std::size_t claims = 0;
  for (const ConflictNote& note : notes) {
    if (note.reason == reason) {
      claims += note.claims.size();
    }
  }
  return claims;
}

std::vector<LifecycleEvent> events_of(Fixture& fixture, ObjectId object, LifecycleEventKind kind) {
  const Outcome<ObjectHistory> history = fixture->QueryHistory(object);
  CR_CHECK(history.has_value());
  std::vector<LifecycleEvent> events;
  for (const LifecycleEvent& event : history.value().events) {
    if (event.kind == kind) {
      events.push_back(event);
    }
  }
  return events;
}

InspectionView inspect(Fixture& fixture, std::uint32_t max_entries = 64) {
  const Outcome<InspectionView> view = fixture->Inspect(max_entries);
  CR_CHECK(view.has_value());
  return view.value();
}

std::unique_ptr<Registry> open_store(const std::string& path) {
  RegistryOptions options;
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

// -- locking -----------------------------------------------------------------

CR_TEST_CASE(contract, a_topology_query_does_not_wait_for_a_writer_that_waits_for_it) {
  Fixture fixture;
  Stream source{source_id(710), kEqual};
  fixture.open(source, "agent");
  fixture.ingest(source.make(RegisterObjectPayload{make_object(kCable, "T-1")}));
  for (std::uint32_t index = 0; index < 64; ++index) {
    fixture.ingest(source.make(RegisterEndpointPayload{make_endpoint(endpoint_id(7000 + index), "sw", 4)}));
  }

  std::atomic<int> readers{4};
  std::vector<std::thread> threads;
  for (int reader = 0; reader < 4; ++reader) {
    threads.emplace_back([&] {
      for (int round = 0; round < 600; ++round) {
        const Outcome<TopologyView> view = fixture->QueryTopology();
        if (!view.has_value() || view.value().endpoints.size() != 64) {
          break;
        }
      }
      --readers;
    });
  }
  std::uint32_t port = 0;
  while (readers.load() != 0) {
    fixture.ingest(source.make(attach(kCable, 0, endpoint_id(7000), port % 4)));
    ++port;
  }
  for (std::thread& thread : threads) {
    thread.join();
  }
  CR_CHECK(port > 0);
}

// -- replacement and lifecycle -------------------------------------------------

CR_TEST_CASE(contract, a_replacement_outlives_the_restart_of_the_source_that_reported_it) {
  Plant plant;
  plant.fixture.ingest(plant.right.make(attach(kCable, 0, kSwitch, 0)));
  plant.fixture.ingest(plant.left.make(replace_unit(kCable, 1, "SN-NEW")));
  CR_CHECK(plant.fixture.port(kSwitch, 0).state == PortAttachmentState::Unknown);

  const Stream next = restarted(plant.left, kEqual);
  plant.fixture.open(next, "left");
  // The claim was made about the old unit and can never bind to the new one.
  CR_CHECK(plant.fixture.port(kSwitch, 0).state == PortAttachmentState::Unknown);
  const ObjectView cable = plant.fixture.object(kCable);
  CR_CHECK_EQ(cable.incarnation.value, std::uint64_t{2});
  CR_CHECK_EQ(cable.serial_like, std::string("SN-NEW"));
  CR_CHECK(cable.sides[0].state == PortAttachmentState::Unknown);
}

CR_TEST_CASE(contract, a_quarantine_of_the_replacement_unit_holds) {
  Plant plant;
  plant.fixture.ingest(plant.left.make(replace_unit(kCable, 1)));
  plant.fixture.ingest(plant.left.make(attach(kCable, 0, kSwitch, 0, ObjectIncarnation{2})));
  CR_CHECK(plant.fixture.port(kSwitch, 0).state == PortAttachmentState::Attached);
  plant.fixture.ingest(plant.left.make(assert_state(kCable, LifecycleAction::Quarantined, 2)));
  CR_CHECK(plant.fixture.object(kCable).lifecycle == LifecycleState::Quarantined);
  CR_CHECK(plant.fixture.port(kSwitch, 0).state == PortAttachmentState::Unknown);
}

CR_TEST_CASE(contract, a_retirement_of_the_replacement_unit_holds) {
  Plant plant;
  plant.fixture.ingest(plant.left.make(replace_unit(kCable, 1)));
  plant.fixture.ingest(plant.right.make(assert_state(kCable, LifecycleAction::Retired, 2)));
  CR_CHECK(plant.fixture.object(kCable).lifecycle == LifecycleState::Retired);
}

CR_TEST_CASE(contract, an_excluded_object_is_attached_nowhere) {
  for (const LifecycleAction action :
       {LifecycleAction::Quarantined, LifecycleAction::Removed, LifecycleAction::Retired}) {
    Plant plant;
    plant.fixture.ingest(plant.left.make(attach(kCable, 0, kSwitch, 0)));
    plant.fixture.ingest(plant.left.make(assert_state(kCable, action, 1)));
    CR_CHECK(plant.fixture.port(kSwitch, 0).state == PortAttachmentState::Unknown);
    const ObjectView cable = plant.fixture.object(kCable);
    CR_CHECK(cable.sides[0].state == PortAttachmentState::Unknown);
    CR_CHECK(cable.sides[0].edges.empty());
    const TopologySnapshot snapshot = plant.fixture.snapshot();
    for (const SnapshotObject& object : snapshot.objects) {
      CR_CHECK(object.attachments.empty());
    }
  }
}

CR_TEST_CASE(contract, a_vacated_port_stays_empty_when_the_cable_is_retired) {
  Plant plant;
  plant.fixture.ingest(plant.left.make(attach(kCable, 0, kSwitch, 0)));
  plant.fixture.ingest(plant.left.make(detach(kCable, 0, true, kSwitch, 0)));
  CR_CHECK(plant.fixture.port(kSwitch, 0).state == PortAttachmentState::Empty);
  plant.fixture.ingest(plant.left.make(assert_state(kCable, LifecycleAction::Retired, 1)));
  CR_CHECK(plant.fixture.port(kSwitch, 0).state == PortAttachmentState::Empty);
}

// -- port view against object view ----------------------------------------------

CR_TEST_CASE(contract, a_port_gives_up_a_cable_that_a_higher_authority_sees_elsewhere) {
  Plant plant(kEqual, kHigher);
  plant.fixture.ingest(plant.left.make(attach(kCable, 0, kSwitch, 0)));
  plant.fixture.ingest(plant.right.make(attach(kCable, 0, kPanel, 3)));
  const ObjectView cable = plant.fixture.object(kCable);
  CR_CHECK_EQ(cable.sides[0].edges.size(), std::size_t{1});
  CR_CHECK(cable.sides[0].edges[0].port == port_of(kPanel, 3));
  CR_CHECK(plant.fixture.port(kPanel, 3).state == PortAttachmentState::Attached);
  CR_CHECK(plant.fixture.port(kSwitch, 0).state == PortAttachmentState::Unknown);
}

CR_TEST_CASE(contract, attached_and_not_attached_at_equal_authority_is_a_cited_conflict_in_both_views) {
  Plant plant;
  plant.fixture.ingest(plant.left.make(attach(kCable, 0, kSwitch, 0)));
  plant.fixture.ingest(plant.right.make(detach(kCable, 0, false, kSwitch, 0)));
  const ObjectView cable = plant.fixture.object(kCable);
  CR_CHECK(cable.sides[0].state == PortAttachmentState::Conflicting);
  CR_CHECK_EQ(cited(cable.sides[0].conflicts, ConflictReason::EmptyAndOccupied), std::size_t{2});
  const PortView port = plant.fixture.port(kSwitch, 0);
  CR_CHECK(port.state == PortAttachmentState::Conflicting);
  CR_CHECK_EQ(cited(port.conflicts, ConflictReason::EmptyAndOccupied), std::size_t{2});
}

CR_TEST_CASE(contract, an_edge_cites_only_the_claims_that_name_its_port) {
  Plant plant(kEqual, kEqual, 4);
  // The first source names the higher port, so the order of the sources and
  // the order of the ports differ.
  plant.fixture.ingest(plant.left.make(attach(kCable, 0, kSwitch, 5, ObjectIncarnation{1}, 1)));
  plant.fixture.ingest(plant.right.make(attach(kCable, 0, kSwitch, 2, ObjectIncarnation{1}, 3)));
  const ObjectView cable = plant.fixture.object(kCable);
  CR_CHECK_EQ(cable.sides[0].edges.size(), std::size_t{2});
  for (const AttachmentEdge& edge : cable.sides[0].edges) {
    const bool from_left = edge.port == port_of(kSwitch, 5);
    CR_CHECK_EQ(edge.slot.value, from_left ? std::uint32_t{1} : std::uint32_t{3});
    CR_CHECK_EQ(edge.claims.size(), std::size_t{1});
    CR_CHECK(edge.claims[0].source == (from_left ? plant.left.id() : plant.right.id()));
  }
}

CR_TEST_CASE(contract, port_and_object_name_the_same_slot) {
  Plant plant(kEqual, kEqual, 4);
  plant.fixture.ingest(plant.left.make(attach(kCable, 0, kSwitch, 0, ObjectIncarnation{1}, 1)));
  plant.fixture.ingest(plant.right.make(attach(kCable, 0, kSwitch, 0, ObjectIncarnation{1}, 2)));
  const PortView port = plant.fixture.port(kSwitch, 0);
  const ObjectView cable = plant.fixture.object(kCable);
  CR_CHECK_EQ(port.edges.size(), std::size_t{1});
  CR_CHECK_EQ(cable.sides[0].edges.size(), std::size_t{1});
  CR_CHECK_EQ(port.edges[0].slot.value, cable.sides[0].edges[0].slot.value);
}

CR_TEST_CASE(contract, an_empty_slot_does_not_dispute_the_slot_beside_it) {
  Plant plant(kEqual, kEqual, 4);
  plant.fixture.ingest(plant.left.make(attach(kCable, 0, kSwitch, 0, ObjectIncarnation{1}, 0)));
  plant.fixture.ingest(plant.left.make(attach(kOther, 0, kSwitch, 0, ObjectIncarnation{1}, 1)));
  plant.fixture.ingest(plant.left.make(detach(kCable, 0, true, kSwitch, 0, ObjectIncarnation{1}, 0)));
  const PortView port = plant.fixture.port(kSwitch, 0);
  CR_CHECK(port.state == PortAttachmentState::Attached);
  CR_CHECK_EQ(port.edges.size(), std::size_t{1});
  CR_CHECK(port.edges[0].subject.object == kOther);
  CR_CHECK(port.conflicts.empty());
  CR_CHECK_EQ(port.emptiness_claims_total, std::uint32_t{1});
}

CR_TEST_CASE(contract, the_same_slot_empty_and_occupied_still_conflicts) {
  Plant plant(kEqual, kEqual, 4);
  plant.fixture.ingest(plant.left.make(attach(kCable, 0, kSwitch, 0, ObjectIncarnation{1}, 2)));
  plant.fixture.ingest(plant.right.make(detach(kOther, 0, true, kSwitch, 0, ObjectIncarnation{1}, 2)));
  const PortView port = plant.fixture.port(kSwitch, 0);
  CR_CHECK(port.state == PortAttachmentState::Conflicting);
  CR_CHECK_EQ(cited(port.conflicts, ConflictReason::EmptyAndOccupied), std::size_t{2});
}

CR_TEST_CASE(contract, a_pending_attachment_is_not_in_the_graph) {
  Plant plant;
  const IngestResult pending = plant.fixture.try_ingest(plant.left.make(attach(kCable, 0, endpoint_id(799), 0)));
  CR_CHECK(pending.disposition == IngestDisposition::AcceptedPendingReference);
  CR_CHECK(plant.fixture.object(kCable).sides[0].state == PortAttachmentState::Unknown);
  CR_CHECK(plant.fixture->QueryPortsByState(PortAttachmentState::Attached).empty());
  CR_CHECK_EQ(plant.fixture.snapshot().summary.ports_attached, std::uint64_t{0});
  CR_CHECK_EQ(plant.fixture.snapshot().summary.objects_attached, std::uint64_t{0});

  plant.fixture.ingest(plant.left.make(RegisterEndpointPayload{make_endpoint(endpoint_id(799), "late")}));
  CR_CHECK(plant.fixture.object(kCable).sides[0].state == PortAttachmentState::Attached);
  CR_CHECK(plant.fixture.port(endpoint_id(799), 0).state == PortAttachmentState::Attached);
}

CR_TEST_CASE(contract, a_side_the_object_does_not_have_is_attached_nowhere) {
  Plant plant;
  plant.fixture.ingest(plant.left.make(attach(kCable, 7, kSwitch, 0)));
  CR_CHECK(plant.fixture.port(kSwitch, 0).state == PortAttachmentState::Unknown);
  CR_CHECK(plant.fixture.object(kCable).lifecycle == LifecycleState::Registered);
  CR_CHECK(inspect(plant.fixture).summary.claims_pending > 0);
}

CR_TEST_CASE(contract, a_lower_claim_is_retained_in_the_object_view) {
  Plant plant(kEqual, kHigher);
  plant.fixture.ingest(plant.left.make(attach(kCable, 0, kSwitch, 0)));
  plant.fixture.ingest(plant.right.make(attach(kCable, 0, kPanel, 3)));
  const ObjectView cable = plant.fixture.object(kCable);
  CR_CHECK_EQ(cable.sides[0].edges.size(), std::size_t{1});
  CR_CHECK_EQ(cable.sides[0].edges[0].overridden_total, std::uint32_t{1});
  CR_CHECK_EQ(cable.sides[0].edges[0].overridden.size(), std::size_t{1});
  CR_CHECK(cable.sides[0].edges[0].overridden[0].source == plant.left.id());
}

// -- capabilities ----------------------------------------------------------------

CR_TEST_CASE(contract, an_undeclared_side_is_described_by_its_object) {
  Fixture fixture;
  Stream source{source_id(711), kEqual};
  fixture.open(source, "agent");
  ObjectDescriptor cord = make_object(kCable, "Q-3", 2, ConnectorClass::Lc, MediaClass::SinglemodeFiber);
  cord.sides.assign(2, ObjectSideDescriptor{});
  fixture.ingest(source.make(RegisterObjectPayload{cord}));
  fixture.ingest(source.make(RegisterEndpointPayload{make_endpoint(kSwitch, "sw")}));
  fixture.ingest(source.make(attach(kCable, 0, kSwitch, 0)));
  const PortView port = fixture.port(kSwitch, 0);
  CR_CHECK(port.state == PortAttachmentState::Attached);
  CR_CHECK(!port.edges[0].connector_compatible);
  CR_CHECK(!port.edges[0].media_compatible);
  CR_CHECK(has_note(port.conflicts, ConflictReason::IncompatibleConnector));
  CR_CHECK(!fixture.object(kCable).sides[0].edges[0].connector_compatible);
}

CR_TEST_CASE(contract, sources_that_differ_about_a_capability_are_both_cited) {
  Plant plant;
  PublishPortCapabilityPayload port_capability;
  port_capability.port = port_of(kSwitch, 0);
  port_capability.capability.max_simultaneous_attachments = 2;
  plant.fixture.ingest(plant.left.make(port_capability));
  CR_CHECK(!has_note(plant.fixture.port(kSwitch, 0).conflicts, ConflictReason::CapabilityConflict));
  port_capability.capability.max_simultaneous_attachments = 3;
  plant.fixture.ingest(plant.right.make(port_capability));
  CR_CHECK_EQ(cited(plant.fixture.port(kSwitch, 0).conflicts, ConflictReason::CapabilityConflict), std::size_t{2});

  PublishObjectCapabilityPayload object_capability;
  object_capability.object = kCable;
  object_capability.capability.capability_code = "A";
  plant.fixture.ingest(plant.left.make(object_capability));
  object_capability.capability.capability_code = "B";
  plant.fixture.ingest(plant.right.make(object_capability));
  CR_CHECK_EQ(cited(plant.fixture.object(kCable).conflicts, ConflictReason::CapabilityConflict), std::size_t{2});
}

CR_TEST_CASE(contract, an_endpoint_answer_covers_every_port_that_exists) {
  Plant plant;
  plant.fixture.ingest(plant.right.make(RegisterEndpointPayload{make_endpoint(kSwitch, "sw", 12)}));
  plant.fixture.ingest(plant.right.make(attach(kCable, 0, kSwitch, 11)));
  CR_CHECK(plant.fixture.port(kSwitch, 11).state == PortAttachmentState::Attached);
  const Outcome<EndpointView> endpoint = plant.fixture->QueryEndpoint(kSwitch, true);
  CR_CHECK(endpoint.has_value());
  CR_CHECK_EQ(endpoint.value().port_count, std::uint32_t{12});
  CR_CHECK_EQ(endpoint.value().ports.size(), std::size_t{12});
  CR_CHECK(endpoint.value().ports[11].state == PortAttachmentState::Attached);
}

// -- validation ------------------------------------------------------------------

CR_TEST_CASE(contract, only_winning_claims_decide_the_validation_of_an_object) {
  TempDir directory("queries-validation");
  const std::string path = directory.file("registry.log");
  Stream low{source_id(712), kEqual};
  Stream high{source_id(713), kHigher};
  {
    const std::unique_ptr<Registry> registry = open_store(path);
    CR_CHECK(registry->OpenSession(low.descriptor("low"), Incarnation{1}).has_value());
    CR_CHECK(registry->OpenSession(high.descriptor("high"), Incarnation{1}).has_value());
    publish(*registry, low.make(RegisterObjectPayload{make_object(kCable, "V-1")}));
    publish(*registry, low.make(RegisterEndpointPayload{make_endpoint(kSwitch, "sw")}));
    publish(*registry, low.make(attach(kCable, 0, kSwitch, 0)));
    publish(*registry, high.make(attach(kCable, 0, kSwitch, 0)));
    registry->Close();
  }
  const std::unique_ptr<Registry> registry = open_store(path);
  CR_CHECK(registry->OpenSession(low.descriptor("low"), Incarnation{1}).has_value());
  publish(*registry, low.make(attach(kCable, 0, kSwitch, 0)));
  // Only the losing source spoke in this lifetime.
  CR_CHECK(registry->QueryPort(port_of(kSwitch, 0)).value().validation == ValidationState::Unvalidated);
  CR_CHECK(registry->QueryObject(kCable).value().sides[0].validation == ValidationState::Unvalidated);
  registry->Close();
}

CR_TEST_CASE(contract, a_conflict_is_validated_only_when_both_sides_of_it_are) {
  TempDir directory("queries-conflict");
  const std::string path = directory.file("registry.log");
  Stream one{source_id(714), kEqual};
  Stream two{source_id(715), kEqual};
  {
    const std::unique_ptr<Registry> registry = open_store(path);
    CR_CHECK(registry->OpenSession(one.descriptor("one"), Incarnation{1}).has_value());
    CR_CHECK(registry->OpenSession(two.descriptor("two"), Incarnation{1}).has_value());
    publish(*registry, one.make(RegisterObjectPayload{make_object(kCable, "V-2")}));
    publish(*registry, one.make(RegisterEndpointPayload{make_endpoint(kSwitch, "sw")}));
    publish(*registry, one.make(attach(kCable, 0, kSwitch, 0)));
    publish(*registry, two.make(detach(kCable, 0, false, kSwitch, 0)));
    registry->Close();
  }
  const std::unique_ptr<Registry> registry = open_store(path);
  CR_CHECK(registry->OpenSession(one.descriptor("one"), Incarnation{1}).has_value());
  publish(*registry, one.make(attach(kCable, 0, kSwitch, 0)));
  const ObjectView cable = registry->QueryObject(kCable).value();
  CR_CHECK(cable.sides[0].state == PortAttachmentState::Conflicting);
  CR_CHECK(cable.sides[0].validation == ValidationState::PartiallyValidated);
  registry->Close();
}

CR_TEST_CASE(contract, leaving_out_the_sides_does_not_change_the_validation) {
  Plant plant;
  plant.fixture.ingest(plant.left.make(attach(kCable, 0, kSwitch, 0)));
  QueryOptions brief;
  brief.include_object_sides = false;
  CR_CHECK(plant.fixture.object(kCable).validation == ValidationState::Validated);
  CR_CHECK(plant.fixture.object(kCable, brief).validation == ValidationState::Validated);
  CR_CHECK(plant.fixture.object(kCable, brief).sides.empty());
}

// -- history ---------------------------------------------------------------------

CR_TEST_CASE(contract, history_says_what_each_record_said) {
  Plant plant;
  plant.fixture.ingest(plant.left.make(attach(kCable, 0, kSwitch, 0)));
  plant.fixture.ingest(plant.left.make(move(kCable, 0, kSwitch, 0, kPanel, 3)));
  plant.fixture.ingest(plant.left.make(detach(kCable, 0, true, kPanel, 3)));

  const std::vector<LifecycleEvent> attached = events_of(plant.fixture, kCable, LifecycleEventKind::Attached);
  CR_CHECK_EQ(attached.size(), std::size_t{1});
  CR_CHECK(attached[0].port == port_of(kSwitch, 0));
  const std::vector<LifecycleEvent> moved = events_of(plant.fixture, kCable, LifecycleEventKind::Moved);
  CR_CHECK_EQ(moved.size(), std::size_t{1});
  CR_CHECK(moved[0].has_from_port);
  CR_CHECK(moved[0].from_port == port_of(kSwitch, 0));
  CR_CHECK(moved[0].port == port_of(kPanel, 3));
  CR_CHECK_EQ(events_of(plant.fixture, kCable, LifecycleEventKind::Detached).size(), std::size_t{1});
}

CR_TEST_CASE(contract, history_keeps_a_quarantine_after_its_release) {
  Plant plant;
  plant.fixture.ingest(plant.left.make(lifecycle(kCable, LifecycleAction::Quarantined, "suspect")));
  plant.fixture.ingest(plant.left.make(lifecycle(kCable, LifecycleAction::Present, "cleared")));
  const std::vector<LifecycleEvent> quarantined = events_of(plant.fixture, kCable, LifecycleEventKind::Quarantined);
  CR_CHECK_EQ(quarantined.size(), std::size_t{1});
  CR_CHECK_EQ(quarantined[0].detail, std::string("suspect"));
  CR_CHECK_EQ(events_of(plant.fixture, kCable, LifecycleEventKind::Released).size(), std::size_t{1});
}

CR_TEST_CASE(contract, history_survives_a_replacement_and_a_restart_of_the_source) {
  Plant plant;
  plant.fixture.ingest(plant.left.make(attach(kCable, 0, kSwitch, 0)));
  plant.fixture.ingest(plant.left.make(replace_unit(kCable, 1)));
  std::vector<LifecycleEvent> attached = events_of(plant.fixture, kCable, LifecycleEventKind::Attached);
  CR_CHECK_EQ(attached.size(), std::size_t{1});
  CR_CHECK_EQ(attached[0].object_incarnation.value, std::uint64_t{1});

  plant.fixture.open(restarted(plant.left, kEqual), "left");
  CR_CHECK_EQ(events_of(plant.fixture, kCable, LifecycleEventKind::Attached).size(), std::size_t{1});
  const std::vector<LifecycleEvent> replaced = events_of(plant.fixture, kCable, LifecycleEventKind::Reincarnated);
  CR_CHECK_EQ(replaced.size(), std::size_t{1});
  CR_CHECK_EQ(replaced[0].object_incarnation.value, std::uint64_t{2});
}

CR_TEST_CASE(contract, history_accounts_for_every_event_it_dropped) {
  Plant plant(kEqual, kEqual, 1, Limits{}, 3);
  constexpr std::uint32_t kMoves = 20;
  for (std::uint32_t index = 0; index < kMoves; ++index) {
    plant.fixture.ingest(plant.left.make(attach(kCable, 0, kSwitch, index % 8)));
  }
  const Outcome<ObjectHistory> whole = plant.fixture->QueryHistory(kCable);
  CR_CHECK(whole.has_value());
  // One registration and twenty attachments were accepted.
  CR_CHECK_EQ(whole.value().events.size() + whole.value().dropped_events, std::size_t{kMoves + 1});
  const Outcome<ObjectHistory> newest = plant.fixture->QueryHistory(kCable, 2);
  CR_CHECK(newest.has_value());
  CR_CHECK_EQ(newest.value().events.size(), std::size_t{2});
  CR_CHECK_EQ(newest.value().dropped_events, std::uint32_t{kMoves - 1});
  CR_CHECK(newest.value().events[1].port == port_of(kSwitch, (kMoves - 1) % 8));
}

CR_TEST_CASE(contract, history_survives_a_compaction) {
  TempDir directory("queries-history");
  const std::string path = directory.file("registry.log");
  Stream source{source_id(716), kEqual};
  ObjectHistory before;
  {
    const std::unique_ptr<Registry> registry = open_store(path);
    CR_CHECK(registry->OpenSession(source.descriptor("agent"), Incarnation{1}).has_value());
    publish(*registry, source.make(RegisterObjectPayload{make_object(kCable, "H-1")}));
    publish(*registry, source.make(RegisterEndpointPayload{make_endpoint(kSwitch, "sw")}));
    publish(*registry, source.make(attach(kCable, 0, kSwitch, 0)));
    publish(*registry, source.make(move(kCable, 0, kSwitch, 0, kSwitch, 1)));
    publish(*registry, source.make(detach(kCable, 0, true, kSwitch, 1)));
    CR_CHECK(registry->Compact().has_value());
    before = registry->QueryHistory(kCable).value();
    registry->Close();
  }
  const std::unique_ptr<Registry> registry = open_store(path);
  const ObjectHistory after = registry->QueryHistory(kCable).value();
  CR_CHECK_EQ(after.events.size(), std::size_t{4});
  CR_CHECK(after.events[1].kind == LifecycleEventKind::Attached);
  CR_CHECK(after.events[1].port == port_of(kSwitch, 0));
  CR_CHECK(after.events[2].kind == LifecycleEventKind::Moved);
  CR_CHECK(after == before);
  registry->Close();
}

CR_TEST_CASE(contract, the_history_of_every_object_costs_one_pass) {
  Fixture fixture;
  Stream source{source_id(717), kEqual};
  fixture.open(source, "agent");
  fixture.ingest(source.make(RegisterEndpointPayload{make_endpoint(kSwitch, "sw", 1)}));
  constexpr std::uint32_t kObjects = 100000;
  for (std::uint32_t index = 0; index < kObjects; ++index) {
    fixture.ingest(source.make(RegisterObjectPayload{make_object(object_id(1000000 + index), {}, 1)}));
    fixture.ingest(source.make(detach(object_id(1000000 + index), 0, false, kSwitch, 0)));
  }
  QueryOptions options;
  options.include_history = true;
  options.include_object_sides = false;
  const Outcome<TopologyView> view = fixture->QueryTopology(options);
  CR_CHECK(view.has_value());
  CR_CHECK_EQ(view.value().objects.size(), std::size_t{kObjects});
  CR_CHECK_EQ(view.value().objects.back().history.size(), std::size_t{2});
}

// -- counts and inspection ----------------------------------------------------------

CR_TEST_CASE(contract, one_lifecycle_conflict_counts_once) {
  Plant plant;
  plant.fixture.ingest(plant.left.make(lifecycle(kCable, LifecycleAction::Present)));
  plant.fixture.ingest(plant.right.make(lifecycle(kCable, LifecycleAction::Quarantined)));
  const Outcome<TopologyView> view = plant.fixture->QueryTopology();
  CR_CHECK(view.has_value());
  CR_CHECK(plant.fixture.object(kCable).lifecycle == LifecycleState::Conflicting);
  CR_CHECK_EQ(view.value().summary.conflicts, std::uint64_t{1});
}

CR_TEST_CASE(contract, a_claim_about_a_future_unit_is_pending_and_not_fenced) {
  Plant plant;
  const IngestResult early =
      plant.fixture.try_ingest(plant.left.make(attach(kCable, 0, kSwitch, 0, ObjectIncarnation{2})));
  CR_CHECK(early.disposition == IngestDisposition::AcceptedPendingIncarnation);
  const InspectionView view = inspect(plant.fixture);
  CR_CHECK(view.fenced_objects.empty());
  CR_CHECK_EQ(view.summary.claims_fenced, std::uint64_t{0});
  CR_CHECK_EQ(view.summary.claims_pending, std::uint64_t{2});
  CR_CHECK_EQ(plant.fixture->Stats().evidence_fenced, std::uint64_t{0});
}

CR_TEST_CASE(contract, a_fenced_record_is_not_pending) {
  Plant plant;
  plant.fixture.ingest(plant.left.make(attach(kCable, 0, endpoint_id(799), 0)));
  CR_CHECK(plant.fixture->Stats().evidence_pending > 0);
  plant.fixture.open(restarted(plant.left, kEqual), "left");
  CR_CHECK_EQ(plant.fixture->Stats().evidence_pending, std::uint64_t{0});
  CR_CHECK(inspect(plant.fixture).pending_references.empty());
}

CR_TEST_CASE(contract, inspection_lists_every_record_that_waits) {
  Plant plant;
  const ObjectId missing = object_id(790);
  // Two sources name one unregistered port, and four more records wait for an
  // object that nobody registered.
  plant.fixture.ingest(plant.left.make(attach(kCable, 0, endpoint_id(799), 0)));
  plant.fixture.ingest(plant.right.make(attach(kOther, 0, endpoint_id(799), 0)));
  plant.fixture.ingest(plant.left.make(detach(missing, 0, false, kSwitch, 0)));
  plant.fixture.ingest(plant.left.make(lifecycle(missing, LifecycleAction::Quarantined)));
  plant.fixture.ingest(plant.left.make(replace_unit(missing, 1)));
  PublishObjectCapabilityPayload capability;
  capability.object = missing;
  plant.fixture.ingest(plant.left.make(capability));

  const InspectionView view = inspect(plant.fixture);
  CR_CHECK_EQ(view.pending_references.size(), std::size_t{6});
  std::vector<EvidenceKind> kinds;
  for (const PendingReferenceView& pending : view.pending_references) {
    kinds.push_back(pending.kind);
  }
  for (const EvidenceKind kind : {EvidenceKind::Attach, EvidenceKind::Detach, EvidenceKind::SetLifecycle,
                                  EvidenceKind::ReincarnateObject, EvidenceKind::PublishObjectCapability}) {
    CR_CHECK(std::count(kinds.begin(), kinds.end(), kind) == (kind == EvidenceKind::Attach ? 2 : 1));
  }
}

CR_TEST_CASE(contract, inspection_bounds_its_lists_and_not_its_counts) {
  Plant plant;
  plant.fixture.ingest(plant.left.make(attach(kCable, 0, kSwitch, 0)));
  plant.fixture.ingest(plant.left.make(attach(kOther, 0, kSwitch, 1)));
  for (std::uint32_t index = 0; index < 3; ++index) {
    plant.fixture.ingest(plant.left.make(attach(object_id(780 + index), 0, kPanel, index)));
    CR_CHECK(!plant.fixture.try_ingest(plant.left.make(attach(ObjectId{}, 0, kSwitch, 0))).accepted());
  }
  const InspectionView all = inspect(plant.fixture);
  const InspectionView one = inspect(plant.fixture, 1);
  CR_CHECK_EQ(all.pending_references.size(), std::size_t{3});
  CR_CHECK_EQ(one.pending_references.size(), std::size_t{1});
  CR_CHECK_EQ(one.refusals.size(), std::size_t{1});
  CR_CHECK(one.refusals[0].evidence == all.refusals.back().evidence);
  CR_CHECK_EQ(one.summary.ports_attached, std::uint64_t{2});
  CR_CHECK_EQ(one.summary.objects_total, std::uint64_t{2});
  CR_CHECK(one.summary == all.summary);
}

CR_TEST_CASE(contract, inspection_answers_can_be_compared) {
  CR_CHECK_EQ(std::equality_comparable<FencedSessionView>, true);
  CR_CHECK_EQ(std::equality_comparable<FencedObjectView>, true);
  CR_CHECK_EQ(std::equality_comparable<PendingReferenceView>, true);
  CR_CHECK_EQ(std::equality_comparable<RefusalView>, true);
  CR_CHECK_EQ(std::equality_comparable<InspectionView>, true);
}

CR_TEST_CASE(contract, a_topology_that_does_not_fit_is_refused_and_not_shortened) {
  Limits limits;
  limits.max_snapshot_entries = 2;
  Fixture fixture(limits);
  Stream source{source_id(718), kEqual};
  fixture.open(source, "agent");
  for (std::uint32_t index = 0; index < 2; ++index) {
    fixture.ingest(source.make(RegisterObjectPayload{make_object(object_id(770 + index), "L-" + std::to_string(index))}));
  }
  CR_CHECK(fixture->QueryTopology().has_value());
  fixture.ingest(source.make(RegisterObjectPayload{make_object(object_id(772), "L-2")}));
  const Outcome<TopologyView> view = fixture->QueryTopology();
  CR_CHECK(!view.has_value());
  CR_CHECK(view.error().code() == ErrorCode::CapacityExceeded);
  QueryOptions one;
  one.object = object_id(772);
  CR_CHECK(fixture->QueryTopology(one).has_value());
}
