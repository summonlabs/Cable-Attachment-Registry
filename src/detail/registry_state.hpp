// Cable Attachment Registry — internal registry state.
//
// Copyright 2026 Summon Software Labs.
// Licensed under the Apache License, Version 2.0.
//
// Internal header. The state is a set of folded records: for every claim key
// the registry keeps the record with the highest generation of that source
// incarnation. Nothing here depends on the order records arrived in, which is
// what makes the canonical graph arrival-order independent.

#ifndef CABLE_REGISTRY_DETAIL_REGISTRY_STATE_HPP
#define CABLE_REGISTRY_DETAIL_REGISTRY_STATE_HPP

#include <cstdint>
#include <map>
#include <string>
#include <type_traits>
#include <vector>

#include "cable_registry/authority.hpp"
#include "cable_registry/codec.hpp"
#include "cable_registry/digest.hpp"
#include "cable_registry/evidence.hpp"
#include "cable_registry/identity.hpp"
#include "cable_registry/ids.hpp"
#include "cable_registry/limits.hpp"
#include "cable_registry/time.hpp"

namespace cable_registry::detail {

/// Everything the registry knows about how one record was produced.
struct Attestation {
  SourceIncarnationKey owner{};
  Generation generation{};
  EvidenceId evidence{};
  Timestamp observed_at{};
  Timestamp received_at{};
  ProvenanceClass provenance = ProvenanceClass::Unknown;
  Authority authority{};
  /// Incarnation of the physical object the record was made against, when the
  /// evidence kind carries one. Zero means "not applicable".
  ObjectIncarnation object_incarnation{};
  /// True when the record was accepted or re-asserted while its source session
  /// was live in this process. Recovered records are false until renewed.
  bool asserted_in_lifetime = false;
};

struct SubjectValue;
struct LifecycleValue;
struct ReincarnationValue;

/// True for the record kinds whose superseded records appear in an object's
/// history. Only those keep the value next to the attestation.
template <class T>
inline constexpr bool kHistoryKeepsValue = std::is_same_v<T, SubjectValue> || std::is_same_v<T, LifecycleValue> ||
                                           std::is_same_v<T, ReincarnationValue>;

/// A record that lost its claim key, together with what it asserted. Without
/// the value a history answer could only guess what the record said.
template <class T>
struct SupersededRecord : Attestation {
  T value{};
  /// False when the value was not kept, or was not part of the state image the
  /// record was recovered from.
  bool value_known = false;
};

template <class T>
[[nodiscard]] SupersededRecord<T> superseded_record(const Attestation& meta, const T* value) {
  SupersededRecord<T> record;
  static_cast<Attestation&>(record) = meta;
  if constexpr (kHistoryKeepsValue<T>) {
    if (value != nullptr) {
      record.value = *value;
      record.value_known = true;
    }
  } else {
    (void)value;
  }
  return record;
}

/// A claim key's winning record plus a bounded, generation ordered ring of the
/// records it superseded. The ring keeps the highest generations, so its
/// contents are a function of the record set rather than its arrival order.
template <class T>
struct Folded {
  Attestation meta;
  T value{};
  std::vector<SupersededRecord<T>> superseded;
  std::uint32_t history_dropped = 0;
};

struct SourceRecord {
  SourceDescriptor descriptor;
  Incarnation descriptor_incarnation{};
  Incarnation current_incarnation{};
  bool described = false;
};

struct SessionRecord {
  Timestamp opened_at{};
  Generation high_water{};
  bool live = false;
  bool closed = false;
  /// The authority this incarnation was opened with. The source record keeps
  /// only the descriptor of the newest incarnation. Not known for a replaced
  /// incarnation of a store that was compacted by an older version.
  Authority authority{};
  bool authority_known = false;
  std::uint64_t accepted = 0;
  std::uint64_t refused = 0;
  std::uint64_t duplicates = 0;
  std::uint64_t missing_generations = 0;
};

/// One object side's position, as asserted by one source incarnation.
struct SubjectValue {
  ObjectIncarnation object_incarnation{};
  bool attached = false;
  PortRef port{};
  AttachmentSlot slot{};
  /// The record was a Move, and from_port names where the side came from.
  bool via_move = false;
  PortRef move_from{};

  friend bool operator==(const SubjectValue&, const SubjectValue&) noexcept = default;
};

/// One attachment slot of one port, as asserted by one source incarnation.
struct PortValue {
  ObjectIncarnation object_incarnation{};
  /// True asserts the slot is empty.
  bool empty = true;
  /// Meaningful when empty is false.
  ObjectSideRef subject{};

  friend bool operator==(const PortValue&, const PortValue&) noexcept = default;
};

struct LifecycleValue {
  ObjectIncarnation object_incarnation{};
  LifecycleAction action = LifecycleAction::Present;
  std::string reason;

  friend bool operator==(const LifecycleValue&, const LifecycleValue&) noexcept = default;
};

struct ReincarnationValue {
  ObjectIncarnation from{};
  ObjectIncarnation target{};
  std::string serial_like;
  std::string reason;

  friend bool operator==(const ReincarnationValue&, const ReincarnationValue&) noexcept = default;
};

struct ObjectCapabilityValue {
  NominalCapability capability;
};

struct PortCapabilityValue {
  PortCapability capability;
};

struct ObjectRegistrationValue {
  ObjectDescriptor descriptor;
};

struct EndpointRegistrationValue {
  EndpointDescriptor descriptor;
};

/// The key of one attachment slot record: which source incarnation asserts it,
/// and which slot of the port it is about.
struct PortSlotKey {
  SourceIncarnationKey owner{};
  /// Carried for readability at the call sites; it always equals the outer map
  /// key of the port map the record lives in.
  PortRef port{};
  AttachmentSlot slot{};

  friend bool operator==(const PortSlotKey&, const PortSlotKey&) noexcept = default;
  friend auto operator<=>(const PortSlotKey&, const PortSlotKey&) noexcept = default;
};

/// The whole registry state. Every map is ordered, so iteration is
/// deterministic without a separate sort.
struct RegistryState {
  RegistryId id{};
  Timestamp opened_at{};
  std::map<SourceId, SourceRecord> sources;
  std::map<SourceIncarnationKey, SessionRecord> sessions;
  std::map<ObjectId, std::map<SourceIncarnationKey, Folded<ObjectRegistrationValue>>> object_registrations;
  std::map<EndpointId, std::map<SourceIncarnationKey, Folded<EndpointRegistrationValue>>> endpoint_registrations;
  std::map<ObjectSideRef, std::map<SourceIncarnationKey, Folded<SubjectValue>>> subject_records;
  std::map<PortRef, std::map<PortSlotKey, Folded<PortValue>>> port_records;
  std::map<ObjectId, std::map<SourceIncarnationKey, Folded<LifecycleValue>>> lifecycle_records;
  std::map<ObjectId, std::map<SourceIncarnationKey, Folded<ReincarnationValue>>> reincarnation_records;
  std::map<ObjectId, std::map<SourceIncarnationKey, Folded<ObjectCapabilityValue>>> object_capability_records;
  std::map<PortRef, std::map<SourceIncarnationKey, Folded<PortCapabilityValue>>> port_capability_records;
};

/// Session fencing: a session is fenced once a strictly higher incarnation of
/// the same source exists.
[[nodiscard]] inline bool session_is_fenced(const RegistryState& state, const SourceIncarnationKey& key) {
  const auto source = state.sources.find(key.source);
  if (source == state.sources.end()) {
    return false;
  }
  return source->second.current_incarnation > key.incarnation;
}

/// The canonical incarnation of a physical object: the highest target asserted
/// by any reincarnation record, or one. A replacement is a physical fact: it
/// survives the fencing of the source incarnation that reported it, because
/// otherwise claims about the replaced unit would bind to its successor.
[[nodiscard]] ObjectIncarnation object_incarnation_of(const RegistryState& state, const ObjectId& object);

/// True when the object has at least one registration record.
[[nodiscard]] inline bool object_exists(const RegistryState& state, const ObjectId& object) {
  const auto found = state.object_registrations.find(object);
  return found != state.object_registrations.end() && !found->second.empty();
}

[[nodiscard]] inline bool endpoint_exists(const RegistryState& state, const EndpointId& endpoint) {
  const auto found = state.endpoint_registrations.find(endpoint);
  return found != state.endpoint_registrations.end() && !found->second.empty();
}

/// The port count of a registered endpoint, or zero when it is not registered.
[[nodiscard]] std::uint32_t endpoint_port_count(const RegistryState& state, const EndpointId& endpoint);

/// True when the port reference names a port that exists.
[[nodiscard]] inline bool port_exists(const RegistryState& state, const PortRef& port) {
  return port.index.value < endpoint_port_count(state, port.endpoint);
}

/// Canonical encoding of the whole state, used by log compaction and by the
/// recovery path that loads a compacted image.
void encode_state(Encoder& out, const RegistryState& state, const Limits& limits);
[[nodiscard]] bool decode_state(Decoder& in, const Limits& limits, RegistryState& out);

/// Resets everything that is a property of this process rather than of the
/// evidence: session liveness and per-record lifetime validation. A recovered
/// store never claims that its records are fresh.
void clear_volatile(RegistryState& state);

/// Hashes the canonical image of the accepted evidence set. It contains only
/// fields that are functions of the evidence: no receive timestamps, no
/// liveness, no lifetime flags, no registry identity. Two registries that
/// accepted the same records hash the same bytes whatever order the records
/// arrived in. The image is hashed in pieces, so its size is not bounded by the
/// ceiling of one encoder. False when a record could not be encoded.
[[nodiscard]] bool hash_provenance_image(Sha256& out, const RegistryState& state, const Limits& limits);

} // namespace cable_registry::detail


#endif // CABLE_REGISTRY_DETAIL_REGISTRY_STATE_HPP
