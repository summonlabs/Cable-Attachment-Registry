// Cable Attachment Registry — inspection and publication command line tool.
//
// Copyright 2026 Summon Software Labs.
// Licensed under the Apache License, Version 2.0.
//
// The tool works against a local store (opening it in process) or against a
// running daemon over the framed transport. Every command goes through the
// same handle, so it behaves identically either way, and the script runner
// keeps one monotonic generation counter per publisher so a test can drive a
// realistic evidence stream from a shell.

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <limits>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include <system_error>
#include <vector>

#include "cable_registry/cable_attachment_registry.hpp"

namespace {

using namespace cable_registry;

struct Options {
  std::string store;
  std::string host = "127.0.0.1";
  std::uint16_t port = 0;
  bool has_endpoint = false;
  bool no_fsync = false;
  bool salvage = false;
  bool verbose = false;
  bool quiet = false;
  bool live_only = false;
  /// Where the snapshot command writes the canonical encoding.
  std::string out;
  /// When set, the CLI derives every observation time from this base instead of
  /// reading the wall clock, so a scripted publication is reproducible and two
  /// independent runs produce the same canonical snapshot digest.
  bool fixed_time = false;
  std::int64_t time_base = 0;
};

struct StreamState {
  SourceId id{};
  Incarnation incarnation{1};
  Generation generation{};
  std::string name;
};

/// What ends a script. The runner catches it to name the line it stopped at.
struct ScriptFailure {
  std::string message;
  int code = 2;
};

/// Set while a script line runs.
bool in_script = false;

[[noreturn]] void die(const std::string& message, int code = 2) {
  if (in_script) {
    throw ScriptFailure{message, code};
  }
  std::fprintf(stderr, "%s\n", message.c_str());
  std::exit(code);
}

/// Reads the whole of @p text as a number of type T: no sign the type cannot
/// hold, no blank, no trailing text, no value above the type.
template <class T>
T parse_number(const std::string& text, const char* what) {
  if (text.empty()) {
    die(std::string("missing ") + what);
  }
  T value{};
  const char* end = text.data() + text.size();
  const std::from_chars_result read = std::from_chars(text.data(), end, value);
  if (read.ec != std::errc() || read.ptr != end) {
    die(std::string("could not read ") + what + " from '" + text + "'");
  }
  return value;
}

std::uint64_t parse_u64(const std::string& text, const char* what) {
  return parse_number<std::uint64_t>(text, what);
}

std::uint32_t parse_u32(const std::string& text, const char* what) {
  return parse_number<std::uint32_t>(text, what);
}

Id128 parse_id(const std::string& text, const char* what) {
  Id128 value{};
  if (!parse_hex_id(text, value) || value.is_nil()) {
    die(std::string("could not read a non-nil 128 bit ") + what + " from '" + text + "'");
  }
  return value;
}

std::string field(const std::vector<std::string>& fields, std::size_t index, const char* what) {
  if (index >= fields.size()) {
    die(std::string("missing ") + what);
  }
  return fields[index];
}

/// Refuses fields a command would otherwise drop in silence.
void expect_at_most(const std::vector<std::string>& fields, std::size_t count) {
  if (fields.size() > count) {
    die("unexpected '" + fields[count] + "' after " + fields[0]);
  }
}

std::string rest_of(const std::vector<std::string>& fields, std::size_t from) {
  std::string joined;
  for (std::size_t index = from; index < fields.size(); ++index) {
    if (!joined.empty()) {
      joined += ' ';
    }
    joined += fields[index];
  }
  return joined;
}

std::vector<std::string> split(const std::string& line) {
  std::vector<std::string> fields;
  std::istringstream stream(line);
  std::string token;
  while (stream >> token) {
    fields.push_back(token);
  }
  return fields;
}

/// A document of the JSON writer on one line. Every line break in it is
/// layout: a break inside a string is escaped.
std::string one_line(const std::string& json) {
  std::string text;
  for (std::size_t index = 0; index < json.size(); ++index) {
    if (json[index] != '\n') {
      text += json[index];
      continue;
    }
    while (index + 1 < json.size() && json[index + 1] == ' ') {
      ++index;
    }
  }
  return text;
}

/// True when the registry did not open the session.
bool is_refused(OpenSessionResult::Disposition value) {
  switch (value) {
    case OpenSessionResult::Disposition::Opened:
    case OpenSessionResult::Disposition::Resumed:
    case OpenSessionResult::Disposition::Reopened:
    case OpenSessionResult::Disposition::NewIncarnation:
      return false;
    default:
      return true;
  }
}

/// Reads a whole script, so that a file that cannot be read to its end
/// publishes nothing instead of its first half.
std::string read_script(const std::string& path) {
  std::ifstream input(path, std::ios::binary);
  if (!input) {
    die("could not open the script '" + path + "'");
  }
  std::string text;
  char chunk[4096];
  while (input.read(chunk, sizeof(chunk)) || input.gcount() > 0) {
    text.append(chunk, static_cast<std::size_t>(input.gcount()));
  }
  std::error_code unknown;
  const std::uintmax_t size = std::filesystem::file_size(path, unknown);
  if (input.bad() || (!unknown && text.size() < size)) {
    die("could not read the script '" + path + "' to its end");
  }
  if (!text.empty() && text.back() == '\x1a') {
    text.pop_back();  // the end mark some Windows tools append
  }
  return text;
}

/// Writes an exported snapshot. The file appears complete or not at all: the
/// bytes go to a sibling first, which then takes the name.
void write_snapshot(const std::string& output, const std::vector<std::byte>& encoded) {
  std::error_code code;
  const std::filesystem::file_type type = std::filesystem::symlink_status(output, code).type();
  const bool replace = type == std::filesystem::file_type::not_found || type == std::filesystem::file_type::regular;
  const std::string written =
      replace ? output + "." + to_hex(new_evidence_id().value()).substr(0, 16) + ".tmp" : output;
  std::ofstream out(written, std::ios::binary | std::ios::trunc);
  if (!out) {
    die("could not write '" + output + "'", 1);
  }
  out.write(reinterpret_cast<const char*>(encoded.data()), static_cast<std::streamsize>(encoded.size()));
  out.close();
  bool complete = out.good();
  if (complete && replace) {
    std::filesystem::rename(written, output, code);
    complete = !code;
  }
  if (!complete) {
    if (replace) {
      std::filesystem::remove(written, code);
    }
    die("could not write '" + output + "'", 1);
  }
}

/// One registry, reached either in process or over the wire.
class Handle {
 public:
  Handle(std::unique_ptr<Registry> local, std::unique_ptr<ipc::Client> remote)
      : local_(std::move(local)), remote_(std::move(remote)) {}

  Outcome<OpenSessionResult> open_session(const SourceDescriptor& descriptor, Incarnation incarnation) {
    if (local_) {
      return local_->OpenSession(descriptor, incarnation);
    }
    return remote_->OpenSession(descriptor, incarnation);
  }

  Outcome<IngestResult> publish(const Evidence& evidence) {
    if (local_) {
      return local_->Ingest(evidence);
    }
    return remote_->Publish(evidence);
  }

  Outcome<PortView> query_port(PortRef port, ValidationPolicy policy) {
    if (local_) {
      return local_->QueryPort(port, policy);
    }
    return remote_->QueryPort(port, policy);
  }

  Outcome<ObjectView> query_object(ObjectId object, const QueryOptions& options) {
    if (local_) {
      return local_->QueryObject(object, options);
    }
    return remote_->QueryObject(object, options);
  }

  Outcome<ObjectHistory> history(ObjectId object) {
    if (local_) {
      return local_->QueryHistory(object);
    }
    return remote_->QueryHistory(object);
  }

  Outcome<InspectionView> inspect(std::uint32_t max_entries) {
    if (local_) {
      return local_->Inspect(max_entries);
    }
    return remote_->Inspect(max_entries);
  }

  Outcome<TopologySnapshot> snapshot() {
    if (local_) {
      return local_->Snapshot();
    }
    return remote_->Snapshot();
  }

  Outcome<Digest256> digest() {
    if (local_) {
      return local_->GraphDigest();
    }
    return remote_->GraphDigest();
  }

  Outcome<RegistryStats> stats() {
    if (local_) {
      return local_->Stats();
    }
    return remote_->Stats();
  }

  void close() {
    if (local_) {
      local_->Close();
    }
    if (remote_) {
      remote_->Close();
    }
  }

 private:
  std::unique_ptr<Registry> local_;
  std::unique_ptr<ipc::Client> remote_;
};

/// Drives a sequence of evidence records with one generation counter per
/// publisher.
class Publisher {
 public:
  Publisher(Handle& handle, Options& options) : handle_(handle), options_(options) {}

  /// Opens a publisher session. @p announce prints the outcome, which the
  /// open-source command always does because the disposition is the answer the
  /// operator asked for; the script runner stays quiet unless --verbose.
  void open_source(const SourceDescriptor& descriptor, Incarnation incarnation, bool announce) {
    Outcome<OpenSessionResult> result = handle_.open_session(descriptor, incarnation);
    if (!result.has_value()) {
      die(result.error().describe());
    }
    if (announce) {
      std::printf("%s\n", one_line(to_json(result.value())).c_str());
    }
    if (in_script && is_refused(result.value().disposition)) {
      // The records that follow would be booked on another session.
      die(std::string("the source was refused: ") + to_string(result.value().disposition) + ": " +
              result.value().detail,
          1);
    }
    StreamState state;
    state.id = descriptor.id;
    state.incarnation = incarnation;
    const auto known = streams_.find(descriptor.id);
    if (known != streams_.end() && known->second.incarnation == incarnation) {
      // The same stream again: its generations go on.
      state.generation = known->second.generation;
    }
    state.name = descriptor.name;
    streams_[descriptor.id] = state;
    names_[descriptor.name] = descriptor.id;
    current_ = descriptor.id;
  }

  void use(const std::string& name) {
    const auto found = names_.find(name);
    if (found == names_.end()) {
      die("no source named '" + name + "' has been opened");
    }
    current_ = found->second;
  }

  IngestResult publish(EvidencePayload payload) {
    if (current_.is_nil()) {
      die("open a source before publishing evidence");
    }
    StreamState& state = streams_[current_];
    state.generation.value += 1;
    Evidence evidence;
    evidence.header.id = evidence_id(state);
    evidence.header.source = state.id;
    evidence.header.incarnation = state.incarnation;
    evidence.header.generation = state.generation;
    evidence.header.observed_at = options_.fixed_time ? derived_time(state.generation) : now_timestamp();
    evidence.header.provenance = ProvenanceClass::OperatorEntry;
    evidence.header.provenance_detail = "cable-registry-cli";
    evidence.payload = std::move(payload);

    Outcome<IngestResult> result = handle_.publish(evidence);
    if (!result.has_value()) {
      die(result.error().describe());
    }
    if (options_.verbose) {
      std::printf("%s\n", one_line(to_json(result.value())).c_str());
    }
    if (!result.value().accepted()) {
      std::fprintf(stderr,
                   "refused: %s: %s\n",
                   to_string(result.value().disposition),
                   result.value().detail.c_str());
      refused_ += 1;
    }
    ++published_;
    return result.value();
  }

  [[nodiscard]] std::uint64_t published() const noexcept { return published_; }
  [[nodiscard]] std::uint64_t refused() const noexcept { return refused_; }

  void run_script(const std::string& text);

 private:
  /// The identifier of the record about to be sent. It names one record of one
  /// incarnation of one source, and it is the same in every run.
  static EvidenceId evidence_id(const StreamState& state) {
    const Digest256 digest = sha256("cable-registry-cli " + state.id.to_hex() + " " +
                                    std::to_string(state.incarnation.value) + " " +
                                    std::to_string(state.generation.value));
    std::uint64_t hi = 0;
    std::uint64_t lo = 0;
    for (std::size_t index = 0; index < 8; ++index) {
      hi = (hi << 8) | digest.bytes[index];
      lo = (lo << 8) | digest.bytes[index + 8];
    }
    return EvidenceId::from_parts(hi, lo);
  }

  /// The observation time of one record under --time-base.
  [[nodiscard]] Timestamp derived_time(Generation generation) const {
    constexpr std::int64_t kStep = 1'000'000;
    constexpr std::int64_t kLast = std::numeric_limits<std::int64_t>::max();
    if (generation.value > static_cast<std::uint64_t>(kLast / kStep) ||
        options_.time_base > kLast - static_cast<std::int64_t>(generation.value) * kStep) {
      die("--time-base leaves no room for this record");
    }
    return Timestamp{options_.time_base + static_cast<std::int64_t>(generation.value) * kStep};
  }

  /// The incarnation a script line without one is about: the unit in service.
  /// An object nobody registered yet is at its first.
  ObjectIncarnation current_incarnation(ObjectId object) {
    QueryOptions brief;
    brief.include_object_sides = false;
    const Outcome<ObjectView> view = handle_.query_object(object, brief);
    if (view.has_value()) {
      return view.value().incarnation;
    }
    if (view.error().code() != ErrorCode::NotFound) {
      die(view.error().describe(), 1);
    }
    return ObjectIncarnation{1};
  }

  Handle& handle_;
  Options& options_;
  std::map<SourceId, StreamState> streams_;
  std::map<std::string, SourceId> names_;
  SourceId current_{};
  std::uint64_t published_ = 0;
  std::uint64_t refused_ = 0;
};

void usage() {
  std::fprintf(stderr,
               "usage: cable-registry-cli (--store <path> | --endpoint <host:port>) <command> [args]\n"
               "\n"
               "global options:\n"
               "  --store <path>      open the registry in this process against a durable log\n"
               "  --endpoint <h:p>    talk to a running cable-registry-daemon\n"
               "  --no-fsync          do not flush before acknowledging (local mode)\n"
               "  --salvage           open a damaged log by discarding its damaged tail\n"
               "  --verbose           print one JSON line per published record\n"
               "  --time-base <ns>    derive observation times from this Unix nanosecond base\n"
               "                      instead of the wall clock, so a script is reproducible\n"
               "  --live-only         answer query-port and query-object with claims asserted in\n"
               "                      this registry lifetime only\n"
               "\n"
               "commands:\n"
               "  open-source <hex32> <name> <authority-class> <rank> [incarnation]\n"
               "  script <file>                  run a line oriented evidence script\n"
               "  query-port <endpoint> <port> [--live-only]\n"
               "  query-object <object> [--live-only]\n"
               "  history <object>\n"
               "  conflicts | unknown | stale | inspect [max-entries]\n"
               "  stats | digest | snapshot [--out <file>]\n"
               "\n"
               "script lines (evidence needs a source, so these run in a script only):\n"
               "  source <hex32> <name> <authority-class> <rank> [incarnation]\n"
               "  use <source-name>\n"
               "  object <object> <label> <sides> [connector] [media]\n"
               "  endpoint <endpoint> <name> <ports> [max-attachments]\n"
               "  port-capability <endpoint> <port> <max-attachments>\n"
               "  attach <object> <side> <endpoint> <port> [slot] [object-incarnation]\n"
               "  detach <object> <side> <endpoint> <port> [slot] [object-incarnation]\n"
               "  move <object> <side> <from-endpoint> <from-port> <to-endpoint> <to-port>\n"
               "  reincarnate <object> <from-incarnation> [serial]\n"
               "  quarantine|release|remove|retire <object> [reason]\n");
}


ObjectDescriptor build_object(const std::vector<std::string>& fields) {
  ObjectDescriptor descriptor;
  descriptor.id = ObjectId(parse_id(field(fields, 1, "object identity"), "object identity"));
  descriptor.kind = ObjectKind::Cable;
  descriptor.physical_label = field(fields, 2, "physical label");
  descriptor.serial_like = "SN-" + descriptor.physical_label;
  descriptor.administrative_location = "unspecified";
  const std::uint64_t sides = parse_u64(field(fields, 3, "side count"), "side count");
  if (sides == 0 || sides > 64) {
    die("the side count must be between 1 and 64");
  }
  ObjectSideDescriptor side;
  if (fields.size() > 4) {
    if (!parse_connector_class(fields[4], side.connector)) {
      die("unknown connector class '" + fields[4] + "'");
    }
  }
  if (fields.size() > 5) {
    if (!parse_media_class(fields[5], side.media)) {
      die("unknown media class '" + fields[5] + "'");
    }
  }
  side.lanes = LaneCount{static_cast<std::uint16_t>(4)};
  descriptor.sides.assign(static_cast<std::size_t>(sides), side);
  descriptor.capability.connector = side.connector;
  descriptor.capability.media = side.media;
  descriptor.capability.lanes = LaneCount{static_cast<std::uint16_t>(4)};
  return descriptor;
}

EndpointDescriptor build_endpoint(const std::vector<std::string>& fields) {
  EndpointDescriptor descriptor;
  descriptor.id = EndpointId(parse_id(field(fields, 1, "endpoint identity"), "endpoint identity"));
  descriptor.kind = EndpointKind::Switch;
  descriptor.name = field(fields, 2, "endpoint name");
  descriptor.administrative_location = "unspecified";
  const std::uint64_t ports = parse_u64(field(fields, 3, "port count"), "port count");
  if (ports == 0 || ports > 4096) {
    die("the port count must be between 1 and 4096");
  }
  descriptor.port_count = static_cast<std::uint32_t>(ports);
  descriptor.default_port_capability.max_simultaneous_attachments = 1;
  if (fields.size() > 4) {
    descriptor.default_port_capability.max_simultaneous_attachments = parse_u32(fields[4], "max attachments");
  }
  return descriptor;
}

PortRef build_port(const std::string& endpoint_text, const std::string& index_text) {
  PortRef port;
  port.endpoint = EndpointId(parse_id(endpoint_text, "endpoint identity"));
  port.index = PortIndex{parse_u32(index_text, "port index")};
  return port;
}

void Publisher::run_script(const std::string& text) {
  std::istringstream input(text);
  std::string line;
  std::size_t line_number = 0;
  while (std::getline(input, line)) {
    ++line_number;
    const std::size_t comment = line.find('#');
    if (comment != std::string::npos) {
      line.erase(comment);
    }
    const std::vector<std::string> fields = split(line);
    if (fields.empty()) {
      continue;
    }
    const std::string& command = fields[0];
    in_script = true;
    try {
      if (command == "source") {
        expect_at_most(fields, 6);
        SourceDescriptor descriptor;
        descriptor.id = SourceId(parse_id(field(fields, 1, "source identity"), "source identity"));
        descriptor.name = field(fields, 2, "source name");
        if (!parse_authority_class(field(fields, 3, "authority class"), descriptor.authority.authority_class)) {
          die("unknown authority class '" + fields[3] + "'");
        }
        descriptor.authority.rank = parse_u32(field(fields, 4, "authority rank"), "rank");
        descriptor.administrative_domain = "cli";
        Incarnation incarnation{1};
        if (fields.size() > 5) {
          incarnation.value = parse_u64(fields[5], "incarnation");
        }
        open_source(descriptor, incarnation, options_.verbose);
      } else if (command == "use") {
        expect_at_most(fields, 2);
        use(field(fields, 1, "source name"));
      } else if (command == "object") {
        expect_at_most(fields, 6);
        publish(RegisterObjectPayload{build_object(fields)});
      } else if (command == "endpoint") {
        expect_at_most(fields, 5);
        publish(RegisterEndpointPayload{build_endpoint(fields)});
      } else if (command == "attach") {
        expect_at_most(fields, 7);
        AttachPayload payload;
        payload.subject.object = ObjectId(parse_id(field(fields, 1, "object identity"), "object"));
        payload.subject.side = SideIndex{parse_u32(field(fields, 2, "side"), "side")};
        payload.port = build_port(field(fields, 3, "endpoint identity"), field(fields, 4, "port index"));
        if (fields.size() > 5) {
          payload.slot = AttachmentSlot{parse_u32(fields[5], "slot")};
        }
        payload.object_incarnation = ObjectIncarnation{1};
        if (fields.size() > 6) {
          payload.object_incarnation.value = parse_u64(fields[6], "object incarnation");
        }
        publish(payload);
      } else if (command == "detach") {
        expect_at_most(fields, 7);
        DetachPayload payload;
        payload.subject.object = ObjectId(parse_id(field(fields, 1, "object identity"), "object"));
        payload.subject.side = SideIndex{parse_u32(field(fields, 2, "side"), "side")};
        payload.has_from_port = true;
        payload.from_port = build_port(field(fields, 3, "endpoint identity"), field(fields, 4, "port index"));
        if (fields.size() > 5) {
          payload.slot = AttachmentSlot{parse_u32(fields[5], "slot")};
        }
        payload.object_incarnation = ObjectIncarnation{1};
        if (fields.size() > 6) {
          payload.object_incarnation.value = parse_u64(fields[6], "object incarnation");
        }
        publish(payload);
      } else if (command == "move") {
        expect_at_most(fields, 7);
        MovePayload payload;
        payload.subject.object = ObjectId(parse_id(field(fields, 1, "object identity"), "object"));
        payload.subject.side = SideIndex{parse_u32(field(fields, 2, "side"), "side")};
        payload.from = build_port(field(fields, 3, "from endpoint"), field(fields, 4, "from port"));
        payload.to = build_port(field(fields, 5, "to endpoint"), field(fields, 6, "to port"));
        payload.object_incarnation = current_incarnation(payload.subject.object);
        publish(payload);
      } else if (command == "reincarnate") {
        expect_at_most(fields, 4);
        ReincarnateObjectPayload payload;
        payload.object = ObjectId(parse_id(field(fields, 1, "object identity"), "object"));
        payload.from_incarnation.value = parse_u64(field(fields, 2, "from incarnation"), "from incarnation");
        if (fields.size() > 3) {
          payload.new_serial_like = fields[3];
        }
        payload.reason = "cli";
        publish(payload);
      } else if (command == "quarantine" || command == "release" || command == "remove" || command == "retire") {
        SetLifecyclePayload payload;
        payload.object = ObjectId(parse_id(field(fields, 1, "object identity"), "object"));
        payload.object_incarnation = current_incarnation(payload.object);
        if (command == "quarantine") {
          payload.action = LifecycleAction::Quarantined;
        } else if (command == "release") {
          payload.action = LifecycleAction::Present;
        } else if (command == "remove") {
          payload.action = LifecycleAction::Removed;
        } else {
          payload.action = LifecycleAction::Retired;
        }
        payload.reason = rest_of(fields, 2);
        publish(payload);
      } else if (command == "port-capability") {
        expect_at_most(fields, 4);
        PublishPortCapabilityPayload payload;
        payload.port = build_port(field(fields, 1, "endpoint identity"), field(fields, 2, "port index"));
        payload.capability.max_simultaneous_attachments =
            parse_u32(field(fields, 3, "max attachments"), "max attachments");
        publish(payload);
      } else {
        die("unknown script command '" + command + "'");
      }
    } catch (const ScriptFailure& failure) {
      in_script = false;
      die("line " + std::to_string(line_number) + ": " + failure.message, failure.code);
    }
    in_script = false;
  }
}

void print_or_die(const Outcome<TopologySnapshot>& value) {
  if (!value.has_value()) {
    die(value.error().describe(), 1);
  }
  std::printf("%s\n", to_json(value.value()).c_str());
}

} // namespace

int main(int argc, char** argv) {
  Options options;
  std::vector<std::string> arguments;
  for (int index = 1; index < argc; ++index) {
    const std::string argument = argv[index];
    auto next = [&]() -> std::string {
      // Another option is not a value: the option before it has none.
      if (index + 1 >= argc || argv[index + 1][0] == '\0' || std::strncmp(argv[index + 1], "--", 2) == 0) {
        die(argument + " expects a value");
      }
      return argv[++index];
    };
    if (argument == "--store") {
      options.store = next();
    } else if (argument == "--endpoint") {
      const std::string text = next();
      const std::size_t colon = text.rfind(':');
      if (colon == std::string::npos || colon == 0) {
        die("--endpoint expects host:port");
      }
      options.host = text.substr(0, colon);
      options.port = parse_number<std::uint16_t>(text.substr(colon + 1), "port");
      options.has_endpoint = true;
    } else if (argument == "--no-fsync") {
      options.no_fsync = true;
    } else if (argument == "--salvage") {
      options.salvage = true;
    } else if (argument == "--verbose") {
      options.verbose = true;
    } else if (argument == "--quiet") {
      options.quiet = true;
    } else if (argument == "--time-base") {
      options.time_base = parse_number<std::int64_t>(next(), "time base");
      options.fixed_time = true;
    } else if (argument == "--live-only") {
      options.live_only = true;
    } else if (argument == "--out") {
      options.out = next();
    } else if (argument == "--help" || argument == "-h") {
      usage();
      return 0;
    } else if (argument.rfind("--", 0) == 0) {
      die("unknown option " + argument);
    } else {
      arguments.push_back(argument);
    }
  }

  if (options.store.empty() && !options.has_endpoint) {
    usage();
    return 2;
  }
  if (!options.store.empty() && options.has_endpoint) {
    die("choose either --store or --endpoint, not both");
  }
  if (arguments.empty()) {
    usage();
    return 2;
  }

  // The request is checked before the registry is opened: opening creates a
  // store that is not there.
  const std::string command = arguments[0];
  const std::vector<std::string> rest(arguments.begin() + 1, arguments.end());
  struct Shape {
    const char* name;
    std::size_t most;
    bool publishes;
  };
  static constexpr Shape kCommands[] = {
      {"open-source", 5, true}, {"script", 1, true},      {"query-port", 2, false}, {"query-object", 1, false},
      {"history", 1, false},    {"conflicts", 1, false},  {"unknown", 1, false},    {"stale", 1, false},
      {"inspect", 1, false},    {"stats", 0, false},      {"digest", 0, false},     {"snapshot", 0, false},
  };
  const Shape* shape = std::find_if(std::begin(kCommands), std::end(kCommands),
                                    [&](const Shape& candidate) { return command == candidate.name; });
  if (shape == std::end(kCommands)) {
    for (const char* line : {"attach", "detach", "move", "reincarnate", "quarantine", "release", "remove", "retire",
                             "publish-object", "publish-endpoint", "publish-port-capability"}) {
      if (command == line) {
        die("open a source first: the CLI cannot publish evidence without one, so '" + command +
            "' runs in a script only");
      }
    }
    std::fprintf(stderr, "unknown command '%s'\n", command.c_str());
    usage();
    return 2;
  }
  expect_at_most(arguments, shape->most + 1);
  if (options.live_only && command != "query-port" && command != "query-object") {
    die("--live-only applies to query-port and query-object only");
  }
  if (!options.out.empty() && command != "snapshot") {
    die("--out applies to snapshot only");
  }
  std::error_code code;
  if (!options.store.empty() && !shape->publishes && !std::filesystem::exists(options.store, code) && !code) {
    die("there is no store at '" + options.store + "'", 1);
  }
  if (!options.store.empty() && !options.out.empty() && std::filesystem::equivalent(options.store, options.out, code)) {
    die("--out names the store itself");
  }
  const std::string script = command == "script" ? read_script(field(rest, 0, "script path")) : std::string();

  std::unique_ptr<Registry> local;
  std::unique_ptr<ipc::Client> remote;
  if (!options.store.empty()) {
    RegistryOptions registry_options;
    registry_options.store = StoreOptions{};
    registry_options.store->path = options.store;
    registry_options.store->fsync_on_commit = !options.no_fsync;
    registry_options.store->recovery_policy =
        options.salvage ? RecoveryPolicy::SalvagePrefix : RecoveryPolicy::Strict;
    Outcome<std::unique_ptr<Registry>> opened = Registry::Open(registry_options);
    if (!opened.has_value()) {
      die(opened.error().describe(), 1);
    }
    local = std::move(opened).value();
  } else {
    ipc::ClientOptions client_options;
    client_options.host = options.host;
    client_options.port = options.port;
    Outcome<std::unique_ptr<ipc::Client>> connected = ipc::Client::Connect(client_options);
    if (!connected.has_value()) {
      die(connected.error().describe(), 1);
    }
    remote = std::move(connected).value();
  }

  Handle handle(std::move(local), std::move(remote));
  Publisher publisher(handle, options);

  const ValidationPolicy policy = options.live_only ? ValidationPolicy::LiveOnly : ValidationPolicy::IncludeAll;

  if (command == "open-source") {
    SourceDescriptor descriptor;
    descriptor.id = SourceId(parse_id(field(rest, 0, "source identity"), "source identity"));
    descriptor.name = field(rest, 1, "source name");
    if (!parse_authority_class(field(rest, 2, "authority class"), descriptor.authority.authority_class)) {
      die("unknown authority class '" + rest[2] + "'");
    }
    descriptor.authority.rank = parse_u32(field(rest, 3, "authority rank"), "rank");
    descriptor.administrative_domain = "cli";
    Incarnation incarnation{1};
    if (rest.size() > 4) {
      incarnation.value = parse_u64(rest[4], "incarnation");
    }
    publisher.open_source(descriptor, incarnation, true);
  } else if (command == "script") {
    publisher.run_script(script);
    std::printf("{\"published\":%llu,\"refused\":%llu}\n",
                static_cast<unsigned long long>(publisher.published()),
                static_cast<unsigned long long>(publisher.refused()));
    if (publisher.refused() != 0) {
      handle.close();
      return 1;
    }
  } else if (command == "query-port") {
    const PortRef port = build_port(field(rest, 0, "endpoint identity"), field(rest, 1, "port index"));
    const Outcome<PortView> view = handle.query_port(port, policy);
    if (!view.has_value()) {
      die(view.error().describe(), 1);
    }
    std::printf("%s\n", to_json(view.value()).c_str());
  } else if (command == "query-object") {
    QueryOptions query;
    query.validation_policy = policy;
    const Outcome<ObjectView> view =
        handle.query_object(ObjectId(parse_id(field(rest, 0, "object identity"), "object")), query);
    if (!view.has_value()) {
      die(view.error().describe(), 1);
    }
    std::printf("%s\n", to_json(view.value()).c_str());
  } else if (command == "history") {
    const Outcome<ObjectHistory> history =
        handle.history(ObjectId(parse_id(field(rest, 0, "object identity"), "object")));
    if (!history.has_value()) {
      die(history.error().describe(), 1);
    }
    std::printf("%s\n", to_json(history.value()).c_str());
  } else if (command == "inspect" || command == "conflicts" || command == "unknown" || command == "stale") {
    std::uint32_t max_entries = 256;
    if (!rest.empty()) {
      max_entries = parse_u32(rest[0], "max entries");
    }
    const Outcome<InspectionView> view = handle.inspect(max_entries);
    if (!view.has_value()) {
      die(view.error().describe(), 1);
    }
    if (command == "conflicts") {
      std::printf("%s\n", to_json(view.value()).c_str());
      std::printf("{\"summarisedConflicts\":%llu}\n",
                  static_cast<unsigned long long>(view.value().summary.conflicts));
    } else {
      std::printf("%s\n", to_json(view.value()).c_str());
    }
  } else if (command == "stats") {
    const Outcome<RegistryStats> stats = handle.stats();
    if (!stats.has_value()) {
      die(stats.error().describe(), 1);
    }
    std::printf("%s\n", to_json(stats.value()).c_str());
  } else if (command == "digest") {
    const Outcome<Digest256> digest = handle.digest();
    if (!digest.has_value()) {
      die(digest.error().describe(), 1);
    }
    std::printf("{\"graphDigest\":\"%s\"}\n", to_hex(digest.value()).c_str());
  } else if (command == "snapshot") {
    const Outcome<TopologySnapshot> snapshot = handle.snapshot();
    if (!snapshot.has_value()) {
      die(snapshot.error().describe(), 1);
    }
    if (!options.out.empty()) {
      const std::vector<std::byte> encoded = snapshot.value().encode();
      if (encoded.empty()) {
        die("the snapshot is larger than one canonical encoding may be", 1);
      }
      write_snapshot(options.out, encoded);
      std::printf("{\"graphDigest\":\"%s\",\"bytes\":%llu}\n",
                  to_hex(snapshot.value().graph_digest()).c_str(),
                  static_cast<unsigned long long>(encoded.size()));
    } else {
      print_or_die(snapshot);
    }
  }

  handle.close();
  // An answer nobody could read is a failure of the command.
  if (std::fflush(stdout) != 0 || std::ferror(stdout) != 0) {
    std::fprintf(stderr, "standard output could not be written\n");
    return 1;
  }
  return 0;
}
