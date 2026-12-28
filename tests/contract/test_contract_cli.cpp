// Cable Attachment Registry — what the command line tool and the JSON
// rendering promise.
//
// Copyright 2026 Summon Software Labs.
// Licensed under the Apache License, Version 2.0.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <limits>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "support/registry_fixture.hpp"
#include "support/test_harness.hpp"
#include "support/test_process.hpp"

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

using namespace cable_registry;
using namespace crtest;

namespace {

struct Run {
  int code = 0;
  std::string output;
};

Run cli(const std::vector<std::string>& arguments) {
  ChildProcess child = ChildProcess::spawn(CABLE_REGISTRY_CLI_EXE, arguments);
  CR_CHECK(child.valid());
  Run run;
  run.output = child.read_to_end();
  run.code = child.wait();
  return run;
}

std::string contents(const std::string& path) {
  std::ifstream input(path, std::ios::binary);
  std::ostringstream text;
  text << input.rdbuf();
  return text.str();
}

bool has(const std::string& text, const std::string& part) {
  return text.find(part) != std::string::npos;
}

std::string id_text(std::uint64_t lo) {
  return to_hex(Id128{0x0A00000000000000ull, lo});
}

/// One directory with a store and the scripts of a case.
struct Place {
  TempDir directory{"contract-cli"};
  std::string store = directory.file("registry.log");
  int scripts = 0;

  std::string script(const std::string& text) {
    const std::string path = directory.file("lines-" + std::to_string(++scripts) + ".script");
    std::ofstream(path, std::ios::binary) << text;
    return path;
  }

  Run run(const std::string& text, std::vector<std::string> options = {}) {
    std::vector<std::string> arguments{"--store", store, "--no-fsync"};
    arguments.insert(arguments.end(), options.begin(), options.end());
    arguments.push_back("script");
    arguments.push_back(script(text));
    return cli(arguments);
  }

  Run ask(std::vector<std::string> arguments) {
    arguments.insert(arguments.begin(), {"--store", store});
    return cli(arguments);
  }
};

const std::string kSourceLine = "source " + id_text(1) + " agent Observed 5 1\n";
const std::string kObjectLine = "object " + id_text(100) + " C-17 2\n";
const std::string kEndpointLine = "endpoint " + id_text(200) + " sw-1 8\n";
const std::string kAttachLine = "attach " + id_text(100) + " 0 " + id_text(200) + " 3\n";
const std::string kTopology = kSourceLine + kObjectLine + kEndpointLine + kAttachLine;

struct Daemon {
  ChildProcess process;
  std::uint32_t port = 0;

  explicit Daemon(const std::string& store) {
    process = ChildProcess::spawn(CABLE_REGISTRY_DAEMON_EXE, {"--store", store, "--port", "0", "--quiet"});
    CR_CHECK(process.valid());
    const std::string line = process.read_line();
    CR_CHECK(line.rfind("READY ", 0) == 0);
    port = static_cast<std::uint32_t>(std::stoul(line.substr(6)));
  }
  ~Daemon() {
    process.kill();
    process.wait();
  }
  Daemon(const Daemon&) = delete;
  Daemon& operator=(const Daemon&) = delete;

  [[nodiscard]] std::string endpoint(std::uint32_t offset = 0) const {
    return "127.0.0.1:" + std::to_string(port + offset);
  }
};

} // namespace

CR_TEST_CASE(contract, an_option_without_its_value_is_refused) {
  Place place;
  CR_CHECK_EQ(place.run(kTopology).code, 0);
  CR_CHECK(place.ask({"snapshot", "--out"}).code != 0);
  CR_CHECK(place.ask({"digest", "--time-base"}).code != 0);
}

CR_TEST_CASE(contract, an_option_is_never_taken_as_the_value_of_another) {
  Place place;
  CR_CHECK_EQ(place.run(kTopology).code, 0);
  const std::string stray = (std::filesystem::current_path() / "--live-only").string();
  std::filesystem::remove(stray);
  const Run run = place.ask({"snapshot", "--out", "--live-only"});
  const bool written = std::filesystem::exists(stray);
  std::filesystem::remove(stray);
  CR_CHECK(run.code != 0);
  CR_CHECK(!written);
}

CR_TEST_CASE(contract, an_unknown_option_or_argument_is_refused) {
  Place place;
  CR_CHECK_EQ(place.run(kTopology).code, 0);
  CR_CHECK(place.ask({"query-port", id_text(200), "3", "--live-onyl"}).code != 0);
  CR_CHECK(place.ask({"digest", "extra"}).code != 0);
  CR_CHECK(place.ask({"snapshot", "--live-only"}).code != 0);
}

CR_TEST_CASE(contract, a_script_line_with_too_many_fields_publishes_nothing) {
  Place place;
  const Run run = place.run(kSourceLine + kObjectLine + "reincarnate " + id_text(100) + " 1 SN 4711\n");
  CR_CHECK(run.code != 0);
  CR_CHECK(!has(place.ask({"query-object", id_text(100)}).output, "\"incarnation\": 2,"));
}

CR_TEST_CASE(contract, a_number_outside_its_type_is_refused) {
  Place place;
  CR_CHECK_EQ(place.run(kSourceLine + kObjectLine + kEndpointLine).code, 0);
  const std::string again = "source " + id_text(1) + " agent Observed 5 2\n";
  const std::string attach_to = "attach " + id_text(100) + " ";
  // Each of these is side 0 or port 0 once it is cut to 32 bits.
  CR_CHECK(place.run(again + attach_to + "4294967296 " + id_text(200) + " 3\n").code != 0);
  CR_CHECK(place.run(again + attach_to + "0 " + id_text(200) + " 4294967296\n").code != 0);
  CR_CHECK(has(place.ask({"query-port", id_text(200), "0"}).output, "\"state\": \"Unknown\""));
  CR_CHECK(place.run("source " + id_text(2) + " other Observed 4294967301\n").code != 0);
  // As an incarnation this would be the highest there is, and final.
  CR_CHECK(place.run("source " + id_text(3) + " third Observed 5 -1\n").code != 0);
  CR_CHECK(place.run("source " + id_text(4) + " fourth Observed 5 99999999999999999999999\n").code != 0);
}

CR_TEST_CASE(contract, a_port_above_the_range_does_not_reach_another_port) {
  Place place;
  const Daemon daemon(place.store);
  CR_CHECK_EQ(cli({"--endpoint", daemon.endpoint(), "digest"}).code, 0);
  CR_CHECK(cli({"--endpoint", daemon.endpoint(65536), "digest"}).code != 0);
}

CR_TEST_CASE(contract, a_time_base_outside_the_range_is_refused) {
  {
    Place place;
    CR_CHECK(place.run(kTopology, {"--time-base", "18446744073709551615"}).code != 0);
  }
  {
    Place place;
    CR_CHECK(place.run(kTopology, {"--time-base", "9223372036854775807"}).code != 0);
  }
  Place place;
  // A base before the epoch is a time like any other.
  CR_CHECK_EQ(place.run(kTopology, {"--time-base", "-5000000000"}).code, 0);
  CR_CHECK(has(place.ask({"history", id_text(100)}).output, "1969-12-31T23:59:55.001000000Z"));
}

CR_TEST_CASE(contract, two_runs_with_one_time_base_have_one_digest) {
  Place first;
  Place second;
  CR_CHECK_EQ(first.run(kTopology, {"--time-base", "1700000000000000000"}).code, 0);
  CR_CHECK_EQ(second.run(kTopology, {"--time-base", "1700000000000000000"}).code, 0);
  const Run digest = first.ask({"digest"});
  CR_CHECK_EQ(digest.code, 0);
  CR_CHECK_EQ(digest.output, second.ask({"digest"}).output);
}

CR_TEST_CASE(contract, a_store_and_a_daemon_give_the_same_answers) {
  Place local;
  Place served;
  const Daemon daemon(served.store);
  const std::string base = "1700000000000000000";
  CR_CHECK_EQ(local.run(kTopology, {"--time-base", base}).code, 0);
  CR_CHECK_EQ(cli({"--endpoint", daemon.endpoint(), "--time-base", base, "script", served.script(kTopology)}).code, 0);
  CR_CHECK_EQ(cli({"--endpoint", daemon.endpoint(), "digest"}).output, local.ask({"digest"}).output);
  CR_CHECK_EQ(cli({"--endpoint", daemon.endpoint(), "query-object", id_text(7)}).code,
              local.ask({"query-object", id_text(7)}).code);
}

CR_TEST_CASE(contract, a_failed_script_names_the_line) {
  Place place;
  const std::string path = place.script(kSourceLine + "\n# the next line has no side\nattach " + id_text(100) + "\n");
  const std::string errors = place.directory.file("errors.txt");
  std::string command = std::string("\"") + CABLE_REGISTRY_CLI_EXE + "\" --store \"" + place.store +
                        "\" script \"" + path + "\" 2> \"" + errors + "\"";
#if defined(_WIN32)
  command = "\"" + command + "\"";
#endif
  CR_CHECK(std::system(command.c_str()) != 0);
  CR_CHECK(has(contents(errors), "line 4"));
}

CR_TEST_CASE(contract, a_source_named_again_goes_on_with_its_generations) {
  Place place;
  const Run run = place.run(kTopology + "source " + id_text(2) + " other Observed 5 1\nobject " + id_text(101) +
                            " C-18 2\n" + kSourceLine + "detach " + id_text(100) + " 0 " + id_text(200) + " 3\n");
  CR_CHECK_EQ(run.code, 0);
  CR_CHECK(has(run.output, "\"refused\":0"));
  // The detachment is the newest record of its source.
  CR_CHECK(has(place.ask({"query-port", id_text(200), "3"}).output, "\"state\": \"Empty\""));
}

CR_TEST_CASE(contract, a_refused_source_ends_its_script) {
  Place place;
  const std::string restarted = "source " + id_text(1) + " agent Observed 5 2\n";
  CR_CHECK_EQ(place.run(kSourceLine + kEndpointLine).code, 0);
  CR_CHECK_EQ(place.run(restarted).code, 0);
  // Fenced: the incarnation is older than the one the registry knows.
  CR_CHECK(place.run(kSourceLine + kObjectLine).code != 0);
  CR_CHECK_EQ(place.ask({"query-object", id_text(100)}).code, 1);
}

CR_TEST_CASE(contract, a_source_with_another_rank_ends_its_script) {
  Place place;
  CR_CHECK_EQ(place.run(kSourceLine).code, 0);
  // The records would count as rank 5, which is what the registry knows.
  CR_CHECK(place.run("source " + id_text(1) + " agent Observed 9 1\n" + kObjectLine).code != 0);
  CR_CHECK_EQ(place.ask({"query-object", id_text(100)}).code, 1);
}

CR_TEST_CASE(contract, retire_and_move_reach_the_unit_in_service) {
  Place place;
  CR_CHECK_EQ(place.run(kTopology + "reincarnate " + id_text(100) + " 1 SN-2\nattach " + id_text(100) + " 0 " +
                        id_text(200) + " 3 0 2\nmove " + id_text(100) + " 0 " + id_text(200) + " 3 " + id_text(200) +
                        " 5\n")
                  .code,
              0);
  CR_CHECK(has(place.ask({"query-port", id_text(200), "5"}).output, "\"state\": \"Attached\""));
  CR_CHECK_EQ(place.run("source " + id_text(1) + " agent Observed 5 2\nretire " + id_text(100) + " worn out\n").code, 0);
  CR_CHECK(has(place.ask({"query-object", id_text(100)}).output, "\"lifecycle\": \"Retired\""));
}

CR_TEST_CASE(contract, every_record_has_an_identifier_of_its_own) {
  Place place;
  CR_CHECK_EQ(place.run(kSourceLine + kObjectLine + "source " + id_text(2) + " other Observed 5 1\nobject " +
                        id_text(101) + " C-18 2\n")
                  .code,
              0);
  const auto evidence_of = [&](std::uint64_t object) {
    const std::string text = place.ask({"history", id_text(object)}).output;
    const std::string key = "\"evidence\": \"";
    const std::size_t start = text.find(key);
    CR_CHECK(start != std::string::npos);
    return text.substr(start + key.size(), 32);
  };
  CR_CHECK(evidence_of(100) != evidence_of(101));
}

CR_TEST_CASE(contract, verbose_prints_one_line_per_record) {
  Place place;
  const Run run = place.run(kTopology, {"--verbose"});
  CR_CHECK_EQ(run.code, 0);
  std::istringstream lines(run.output);
  std::string line;
  std::size_t records = 0;
  while (std::getline(lines, line)) {
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    CR_CHECK(line.size() > 1 && line.front() == '{' && line.back() == '}');
    records += has(line, "\"highWater\"") ? 1u : 0u;
  }
  CR_CHECK_EQ(records, std::size_t{3});
}

CR_TEST_CASE(contract, a_question_never_creates_a_store) {
  Place place;
  CR_CHECK(place.ask({"digest"}).code != 0);
  CR_CHECK(!std::filesystem::exists(place.store));
  CR_CHECK(place.ask({"query-port", id_text(200), "3"}).code != 0);
  CR_CHECK(!std::filesystem::exists(place.store));
  CR_CHECK(place.ask({"digset"}).code != 0);
  CR_CHECK(!std::filesystem::exists(place.store));
  CR_CHECK(place.ask({"script", place.directory.file("missing.script")}).code != 0);
  CR_CHECK(!std::filesystem::exists(place.store));
}

CR_TEST_CASE(contract, a_refused_command_leaves_no_file_behind) {
  Place place;
  const std::filesystem::path stray = std::filesystem::current_path() / "cable-registry-cli-inline.script";
  std::filesystem::remove(stray);
  const Run run = place.ask({"attach", id_text(100), "0", id_text(200), "3"});
  const bool left = std::filesystem::exists(stray);
  std::filesystem::remove(stray);
  CR_CHECK_EQ(run.code, 2);
  CR_CHECK(!left);
  CR_CHECK(!std::filesystem::exists(place.store));
}

CR_TEST_CASE(contract, live_only_holds_for_an_object_too) {
  Place place;
  CR_CHECK_EQ(place.run(kTopology).code, 0);
  CR_CHECK(has(place.ask({"query-object", id_text(100)}).output, "\"state\": \"Attached\""));
  const Run run = place.ask({"query-object", id_text(100), "--live-only"});
  CR_CHECK_EQ(run.code, 0);
  CR_CHECK(!has(run.output, "\"state\": \"Attached\""));
}

CR_TEST_CASE(contract, conflicts_counts_conflicts_between_live_sources) {
  Place place;
  const Daemon daemon(place.store);
  const std::string path =
      place.script(kTopology + "object " + id_text(101) + " C-18 2\nsource " + id_text(2) + " other Observed 5 1\nattach " +
                   id_text(101) + " 0 " + id_text(200) + " 3\n");
  CR_CHECK_EQ(cli({"--endpoint", daemon.endpoint(), "script", path}).code, 0);
  CR_CHECK(has(cli({"--endpoint", daemon.endpoint(), "query-port", id_text(200), "3"}).output,
               "\"state\": \"Conflicting\""));
  const Run run = cli({"--endpoint", daemon.endpoint(), "conflicts"});
  CR_CHECK_EQ(run.code, 0);
  CR_CHECK(has(run.output, "\"summarisedConflicts\":"));
  CR_CHECK(!has(run.output, "\"summarisedConflicts\":0"));
}

CR_TEST_CASE(contract, an_export_is_complete_or_leaves_the_old_file) {
  Place place;
  CR_CHECK_EQ(place.run(kTopology).code, 0);
  const std::string output = place.directory.file("graph.bin");
  std::ofstream(output, std::ios::binary) << "the export of yesterday";
#if defined(_WIN32)
  // Another program reads the file and has locked its content.
  const HANDLE reader = ::CreateFileA(output.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  CR_CHECK(reader != INVALID_HANDLE_VALUE);
  OVERLAPPED from{};
  CR_CHECK(::LockFileEx(reader, LOCKFILE_FAIL_IMMEDIATELY, 0, 1u << 20, 0, &from) != 0);
  const Run run = place.ask({"snapshot", "--out", output});
  ::CloseHandle(reader);
  CR_CHECK(run.code != 0);
  CR_CHECK_EQ(contents(output), std::string("the export of yesterday"));
  std::size_t files = 0;
  for (const auto& entry : std::filesystem::directory_iterator(place.directory.path())) {
    files += has(entry.path().filename().string(), "graph.bin") ? 1u : 0u;
  }
  CR_CHECK_EQ(files, std::size_t{1});
#elif defined(__linux__)
  CR_CHECK(place.ask({"snapshot", "--out", "/dev/full"}).code != 0);
#endif
  CR_CHECK_EQ(place.ask({"snapshot", "--out", output}).code, 0);
  const std::string bytes = contents(output);
  const Outcome<TopologySnapshot> decoded =
      decode_snapshot(std::span<const std::byte>(reinterpret_cast<const std::byte*>(bytes.data()), bytes.size()), Limits{});
  CR_CHECK(decoded.has_value());
  CR_CHECK(has(place.ask({"digest"}).output, to_hex(decoded.value().graph_digest())));
}

CR_TEST_CASE(contract, an_answer_that_cannot_be_written_is_a_failure) {
  Place place;
  CR_CHECK_EQ(place.run(kSourceLine + "endpoint " + id_text(200) + " sw-1 4096\n" + [] {
                std::string lines;
                for (std::uint64_t index = 0; index < 600; ++index) {
                  lines += "object " + id_text(1000 + index) + " L-" + std::to_string(index) + " 1\n";
                }
                return lines;
              }())
                  .code,
              0);
  // The answer is far larger than a pipe holds, so the tool is still writing
  // when its reader goes away.
  ChildProcess child = ChildProcess::spawn(CABLE_REGISTRY_CLI_EXE, {"--store", place.store, "snapshot"});
  CR_CHECK(child.valid());
  CR_CHECK(!child.read_line().empty());
  child.close_stdout();
  CR_CHECK(child.wait() != 0);
}

CR_TEST_CASE(contract, a_script_that_cannot_be_read_to_its_end_publishes_nothing) {
  Place place;
#if defined(_WIN32)
  std::string text = kTopology;
  while (text.size() < 65536) {
    text += "# padding between the first lines and the last one\n";
  }
  const std::string path = place.script(text + "detach " + id_text(100) + " 0 " + id_text(200) + " 3\n");
  const HANDLE writer = ::CreateFileA(path.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                      nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  CR_CHECK(writer != INVALID_HANDLE_VALUE);
  OVERLAPPED from{};
  from.Offset = 32768;
  CR_CHECK(::LockFileEx(writer, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1u << 20, 0, &from) != 0);
  const Run run = cli({"--store", place.store, "script", path});
  ::CloseHandle(writer);
#else
  const Run run = cli({"--store", place.store, "script", place.directory.path()});
#endif
  CR_CHECK(run.code != 0);
  CR_CHECK(!std::filesystem::exists(place.store));
}

CR_TEST_CASE(contract, a_rendering_is_utf8_whatever_the_label_holds) {
  ObjectView view;
  view.physical_label = std::string("a\xFF") + "b\xC3\xA9" + "c\xE2\x82" + "d\xED\xA0\x80" + "\xF0\x9F\x94\x8C";
  const std::string json = to_json(view);
  CR_CHECK(has(json, "\"a\\ufffdb\xC3\xA9" "c\\ufffd\\ufffd" "d\\ufffd\\ufffd\\ufffd\xF0\x9F\x94\x8C\""));
}

CR_TEST_CASE(contract, a_number_is_rendered_as_json) {
  const auto rendered = [](double value) {
    JsonWriter writer;
    writer.number(value);
    return writer.take();
  };
  CR_CHECK_EQ(rendered(std::numeric_limits<double>::quiet_NaN()), std::string("null"));
  CR_CHECK_EQ(rendered(-std::numeric_limits<double>::infinity()), std::string("null"));
  CR_CHECK_EQ(std::strtod(rendered(1e-9).c_str(), nullptr), 1e-9);
  CR_CHECK_EQ(std::strtod(rendered(0.1).c_str(), nullptr), 0.1);
}

CR_TEST_CASE(contract, a_topology_shows_all_of_an_endpoint) {
  Fixture fixture;
  Stream source{source_id(1), Authority{AuthorityClass::Observed, 1}};
  fixture.open(source, "agent");
  fixture.ingest(source.make(RegisterEndpointPayload{make_endpoint(endpoint_id(1), "sw-1", 2, 7)}));
  QueryOptions options;
  options.include_endpoint_ports = true;
  const TopologyView view = fixture->QueryTopology(options).value();
  CR_CHECK_EQ(view.endpoints.size(), std::size_t{1});
  CR_CHECK_EQ(view.endpoints.front().ports.size(), std::size_t{2});
  TopologyView only;
  only.endpoints = view.endpoints;
  const std::string json = to_json(only);
  CR_CHECK(has(json, "\"defaultPortCapability\""));
  CR_CHECK(has(json, "\"maxSimultaneousAttachments\": 7"));
  CR_CHECK(has(json, "\"emptinessClaims\""));
}

CR_TEST_CASE(contract, the_parser_reads_back_what_the_writer_writes) {
  const std::string value = std::string("quote\" back\\slash /\n\r\t\x01\x1f end \xC3\xA9");
  JsonWriter writer;
  writer.begin_object();
  writer.field("text", value);
  writer.field("count", std::uint64_t{18446744073709551615ull});
  writer.field("flag", true);
  writer.end_object();
  std::vector<std::pair<std::string, std::string>> fields;
  CR_CHECK(parse_flat_json(writer.text(), fields));
  CR_CHECK_EQ(fields.size(), std::size_t{3});
  CR_CHECK_EQ(fields[0].second, value);
  CR_CHECK_EQ(fields[1].second, std::string("18446744073709551615"));
  CR_CHECK_EQ(fields[2].second, std::string("true"));
  CR_CHECK(parse_flat_json("{\"plug\": \"\\ud83d\\udd0c\", \"rate\": -1.5e+3}", fields));
  CR_CHECK_EQ(fields[0].second, std::string("\xF0\x9F\x94\x8C"));
}

CR_TEST_CASE(contract, the_parser_refuses_what_is_no_flat_object) {
  std::vector<std::pair<std::string, std::string>> fields;
  for (const char* text : {"{\"a\": 1} trailing", "{\"a\": }", "{\"a\": word}", "{\"a\": {\"b\": 1}", "{\"a\": 01}",
                           "{\"a\": \"\\q\"}", "{\"a\": \"\\u12\"}", "{\"a\": \"line\nbreak\"}", "{\"a\": 1,}", "{} {}"}) {
    CR_CHECK_MSG(!parse_flat_json(text, fields), text);
  }
  CR_CHECK(parse_flat_json(" { } ", fields));
}
