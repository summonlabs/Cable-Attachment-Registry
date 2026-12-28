// Cable Attachment Registry — what the append-only store promises.
//
// Copyright 2026 Summon Software Labs.
// Licensed under the Apache License, Version 2.0.

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <span>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#if defined(_WIN32)
#include <atomic>
#include <thread>
#include <windows.h>
#endif

#include "cable_registry/cable_attachment_registry.hpp"
#include "support/test_harness.hpp"

using namespace cable_registry;
using crtest::TempDir;

namespace {

// The bytes of a record around its payload, and the bytes before the first one.
constexpr std::size_t kRecordOverhead = 60;
constexpr std::size_t kStoreHeader = 24;

StoreOptions options_for(const std::filesystem::path& path) {
  StoreOptions options;
  options.path = path;
  options.fsync_on_commit = false;
  return options;
}

struct Opened {
  std::unique_ptr<Store> store;
  RecoveryReport report;
  std::vector<std::string> records;
  bool ok = false;
  ErrorCode code = ErrorCode::Internal;
};

Opened open_store(const StoreOptions& options) {
  Opened opened;
  Outcome<std::unique_ptr<Store>> store = Store::Open(options, opened.report);
  if (!store.has_value()) {
    opened.code = store.error().code();
    return opened;
  }
  opened.store = std::move(store).value();
  opened.ok = opened.store
                  ->VisitRecords([&opened](RecordKind, std::span<const std::byte> payload) {
                    opened.records.emplace_back(reinterpret_cast<const char*>(payload.data()), payload.size());
                    return true;
                  })
                  .has_value();
  return opened;
}

Outcome<void> append(Store& store, const std::string& text) {
  return store.Append(RecordKind::Evidence,
                      std::span<const std::byte>(reinterpret_cast<const std::byte*>(text.data()), text.size()));
}

// A closed log of `count` records of 40 bytes each.
void write_log(const std::filesystem::path& path, int count) {
  Opened opened = open_store(options_for(path));
  CR_CHECK(opened.ok);
  for (int index = 0; index < count; ++index) {
    CR_CHECK(append(*opened.store, std::string(40, static_cast<char>('a' + index))).has_value());
  }
  opened.store->Close();
}

std::string read_bytes(const std::filesystem::path& path) {
  std::ifstream stream(path, std::ios::binary);
  std::ostringstream bytes;
  bytes << stream.rdbuf();
  return bytes.str();
}

void write_bytes(const std::filesystem::path& path, const std::string& bytes) {
  std::ofstream stream(path, std::ios::binary | std::ios::trunc);
  stream.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
}

} // namespace

// "Damage anywhere else is fatal under the default Strict policy."
CR_TEST_CASE(contract, a_damaged_length_never_costs_the_records_behind_it) {
  const TempDir directory("contract-length");
  const std::filesystem::path path = directory.file("registry.log");
  write_log(path, 5);
  const std::string intact = read_bytes(path);
  const std::size_t second = kStoreHeader + kRecordOverhead + 40;
  // A length just past the end of the log, and one far beyond it.
  for (const std::size_t damaged_byte : {std::size_t{1}, std::size_t{3}}) {
    std::string damaged = intact;
    damaged[second + damaged_byte] = '\x7f';
    write_bytes(path, damaged);
    const Opened strict = open_store(options_for(path));
    CR_CHECK(!strict.ok);
    CR_CHECK(strict.code == ErrorCode::CorruptStore);
    CR_CHECK(read_bytes(path) == damaged);

    StoreOptions salvage = options_for(path);
    salvage.recovery_policy = RecoveryPolicy::SalvagePrefix;
    const Opened salvaged = open_store(salvage);
    CR_CHECK(salvaged.ok);
    CR_CHECK_EQ(salvaged.records.size(), std::size_t{1});
    CR_CHECK_EQ(salvaged.report.bytes_discarded, std::uint64_t{4 * (kRecordOverhead + 40)});
  }
}

CR_TEST_CASE(contract, an_append_that_was_cut_short_is_dropped_wherever_the_cut_is) {
  const TempDir directory("contract-torn");
  const std::filesystem::path path = directory.file("registry.log");
  write_log(path, 3);
  const std::string intact = read_bytes(path);
  for (std::size_t missing = 1; missing < kRecordOverhead + 40; ++missing) {
    write_bytes(path, intact.substr(0, intact.size() - missing));
    const Opened opened = open_store(options_for(path));
    CR_CHECK(opened.ok);
    CR_CHECK_EQ(opened.records.size(), std::size_t{2});
    CR_CHECK(opened.report.issue == RecoveryIssue::TruncatedTail);
  }
}

CR_TEST_CASE(contract, a_refused_log_loses_nothing_and_the_report_says_so) {
  const TempDir directory("contract-refused");
  const std::filesystem::path path = directory.file("registry.log");
  write_log(path, 4);
  std::string damaged = read_bytes(path);
  damaged[kStoreHeader + kRecordOverhead] = '\x7f';
  write_bytes(path, damaged);
  const Opened refused = open_store(options_for(path));
  CR_CHECK(!refused.ok);
  CR_CHECK_EQ(refused.report.bytes_discarded, std::uint64_t{0});
  CR_CHECK(read_bytes(path) == damaged);
}

CR_TEST_CASE(contract, a_store_may_have_any_name) {
  const TempDir directory("contract-name");
  const std::filesystem::path path =
      std::filesystem::path(directory.path()) / std::filesystem::path(u"\u6f22\u5b57 \u03a9.log");
  Opened opened = open_store(options_for(path));
  CR_CHECK(opened.ok);
  CR_CHECK(append(*opened.store, "first").has_value());
  std::vector<StoreRecord> image(1);
  image[0].kind = RecordKind::StateSnapshot;
  image[0].payload.assign(8, std::byte{7});
  CR_CHECK(opened.store->Rewrite(image).has_value());
  CR_CHECK(append(*opened.store, "second").has_value());
  opened.store->Close();
  const Opened reopened = open_store(options_for(path));
  CR_CHECK(reopened.ok);
  CR_CHECK_EQ(reopened.records.size(), std::size_t{2});
  CR_CHECK_EQ(reopened.records[1], std::string("second"));
}

// The state image of a few thousand cables is larger than one evidence record
// may be, and a compaction has to write it as one record.
CR_TEST_CASE(contract, a_state_image_may_be_larger_than_an_evidence_record) {
  const TempDir directory("contract-image");
  const std::filesystem::path path = directory.file("registry.log");
  Opened opened = open_store(options_for(path));
  CR_CHECK(opened.ok);
  std::vector<StoreRecord> image(1);
  image[0].kind = RecordKind::StateSnapshot;
  image[0].payload.assign(std::size_t{3} << 20, std::byte{7});
  const Outcome<void> rewritten = opened.store->Rewrite(image);
  CR_CHECK_MSG(rewritten.has_value(), rewritten.error().message());
  CR_CHECK(append(*opened.store, std::string((std::size_t{1} << 20) + 1, 'e')).error().code() ==
           ErrorCode::CapacityExceeded);
  opened.store->Close();
  const Opened reopened = open_store(options_for(path));
  CR_CHECK(reopened.ok);
  CR_CHECK_EQ(reopened.records.size(), std::size_t{1});
  CR_CHECK_EQ(reopened.records[0].size(), std::size_t{3} << 20);
}

#if defined(_WIN32)

// The log of a running registry cannot be opened a second time on Windows, and
// the attempt leaves alone what the owner is writing.
CR_TEST_CASE(contract, an_open_that_is_refused_leaves_the_rewrite_of_the_owner) {
  const TempDir directory("contract-owner");
  const std::filesystem::path path = directory.file("registry.log");
  const Opened owner = open_store(options_for(path));
  CR_CHECK(owner.ok);
  const std::filesystem::path target = directory.file("registry.log.tmp");
  write_bytes(target, "a rewrite that runs right now");
  CR_CHECK(!open_store(options_for(path)).ok);
  CR_CHECK(std::filesystem::exists(target));
}

// A scanner takes hold of every new file for a moment, without sharing it for
// writing. The store that was just rewritten must stay usable.
CR_TEST_CASE(contract, a_rewrite_never_loses_its_log_to_a_scanner) {
  const TempDir directory("contract-scanner");
  const std::filesystem::path path = directory.file("registry.log");
  Opened opened = open_store(options_for(path));
  CR_CHECK(opened.ok);
  std::atomic<bool> stop{false};
  std::thread scanner([&stop, &path]() {
    while (!stop.load()) {
      const HANDLE handle = ::CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr,
                                          OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
      if (handle != INVALID_HANDLE_VALUE) {
        ::CloseHandle(handle);
      }
    }
  });
  std::vector<StoreRecord> image(1);
  image[0].kind = RecordKind::StateSnapshot;
  image[0].payload.assign(64, std::byte{7});
  std::string failure;
  for (int round = 0; round < 300 && failure.empty(); ++round) {
    const Outcome<void> rewritten = opened.store->Rewrite(image);
    if (!rewritten.has_value()) {
      failure = "rewrite " + std::to_string(round) + ": " + rewritten.error().message();
    }
  }
  stop.store(true);
  scanner.join();
  CR_CHECK_MSG(failure.empty(), failure);
  CR_CHECK(append(*opened.store, "after").has_value());
}

#endif
