//
// Copyright (C) 2026 The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//

#include <fcntl.h>
#include <sched.h>
#include <unistd.h>

extern "C" {
#include <fec.h>
}

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <limits>
#include <numeric>
#include <span>
#include <vector>

#include "payload_consumer/verity_fec_round.h"

namespace {

constexpr size_t kBlockSize = 4096;
constexpr size_t kFecRoots = 2;
constexpr size_t kRsN = 255 - kFecRoots;
constexpr size_t kDataSize = 64 * 1024 * 1024;
constexpr size_t kRepetitions = 5;
constexpr size_t kBatchRounds = 64;

using Clock = std::chrono::steady_clock;
using chromeos_update_engine::EncodeFecRound;
using chromeos_update_engine::EncodeFecBatchRoots2;
using chromeos_update_engine::FecRoundConfig;

volatile uint64_t g_checksum = 0;

class RsHandle {
 public:
  RsHandle()
      : handle_(init_rs_char(8, 0x11d, 0, 1, kFecRoots, 0)) {}
  ~RsHandle() {
    if (handle_ != nullptr) {
      free_rs_char(handle_);
    }
  }

  RsHandle(const RsHandle&) = delete;
  RsHandle& operator=(const RsHandle&) = delete;

  void* get() const { return handle_; }

 private:
  void* handle_;
};

class TempFile {
 public:
  explicit TempFile(const std::vector<uint8_t>& data) {
    char path[] = "/tmp/verity-fec-round-benchmark.XXXXXX";
    fd_ = mkstemp(path);
    if (fd_ < 0) {
      return;
    }
    unlink(path);
    size_t written = 0;
    while (written < data.size()) {
      const ssize_t result = pwrite(fd_,
                                    data.data() + written,
                                    data.size() - written,
                                    static_cast<off_t>(written));
      if (result <= 0) {
        close(fd_);
        fd_ = -1;
        return;
      }
      written += static_cast<size_t>(result);
    }
  }

  ~TempFile() {
    if (fd_ >= 0) {
      close(fd_);
    }
  }

  TempFile(const TempFile&) = delete;
  TempFile& operator=(const TempFile&) = delete;

  bool valid() const { return fd_ >= 0; }
  bool Read(uint64_t offset, uint8_t* buffer, size_t size) const {
    size_t bytes_read = 0;
    while (bytes_read < size) {
      const uint64_t max_offset =
          static_cast<uint64_t>(std::numeric_limits<off_t>::max());
      if (offset > max_offset - static_cast<uint64_t>(bytes_read)) {
        return false;
      }
      const off_t file_offset =
          static_cast<off_t>(offset + static_cast<uint64_t>(bytes_read));
      const ssize_t result = pread(fd_,
                                   buffer + bytes_read,
                                   size - bytes_read,
                                   file_offset);
      if (result <= 0) {
        return false;
      }
      bytes_read += static_cast<size_t>(result);
    }
    return true;
  }

 private:
  int fd_ = -1;
};

struct WorkingSet {
  explicit WorkingSet(size_t rounds)
      : rs_blocks(kBlockSize * kRsN),
        read_buffer(kBlockSize),
        batch_read_buffer(kBlockSize * kBatchRounds),
        batch_scratch(kBlockSize * kFecRoots * kBatchRounds),
        fec(rounds * kBlockSize * kFecRoots) {}

  std::vector<uint8_t> rs_blocks;
  std::vector<uint8_t> read_buffer;
  std::vector<uint8_t> batch_read_buffer;
  std::vector<uint8_t> batch_scratch;
  std::vector<uint8_t> fec;
};

void PinToFirstAvailableCpu() {
  cpu_set_t available;
  CPU_ZERO(&available);
  if (sched_getaffinity(0, sizeof(available), &available) != 0) {
    return;
  }
  for (size_t cpu = 0; cpu < static_cast<size_t>(CPU_SETSIZE); ++cpu) {
    if (CPU_ISSET(cpu, &available)) {
      cpu_set_t selected;
      CPU_ZERO(&selected);
      CPU_SET(cpu, &selected);
      sched_setaffinity(0, sizeof(selected), &selected);
      return;
    }
  }
}

void FillInput(std::vector<uint8_t>* input) {
  uint32_t state = 0x12345678;
  for (auto& value : *input) {
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    value = static_cast<uint8_t>(state);
  }
}

template <typename Read>
bool EncodeBaseline(size_t data_size,
                    size_t rounds,
                    void* rs,
                    WorkingSet* working_set,
                    Read& read) {
  for (size_t round = 0; round < rounds; ++round) {
    for (size_t symbol = 0; symbol < kRsN; ++symbol) {
      const uint64_t logical = round * kRsN * kBlockSize + symbol;
      const uint64_t offset =
          logical / kRsN + logical % kRsN * rounds * kBlockSize;
      if (offset >= data_size) {
        std::fill(working_set->read_buffer.begin(),
                  working_set->read_buffer.end(),
                  0);
      } else if (!read(
                     offset, working_set->read_buffer.data(), kBlockSize)) {
        return false;
      }
      for (size_t code = 0; code < kBlockSize; ++code) {
        working_set->rs_blocks[code * kRsN + symbol] =
            working_set->read_buffer[code];
      }
    }
    for (size_t code = 0; code < kBlockSize; ++code) {
      encode_rs_char(rs,
                     working_set->rs_blocks.data() + code * kRsN,
                     working_set->fec.data() +
                         (round * kBlockSize + code) * kFecRoots);
    }
  }
  return true;
}

template <typename Read>
bool EncodeExtracted(size_t data_size,
                     size_t rounds,
                     void* rs,
                     WorkingSet* working_set,
                     Read& read) {
  auto read_column = [&](uint64_t offset, std::span<uint8_t> buffer) {
    return read(offset, buffer.data(), buffer.size());
  };
  auto encode = [&](std::span<uint8_t> data,
                    std::span<uint8_t> parity) {
    encode_rs_char(rs, data.data(), parity.data());
  };

  for (size_t round = 0; round < rounds; ++round) {
    const FecRoundConfig config = {
        .data_size = data_size,
        .input_offset = round * kBlockSize,
        .input_stride = rounds * kBlockSize,
        .codeword_count = kBlockSize,
        .rs_n = kRsN,
        .fec_roots = kFecRoots,
    };
    if (!EncodeFecRound(config,
                        working_set->rs_blocks,
                        working_set->read_buffer,
                        std::span(working_set->fec)
                            .subspan(round * kBlockSize * kFecRoots),
                        read_column,
                        encode)) {
      return false;
    }
  }
  return true;
}

template <typename Read>
bool EncodeBatch(size_t data_size,
                 size_t rounds,
                 WorkingSet* working_set,
                 Read& read) {
  auto read_column = [&](uint64_t offset, std::span<uint8_t> buffer) {
    return read(offset, buffer.data(), buffer.size());
  };
  for (size_t round = 0; round < rounds;) {
    const size_t rounds_this_batch =
        std::min(rounds - round, kBatchRounds);
    const size_t codewords = rounds_this_batch * kBlockSize;
    const FecRoundConfig config = {
        .data_size = data_size,
        .input_offset = round * kBlockSize,
        .input_stride = rounds * kBlockSize,
        .codeword_count = codewords,
        .rs_n = kRsN,
        .fec_roots = kFecRoots,
    };
    auto parity = std::span(working_set->batch_scratch);
    if (!EncodeFecBatchRoots2(
            config,
            working_set->batch_read_buffer,
            parity.first(codewords),
            parity.subspan(codewords, codewords),
            std::span(working_set->fec)
                .subspan(round * kBlockSize * kFecRoots),
            read_column)) {
      return false;
    }
    round += rounds_this_batch;
  }
  return true;
}

uint64_t Checksum(const std::vector<uint8_t>& data) {
  return std::accumulate(data.begin(), data.end(), uint64_t{0});
}

template <typename Function>
double Measure(Function&& function, const std::vector<uint8_t>& output) {
  const auto start = Clock::now();
  if (!function()) {
    std::abort();
  }
  g_checksum = g_checksum ^ Checksum(output);
  return std::chrono::duration<double>(Clock::now() - start).count();
}

double Median(std::vector<double> values) {
  std::sort(values.begin(), values.end());
  return values[values.size() / 2];
}

template <typename Read>
bool RunBenchmark(const char* reader_name,
                  size_t rounds,
                  void* rs,
                  Read& read) {
  WorkingSet baseline(rounds);
  WorkingSet extracted(rounds);
  WorkingSet batch(rounds);
  EncodeBaseline(kDataSize, rounds, rs, &baseline, read);
  EncodeExtracted(kDataSize, rounds, rs, &extracted, read);
  EncodeBatch(kDataSize, rounds, &batch, read);
  if (baseline.fec != extracted.fec || baseline.fec != batch.fec) {
    std::cerr << reader_name << " FEC outputs differ\n";
    return false;
  }

  std::vector<double> baseline_times;
  std::vector<double> extracted_times;
  std::vector<double> batch_times;
  auto baseline_run = [&] {
    return EncodeBaseline(kDataSize, rounds, rs, &baseline, read);
  };
  auto extracted_run = [&] {
    return EncodeExtracted(kDataSize, rounds, rs, &extracted, read);
  };
  auto batch_run = [&] { return EncodeBatch(kDataSize, rounds, &batch, read); };
  for (size_t repetition = 0; repetition < kRepetitions; ++repetition) {
    if (repetition % 3 == 0) {
      baseline_times.push_back(Measure(baseline_run, baseline.fec));
      extracted_times.push_back(Measure(extracted_run, extracted.fec));
      batch_times.push_back(Measure(batch_run, batch.fec));
    } else if (repetition % 3 == 1) {
      extracted_times.push_back(Measure(extracted_run, extracted.fec));
      batch_times.push_back(Measure(batch_run, batch.fec));
      baseline_times.push_back(Measure(baseline_run, baseline.fec));
    } else {
      batch_times.push_back(Measure(batch_run, batch.fec));
      baseline_times.push_back(Measure(baseline_run, baseline.fec));
      extracted_times.push_back(Measure(extracted_run, extracted.fec));
    }
  }

  const double baseline_seconds = Median(baseline_times);
  const double extracted_seconds = Median(extracted_times);
  const double batch_seconds = Median(batch_times);
  const double mebibytes = static_cast<double>(kDataSize) / (1 << 20);
  std::cout << "reader=" << reader_name << " data_mib=" << mebibytes
            << " rounds=" << rounds << '\n'
            << "baseline_mib_s=" << mebibytes / baseline_seconds << '\n'
            << "extracted_mib_s=" << mebibytes / extracted_seconds << '\n'
            << "extracted_over_baseline="
            << baseline_seconds / extracted_seconds << '\n'
            << "batch_mib_s=" << mebibytes / batch_seconds << '\n'
            << "batch_over_baseline=" << baseline_seconds / batch_seconds
            << '\n'
            << "batch_over_extracted=" << extracted_seconds / batch_seconds
            << '\n'
            << "fec_checksum=" << Checksum(batch.fec) << '\n';
  return true;
}

}  // namespace

int main() {
  PinToFirstAvailableCpu();

  const size_t rounds = (kDataSize / kBlockSize + kRsN - 1) / kRsN;
  std::vector<uint8_t> input(kDataSize);
  FillInput(&input);
  RsHandle rs;
  if (rs.get() == nullptr) {
    std::cerr << "init_rs_char failed\n";
    return 1;
  }
  auto memory_read = [&](uint64_t offset, uint8_t* buffer, size_t size) {
    std::memcpy(buffer, input.data() + offset, size);
    return true;
  };
  if (!RunBenchmark("memory", rounds, rs.get(), memory_read)) {
    return 1;
  }

  TempFile file(input);
  if (!file.valid()) {
    std::cerr << "failed to create temporary input file\n";
    return 1;
  }
  auto pread = [&](uint64_t offset, uint8_t* buffer, size_t size) {
    return file.Read(offset, buffer, size);
  };
  if (!RunBenchmark("pread", rounds, rs.get(), pread)) {
    return 1;
  }
  std::cout << "benchmark_checksum=" << g_checksum << '\n';
  return 0;
}
