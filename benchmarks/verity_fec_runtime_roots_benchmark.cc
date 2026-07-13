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

#include <sched.h>

extern "C" {
#include <fec.h>
}

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <numeric>
#include <span>
#include <vector>

#include "payload_consumer/verity_fec_round.h"

namespace {

constexpr size_t kBlockSize = 4096;
constexpr size_t kDataSize = 8 * 1024 * 1024;
constexpr size_t kRepetitions = 3;
constexpr size_t kMaxBatchRounds = 64;
constexpr size_t kParityBudget = 512 * 1024;
constexpr std::array<size_t, 8> kRoots = {1, 2, 4, 8, 16, 32, 64, 128};

using Clock = std::chrono::steady_clock;
using chromeos_update_engine::BuildFecGenerator;
using chromeos_update_engine::EncodeFecBatchPortable;
using chromeos_update_engine::FecRoundConfig;

volatile uint64_t g_checksum = 0;

class RsHandle {
 public:
  explicit RsHandle(size_t roots)
      : handle_(init_rs_char(8,
                             0x11d,
                             0,
                             1,
                             static_cast<int>(roots),
                             0)) {}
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

size_t BatchRounds(size_t roots) {
  return std::min(kMaxBatchRounds,
                  std::max(size_t{1}, kParityBudget / kBlockSize / roots));
}

struct WorkingSet {
  WorkingSet(size_t roots, size_t rounds)
      : rs_n(255 - roots),
        batch_rounds(BatchRounds(roots)),
        rs_blocks(kBlockSize * rs_n),
        read_buffer(kBlockSize),
        batch_read_buffer(kBlockSize * batch_rounds),
        parity(kBlockSize * batch_rounds * roots),
        fec(rounds * kBlockSize * roots),
        coefficients(roots) {
    if (!BuildFecGenerator(coefficients)) {
      std::abort();
    }
  }

  size_t rs_n;
  size_t batch_rounds;
  std::vector<uint8_t> rs_blocks;
  std::vector<uint8_t> read_buffer;
  std::vector<uint8_t> batch_read_buffer;
  std::vector<uint8_t> parity;
  std::vector<uint8_t> fec;
  std::vector<uint8_t> coefficients;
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

bool EncodeBaseline(const std::vector<uint8_t>& input,
                    size_t roots,
                    size_t rounds,
                    void* rs,
                    WorkingSet* working_set) {
  for (size_t round = 0; round < rounds; ++round) {
    for (size_t symbol = 0; symbol < working_set->rs_n; ++symbol) {
      const uint64_t offset =
          round * kBlockSize + symbol * rounds * kBlockSize;
      if (offset >= input.size()) {
        std::fill(working_set->read_buffer.begin(),
                  working_set->read_buffer.end(),
                  0);
      } else {
        std::memcpy(working_set->read_buffer.data(),
                    input.data() + offset,
                    kBlockSize);
      }
      for (size_t code = 0; code < kBlockSize; ++code) {
        working_set->rs_blocks[code * working_set->rs_n + symbol] =
            working_set->read_buffer[code];
      }
    }
    for (size_t code = 0; code < kBlockSize; ++code) {
      encode_rs_char(rs,
                     working_set->rs_blocks.data() +
                         code * working_set->rs_n,
                     working_set->fec.data() +
                         (round * kBlockSize + code) * roots);
    }
  }
  return true;
}

bool EncodePortableBatch(const std::vector<uint8_t>& input,
                         size_t roots,
                         size_t rounds,
                         WorkingSet* working_set) {
  auto read = [&](uint64_t offset, std::span<uint8_t> buffer) {
    std::memcpy(buffer.data(), input.data() + offset, buffer.size());
    return true;
  };
  for (size_t round = 0; round < rounds;) {
    const size_t rounds_this_batch =
        std::min(rounds - round, working_set->batch_rounds);
    const size_t codewords = rounds_this_batch * kBlockSize;
    const FecRoundConfig config = {
        .data_size = input.size(),
        .input_offset = round * kBlockSize,
        .input_stride = rounds * kBlockSize,
        .codeword_count = codewords,
        .rs_n = working_set->rs_n,
        .fec_roots = roots,
    };
    if (!EncodeFecBatchPortable(
            config,
            working_set->coefficients,
            working_set->batch_read_buffer,
            working_set->parity,
            std::span(working_set->fec)
                .subspan(round * kBlockSize * roots),
            read)) {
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

bool RunOne(const std::vector<uint8_t>& input, size_t roots) {
  const size_t rs_n = 255 - roots;
  const size_t rounds =
      (input.size() / kBlockSize + rs_n - 1) / rs_n;
  RsHandle rs(roots);
  if (rs.get() == nullptr) {
    std::cerr << "init_rs_char failed for roots=" << roots << '\n';
    return false;
  }
  WorkingSet baseline(roots, rounds);
  WorkingSet portable_batch(roots, rounds);
  EncodeBaseline(input, roots, rounds, rs.get(), &baseline);
  EncodePortableBatch(input, roots, rounds, &portable_batch);
  if (baseline.fec != portable_batch.fec) {
    std::cerr << "FEC outputs differ for roots=" << roots << '\n';
    return false;
  }
  std::vector<double> baseline_times;
  std::vector<double> portable_times;
  auto baseline_run = [&] {
    return EncodeBaseline(input, roots, rounds, rs.get(), &baseline);
  };
  auto portable_run = [&] {
    return EncodePortableBatch(input, roots, rounds, &portable_batch);
  };
  for (size_t repetition = 0; repetition < kRepetitions; ++repetition) {
    if (repetition % 2 == 0) {
      baseline_times.push_back(Measure(baseline_run, baseline.fec));
      portable_times.push_back(
          Measure(portable_run, portable_batch.fec));
    } else {
      portable_times.push_back(
          Measure(portable_run, portable_batch.fec));
      baseline_times.push_back(Measure(baseline_run, baseline.fec));
    }
  }

  const double baseline_seconds = Median(baseline_times);
  const double portable_seconds = Median(portable_times);
  const double mebibytes = static_cast<double>(input.size()) / (1 << 20);
  std::cout << "roots=" << roots
            << " batch_rounds=" << portable_batch.batch_rounds
            << " baseline_mib_s=" << mebibytes / baseline_seconds
            << " batch_mib_s=" << mebibytes / portable_seconds
            << " speedup=" << baseline_seconds / portable_seconds
            << " fec_checksum=" << Checksum(portable_batch.fec) << '\n';
  return true;
}

}  // namespace

int main() {
  PinToFirstAvailableCpu();
  std::vector<uint8_t> input(kDataSize);
  FillInput(&input);
  for (const size_t roots : kRoots) {
    if (!RunOne(input, roots)) {
      return 1;
    }
  }
  std::cout << "benchmark_checksum=" << g_checksum << '\n';
  return 0;
}
