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

#ifndef UPDATE_ENGINE_PAYLOAD_CONSUMER_VERITY_FEC_ROUND_H_
#define UPDATE_ENGINE_PAYLOAD_CONSUMER_VERITY_FEC_ROUND_H_

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace chromeos_update_engine {

struct FecRoundConfig {
  uint64_t data_size;
  uint64_t input_offset;
  uint64_t input_stride;
  size_t codeword_count;
  size_t rs_n;
  size_t fec_roots;
};

// Builds generator coefficients in output parity order for Android's GF(2^8)
// parameters: gfpoly=0x11d, fcr=0, and prim=1.
inline bool BuildFecGenerator(std::span<uint8_t> coefficients) {
  constexpr size_t kFieldSize = 256;
  constexpr size_t kFieldOrder = kFieldSize - 1;
  const size_t roots = coefficients.size();
  if (roots >= kFieldOrder) {
    return false;
  }

  std::array<uint8_t, kFieldSize> alpha_to{};
  std::array<uint8_t, kFieldSize> index_of{};
  index_of[0] = kFieldOrder;
  alpha_to[kFieldOrder] = 0;
  unsigned int state = 1;
  for (size_t i = 0; i < kFieldOrder; ++i) {
    index_of[state] = static_cast<uint8_t>(i);
    alpha_to[i] = static_cast<uint8_t>(state);
    state <<= 1;
    if ((state & kFieldSize) != 0) {
      state ^= 0x11d;
    }
    state &= kFieldOrder;
  }
  if (state != 1) {
    return false;
  }

  std::array<uint8_t, kFieldSize> generator{};
  generator[0] = 1;
  size_t root = 0;
  for (size_t i = 0; i < roots; ++i, ++root) {
    generator[i + 1] = 1;
    for (size_t j = i; j > 0; --j) {
      if (generator[j] != 0) {
        generator[j] = static_cast<uint8_t>(
            generator[j - 1] ^
            alpha_to[(index_of[generator[j]] + root) % kFieldOrder]);
      } else {
        generator[j] = generator[j - 1];
      }
    }
    generator[0] =
        alpha_to[(index_of[generator[0]] + root) % kFieldOrder];
  }

  for (size_t output_root = 0; output_root < roots; ++output_root) {
    const size_t generator_index = roots - output_root - 1;
    coefficients[output_root] = generator[generator_index];
  }
  return true;
}

template <typename Read>
bool ReadFecColumn(const FecRoundConfig& config,
                   size_t symbol,
                   std::span<uint8_t> read_buffer,
                   Read& read) {
  if (read_buffer.size() < config.codeword_count) {
    return false;
  }
  read_buffer = read_buffer.first(config.codeword_count);
  const uint64_t offset =
      config.input_offset + symbol * config.input_stride;
  if (offset >= config.data_size) {
    std::fill(read_buffer.begin(), read_buffer.end(), uint8_t{0});
    return true;
  }

  const size_t read_size = static_cast<size_t>(std::min<uint64_t>(
      read_buffer.size(), config.data_size - offset));
  if (!read(offset, read_buffer.first(read_size))) {
    return false;
  }
  auto padding = read_buffer.subspan(read_size);
  std::fill(padding.begin(), padding.end(), uint8_t{0});
  return true;
}

// Reads and encodes one FEC batch containing |codeword_count| independent RS
// codewords. |read| receives an offset relative to the beginning of the FEC
// data and a writable buffer. |encode| receives one contiguous codeword and
// its parity output. Buffers are supplied by the caller so they can be reused
// between rounds.
template <typename Read, typename Encode>
bool EncodeFecRound(const FecRoundConfig& config,
                    std::span<uint8_t> rs_blocks,
                    std::span<uint8_t> read_buffer,
                    std::span<uint8_t> fec,
                    Read&& read,
                    Encode&& encode) {
  if (rs_blocks.size() < config.codeword_count * config.rs_n ||
      fec.size() < config.codeword_count * config.fec_roots) {
    return false;
  }
  for (size_t symbol = 0; symbol < config.rs_n; ++symbol) {
    if (!ReadFecColumn(config, symbol, read_buffer, read)) {
      return false;
    }

    for (size_t code = 0; code < config.codeword_count; ++code) {
      rs_blocks[code * config.rs_n + symbol] = read_buffer[code];
    }
  }

  for (size_t code = 0; code < config.codeword_count; ++code) {
    encode(rs_blocks.subspan(code * config.rs_n, config.rs_n),
           fec.subspan(code * config.fec_roots, config.fec_roots));
  }
  return true;
}

// Fused column-major encoder for Android's standard FEC_PARAMS with two
// roots. It consumes each read immediately and keeps only two parity vectors,
// avoiding the block_size-by-rs_n transpose used by EncodeFecRound. A caller
// may combine consecutive rounds in one batch.
template <typename Read>
bool EncodeFecBatchRoots2(const FecRoundConfig& config,
                          std::span<uint8_t> read_buffer,
                          std::span<uint8_t> parity0,
                          std::span<uint8_t> parity1,
                          std::span<uint8_t> fec,
                          Read&& read) {
  if (config.fec_roots != 2 ||
      parity0.size() < config.codeword_count ||
      parity1.size() < config.codeword_count ||
      fec.size() < config.codeword_count * 2) {
    return false;
  }
  parity0 = parity0.first(config.codeword_count);
  parity1 = parity1.first(config.codeword_count);
  std::fill(parity0.begin(), parity0.end(), uint8_t{0});
  std::fill(parity1.begin(), parity1.end(), uint8_t{0});

  for (size_t symbol = 0; symbol < config.rs_n; ++symbol) {
    if (!ReadFecColumn(config, symbol, read_buffer, read)) {
      return false;
    }

    for (size_t code = 0; code < config.codeword_count; ++code) {
      const uint8_t feedback = read_buffer[code] ^ parity0[code];
      const uint8_t doubled = static_cast<uint8_t>(
          (static_cast<unsigned int>(feedback) << 1) ^
          ((feedback >> 7) * 0x1d));
      parity0[code] = parity1[code] ^ doubled ^ feedback;
      parity1[code] = doubled;
    }
  }

  for (size_t code = 0; code < config.codeword_count; ++code) {
    fec[code * 2] = parity0[code];
    fec[code * 2 + 1] = parity1[code];
  }
  return true;
}

// Portable SIMD-friendly runtime-roots variant. It expands each feedback into
// the GF basis values used by the generator, then applies them to contiguous
// parity planes selected by the runtime generator coefficients. A circular
// plane index implements the RS shift without moving the parity vectors.
template <typename Read>
bool EncodeFecBatchPortable(const FecRoundConfig& config,
                            std::span<const uint8_t> coefficients,
                            std::span<uint8_t> read_buffer,
                            std::span<uint8_t> parity,
                            std::span<uint8_t> fec,
                            Read&& read) {
  if (config.fec_roots == 0) {
    return true;
  }
  const size_t parity_size =
      config.codeword_count * config.fec_roots;
  if (coefficients.size() < config.fec_roots ||
      parity.size() < parity_size || fec.size() < parity_size) {
    return false;
  }
  parity = parity.first(parity_size);
  std::fill(parity.begin(), parity.end(), uint8_t{0});
  unsigned int coefficient_bits = 0;
  for (size_t root = 0; root < config.fec_roots; ++root) {
    coefficient_bits |= coefficients[root];
  }
  size_t parity_head = 0;

  for (size_t symbol = 0; symbol < config.rs_n; ++symbol) {
    if (!ReadFecColumn(config, symbol, read_buffer, read)) {
      return false;
    }

    auto feedback_parity = parity.subspan(
        parity_head * config.codeword_count, config.codeword_count);
    for (size_t code = 0; code < config.codeword_count; ++code) {
      read_buffer[code] ^= feedback_parity[code];
    }
    const size_t recycled_root = parity_head;
    if (++parity_head == config.fec_roots) {
      parity_head = 0;
    }
    auto recycled_parity = parity.subspan(
        recycled_root * config.codeword_count, config.codeword_count);
    std::fill(recycled_parity.begin(), recycled_parity.end(), uint8_t{0});

    unsigned int remaining_bits = coefficient_bits;
    for (unsigned int bit = 0; remaining_bits != 0;
         ++bit, remaining_bits >>= 1) {
      const unsigned int coefficient_bit = 1U << bit;
      for (size_t root = 0; root < config.fec_roots; ++root) {
        if ((coefficients[root] & coefficient_bit) == 0) {
          continue;
        }
        size_t physical_root = parity_head + root;
        if (physical_root >= config.fec_roots) {
          physical_root -= config.fec_roots;
        }
        auto output = parity.subspan(
            physical_root * config.codeword_count, config.codeword_count);
        for (size_t code = 0; code < config.codeword_count; ++code) {
          output[code] ^= read_buffer[code];
        }
      }
      if (remaining_bits == 1) {
        continue;
      }
      for (size_t code = 0; code < config.codeword_count; ++code) {
        const uint8_t value = read_buffer[code];
        read_buffer[code] = static_cast<uint8_t>(
            (static_cast<unsigned int>(value) << 1) ^
            ((value >> 7) * 0x1d));
      }
    }
  }

  for (size_t code = 0; code < config.codeword_count; ++code) {
    for (size_t root = 0; root < config.fec_roots; ++root) {
      size_t physical_root = parity_head + root;
      if (physical_root >= config.fec_roots) {
        physical_root -= config.fec_roots;
      }
      fec[code * config.fec_roots + root] =
          parity[physical_root * config.codeword_count + code];
    }
  }
  return true;
}

}  // namespace chromeos_update_engine

#endif  // UPDATE_ENGINE_PAYLOAD_CONSUMER_VERITY_FEC_ROUND_H_
