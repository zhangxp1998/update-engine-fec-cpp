cmake_minimum_required(VERSION 3.16)
project(verity_fec_round_benchmark LANGUAGES CXX)

find_library(FEC_LIBRARY NAMES fec REQUIRED)

add_executable(verity_fec_round_benchmark verity_fec_round_benchmark.cc)
target_compile_features(verity_fec_round_benchmark PRIVATE cxx_std_23)
target_compile_options(verity_fec_round_benchmark PRIVATE
  -O3
  -march=native
  -Wall
  -Wextra
  -Wpedantic
)
target_include_directories(verity_fec_round_benchmark PRIVATE ..)
target_link_libraries(verity_fec_round_benchmark PRIVATE ${FEC_LIBRARY})

add_executable(verity_fec_runtime_roots_benchmark
  verity_fec_runtime_roots_benchmark.cc)
target_compile_features(verity_fec_runtime_roots_benchmark PRIVATE cxx_std_23)
target_compile_options(verity_fec_runtime_roots_benchmark PRIVATE
  -O3
  -march=native
  -Wall
  -Wextra
  -Wpedantic
)
target_include_directories(verity_fec_runtime_roots_benchmark PRIVATE ..)
target_link_libraries(verity_fec_runtime_roots_benchmark PRIVATE ${FEC_LIBRARY})
