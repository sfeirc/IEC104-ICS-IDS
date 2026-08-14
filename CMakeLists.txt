cmake_minimum_required(VERSION 3.20)
project(iec104_ics_ids CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

option(IEC104_BUILD_TESTS "Build unit tests (Catch2, fetched)" ON)
option(IEC104_BUILD_BENCH "Build benchmarks (Google Benchmark, fetched)" ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()
set(CMAKE_CXX_FLAGS_RELEASE "-O3 -DNDEBUG")

add_compile_options(-Wall -Wextra)

include_directories(include)

add_library(iec104_core STATIC
    src/apci.cpp
    src/asdu.cpp
    src/detector.cpp
    src/trace_io.cpp
)

add_executable(iec104-replay src/main.cpp)
target_link_libraries(iec104-replay PRIVATE iec104_core)

add_executable(generate_dataset src/generate_dataset.cpp)
target_link_libraries(generate_dataset PRIVATE iec104_core)

if(IEC104_BUILD_TESTS)
    include(FetchContent)
    FetchContent_Declare(
        catch2
        GIT_REPOSITORY https://github.com/catchorg/Catch2.git
        GIT_TAG v3.7.1
    )
    FetchContent_MakeAvailable(catch2)

    add_executable(iec104_tests
        tests/test_apci.cpp
        tests/test_asdu.cpp
        tests/test_detector.cpp
        tests/test_trace_io.cpp
    )
    target_link_libraries(iec104_tests PRIVATE iec104_core Catch2::Catch2WithMain)

    include(CTest)
    include(${catch2_SOURCE_DIR}/extras/Catch.cmake)
    catch_discover_tests(iec104_tests)
endif()

if(IEC104_BUILD_BENCH)
    include(FetchContent)
    FetchContent_Declare(
        googlebenchmark
        GIT_REPOSITORY https://github.com/google/benchmark.git
        GIT_TAG v1.9.1
    )
    set(BENCHMARK_ENABLE_TESTING OFF CACHE BOOL "" FORCE)
    set(BENCHMARK_ENABLE_GTEST_TESTS OFF CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(googlebenchmark)

    add_executable(iec104_bench bench/bench_parsing.cpp)
    target_link_libraries(iec104_bench PRIVATE iec104_core benchmark::benchmark)
endif()
