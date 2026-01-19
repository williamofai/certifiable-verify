cmake_minimum_required(VERSION 3.16)
project(certifiable-verify VERSION 1.0.0 LANGUAGES C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Strict compiler flags (removed -Wpedantic to allow array pointer conversions)
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Wextra -Werror")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wshadow -Wconversion -Wstrict-prototypes")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fno-fast-math -ffp-contract=off")

# Include directories
include_directories(${CMAKE_SOURCE_DIR}/include)

# Source files
set(VERIFY_SOURCES
    src/verify/provenance.c
    src/verify/training.c
    src/verify/quant.c
    src/verify/bundle.c
    src/verify/inference.c
    src/verify/ledger.c
    src/verify/binding.c
    src/verify/replay.c
)

set(REPORT_SOURCES
    src/report/report.c
)

set(COMMON_SOURCES
    src/cv_hash.c
    src/cv_serialize.c
    src/cv_platform.c
)

# Library
add_library(certifiable-verify STATIC
    ${VERIFY_SOURCES}
    ${REPORT_SOURCES}
    ${COMMON_SOURCES}
)

# Tests
enable_testing()

set(TEST_SUITES
    test_provenance
    test_training
    test_quant
    test_bundle
    test_inference
    test_ledger
    test_binding
    test_replay
    test_report
    test_bit_identity
)

foreach(TEST_NAME ${TEST_SUITES})
    add_executable(${TEST_NAME} tests/unit/${TEST_NAME}.c)
    target_link_libraries(${TEST_NAME} certifiable-verify)
    add_test(NAME ${TEST_NAME} COMMAND ${TEST_NAME})
endforeach()

# Custom target for all tests
add_custom_target(test-all
    COMMAND ${CMAKE_CTEST_COMMAND} --output-on-failure
    DEPENDS ${TEST_SUITES}
)

# Install
install(TARGETS certifiable-verify DESTINATION lib)
install(DIRECTORY include/ DESTINATION include)
