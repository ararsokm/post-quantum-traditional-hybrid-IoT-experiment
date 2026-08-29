cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(rsa_oaep_measurement)

get_filename_component(
    PQTH_ROOT
    "${CMAKE_CURRENT_SOURCE_DIR}/../../.."
    ABSOLUTE
)

target_sources(app PRIVATE
    src/main.c
    "${PQTH_ROOT}/tests/support/measurement/metrics.c"
)

target_include_directories(app PRIVATE
    "${PQTH_ROOT}/tests/support/measurement"
)
