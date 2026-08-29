cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(pqth_controlled_hybrid_measurement)
get_filename_component(PQTH_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
if(NOT DEFINED MLKEM_SOURCE)
    message(FATAL_ERROR "MLKEM_SOURCE is required")
endif()
target_include_directories(app PRIVATE
    "${PQTH_ROOT}/include"
    "${PQTH_ROOT}/src/platform"
    "${PQTH_ROOT}/tests/support/measurement"
    "${MLKEM_SOURCE}/mlkem"
    "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_compile_options(app PRIVATE -Wall -Wextra -fstack-usage)
target_compile_definitions(app PRIVATE
    PQTH_ENABLE_MLKEM512_NATIVE_BACKEND=1
    MLK_CONFIG_FILE="pqth_mlkem512_native_config.h")
target_sources(app PRIVATE
    "${PQTH_ROOT}/tests/support/measurement/metrics.c"
    src/main.c src/hybrid_runtime.c src/zephyr_entropy.c
    "${PQTH_ROOT}/src/core/provider_capability.c"
    "${PQTH_ROOT}/src/core/provider_operation.c"
    "${PQTH_ROOT}/src/core/suite_registry.c"
    "${PQTH_ROOT}/src/suites/suite_combiner.c"
    "${PQTH_ROOT}/src/platform/psa_crypto_backend.c"
    "${PQTH_ROOT}/src/platform/mlkem512_native_backend.c"
    "${PQTH_ROOT}/src/combiners/catkdf.c"
    "${PQTH_ROOT}/src/combiners/caskdf.c"
    "${MLKEM_SOURCE}/mlkem/mlkem_native.c")
if(CONFIG_PQTH_MEASURE_SUITE_4097 OR CONFIG_PQTH_MEASURE_SUITE_4098)
    target_compile_definitions(app PRIVATE PQTH_ENABLE_PSA_P256_BACKEND=1)
    target_sources(app PRIVATE "${PQTH_ROOT}/src/platform/psa_p256_backend.c")
else()
    target_compile_definitions(app PRIVATE PQTH_ENABLE_PSA_X25519_BACKEND=1)
    target_sources(app PRIVATE "${PQTH_ROOT}/src/platform/psa_x25519_backend.c")
endif()
