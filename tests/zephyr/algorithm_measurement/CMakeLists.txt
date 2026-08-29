cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(pqth_algorithm_measurement)

get_filename_component(
    PQTH_ROOT
    "${CMAKE_CURRENT_SOURCE_DIR}/../../.."
    ABSOLUTE)

if(NOT DEFINED MLKEM_SOURCE)
    set(MLKEM_SOURCE "")
endif()

target_include_directories(
    app PRIVATE
    "${PQTH_ROOT}/include"
    "${PQTH_ROOT}/src/platform"
    "${CMAKE_CURRENT_SOURCE_DIR}/src")

target_include_directories(app PRIVATE "${PQTH_ROOT}/tests/support/measurement")

target_compile_options(
    app PRIVATE
    -Wall
    -Wextra
    -fstack-usage)

target_sources(
    app PRIVATE
    "${PQTH_ROOT}/tests/support/measurement/metrics.c"
    src/main.c
    src/measurement_common.c
    "${PQTH_ROOT}/src/core/algorithm_registry.c"
    "${PQTH_ROOT}/src/core/provider_operation.c")

if(CONFIG_PQTH_MEASURE_P256)
    target_compile_definitions(
        app PRIVATE
        PQTH_ENABLE_PSA_P256_BACKEND=1)
    target_sources(
        app PRIVATE
        src/measure_classical.c
        "${PQTH_ROOT}/src/platform/psa_p256_backend.c")
elseif(CONFIG_PQTH_MEASURE_X25519)
    target_compile_definitions(
        app PRIVATE
        PQTH_ENABLE_PSA_X25519_BACKEND=1)
    target_sources(
        app PRIVATE
        src/measure_classical.c
        "${PQTH_ROOT}/src/platform/psa_x25519_backend.c")
elseif(CONFIG_PQTH_MEASURE_MLKEM512)
    if(NOT EXISTS "${MLKEM_SOURCE}/mlkem/mlkem_native.c")
        message(FATAL_ERROR "MLKEM_SOURCE is required for ML-KEM-512")
    endif()
    target_include_directories(
        app PRIVATE
        "${MLKEM_SOURCE}/mlkem")
    target_compile_definitions(
        app PRIVATE
        PQTH_ENABLE_MLKEM512_NATIVE_BACKEND=1
        MLK_CONFIG_FILE="pqth_mlkem512_native_config.h")
    target_sources(
        app PRIVATE
        src/measure_kem.c
        src/zephyr_entropy.c
        "${PQTH_ROOT}/src/platform/mlkem512_native_backend.c"
        "${MLKEM_SOURCE}/mlkem/mlkem_native.c")
endif()
