# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.20)
project(iot_pqth_bm2 VERSION 0.0.0 LANGUAGES C)
option(PQTH_BUILD_TESTS "Build host structural tests" ON)
add_library(pqth_core STATIC
  src/core/suite_registry.c
  src/core/provider_capability.c
  src/core/provider_operation.c
  src/combiners/catkdf.c
  src/combiners/caskdf.c
  src/suites/suite_combiner.c
  src/policy/policy.c
  src/zeroization/secure_zero.c)
target_include_directories(pqth_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_features(pqth_core PUBLIC c_std_11)
target_compile_options(pqth_core PRIVATE -Wall -Wextra -Wpedantic -Werror)
if(PQTH_BUILD_TESTS)
  enable_testing()
  add_executable(pqth_test_architecture tests/unit/test_architecture.c)
  target_link_libraries(pqth_test_architecture PRIVATE pqth_core)
  target_compile_options(pqth_test_architecture PRIVATE -Wall -Wextra -Wpedantic -Werror)
  add_test(NAME architecture COMMAND pqth_test_architecture)
  add_executable(pqth_test_provider_capabilities tests/unit/test_provider_capabilities.c)
  target_link_libraries(pqth_test_provider_capabilities PRIVATE pqth_core)
  target_compile_options(pqth_test_provider_capabilities PRIVATE -Wall -Wextra -Wpedantic -Werror)
  add_test(NAME provider_capabilities COMMAND pqth_test_provider_capabilities)
  add_executable(pqth_test_provider_operations tests/unit/test_provider_operations.c)
  target_link_libraries(pqth_test_provider_operations PRIVATE pqth_core)
  target_compile_options(pqth_test_provider_operations PRIVATE -Wall -Wextra -Wpedantic -Werror)
  add_test(NAME provider_operations COMMAND pqth_test_provider_operations)
  add_executable(pqth_test_classical_operations tests/unit/test_classical_operations.c)
  target_link_libraries(pqth_test_classical_operations PRIVATE pqth_core)
  target_compile_options(pqth_test_classical_operations PRIVATE -Wall -Wextra -Wpedantic -Werror)
  add_test(NAME classical_operations COMMAND pqth_test_classical_operations)
  add_executable(pqth_test_suite_combiner tests/unit/test_suite_combiner.c tests/combiners/host_crypto_backend.c)
  target_include_directories(pqth_test_suite_combiner PRIVATE tests/combiners)
  target_link_libraries(pqth_test_suite_combiner PRIVATE pqth_core crypto)
  target_compile_options(pqth_test_suite_combiner PRIVATE -Wall -Wextra -Wpedantic -Werror)
  add_test(NAME suite_combiner COMMAND pqth_test_suite_combiner)
endif()
