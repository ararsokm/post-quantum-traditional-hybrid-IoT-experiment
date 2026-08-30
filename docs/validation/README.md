# Validation Evidence

This directory records validation evidence for the ten logical experiments in
the curated peer-review release.

## Host validation

The root CMake project was configured and compiled in Debug mode. All five CTest
tests passed:

1. Architecture
2. Provider capabilities
3. Provider operations
4. Classical operations
5. Suite combiner

The host suite combiner test uses OpenSSL (libcrypto) through EVP for cryptographic operations.

## Zephyr validation target

All ten experiments were built and executed using:

`native_sim/native/64`

Native simulation is used for functional and reproducibility validation. It is
not a production entropy-quality or hardware-performance validation target.

## Runtime completion criteria

The applications use explicit completion markers to signal successful measurement:

- **Experiments 1 through 3:** `STAGE5NIB_OVERALL=PASS`
- **Experiments 4 through 7:** `HYBRID_OVERALL=PASS`
- **Experiments 8 through 10:** both `PQTH_PASS` and `PQTH_END`

A runtime is classified as passing when all its required completion markers appear
in the captured output.

## Timeout behavior

A native simulation process may remain active after the application has emitted
its completion markers. An external timeout mechanism may therefore return status
code 124 even though the experiment completed successfully. In such a case:

- The completion markers are the authoritative functional result.
- The timeout is classified as `PASS_AFTER_COMPLETION`.
- The timeout does not invalidate the experiment result.

## Native simulation scope

Native simulation validates:

- Functional correctness of algorithms and operations
- Configuration consistency and build consistency
- Workflow completion and measurement collection
- Object sizes and data structure layout
- Secure zeroization and cleanup behavior

**Not validated by native simulation:**

- Physical hardware performance characteristics
- `MODEL_ZERO` timing values are simulation artifacts, not physical measurements
- Entropy quality or cryptographic randomness
- Real-time scheduling or latency characteristics
- Power consumption or side-channel resistance

## Effective configurations

The `configs` directory contains selected lines from the generated Zephyr
`.config` files. These records show the enabled experiment, PSA Crypto, Mbed
TLS, and test-randomness configuration symbols used during validation.

## Build products

Generated Zephyr and host build directories are not included in this
repository. They were created under temporary directories during validation.
