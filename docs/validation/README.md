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

## Zephyr validation target

All ten experiments were built and executed using:

`native_sim/native/64`

Native simulation is used for functional and reproducibility validation. It is
not a production entropy-quality or hardware-performance validation target.

## Runtime completion criteria

The applications use explicit completion markers:

- Experiments 1 through 3: `STAGE5NIB_OVERALL=PASS`
- Experiments 4 through 7: `HYBRID_OVERALL=PASS`
- Experiments 8 through 10: both `PQTH_PASS` and `PQTH_END`

A runtime is classified as passing when its required completion marker appears
in the captured output.

A native simulation process may remain active after the application has emitted
its completion marker. An external timeout may therefore return status 124 even
though the experiment completed successfully. In such a case, the completion
marker is the authoritative functional result.

## Effective configurations

The `configs` directory contains selected lines from the generated Zephyr
`.config` files. These records show the enabled experiment, PSA Crypto, Mbed
TLS, and test-randomness configuration symbols used during validation.

## Build products

Generated Zephyr and host build directories are not included in this
repository. They were created under temporary directories during validation.
