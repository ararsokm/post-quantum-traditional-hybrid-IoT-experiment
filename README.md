# iot-pqth-bm2

Clean research repository for traditional, post-quantum, and hybrid key-establishment benchmark experiments in constrained IoT environments. This repository implements ten logical experiments across five configurable Zephyr applications.

## Repository Contents

This validated baseline release contains:

- **Ten logical benchmark experiments**
- **Five configurable Zephyr application roots** for embedded measurement
- **Four standalone/baseline experiments**
- **Six hybrid experiments**

## Experiments

See `experiments/README.md` for the authoritative experiment mapping and runtime marker documentation.

### Baseline algorithms (Experiments 1–3)

Application: `tests/zephyr/algorithm_measurement`

Three independent algorithm measurements:

1. P-256 ECDH
2. X25519 ECDH
3. ML-KEM-512 key encapsulation

Runtime marker: `STAGE5NIB_OVERALL=PASS`

### Hybrid constructions (Experiments 4–7)

Application: `tests/zephyr/hybrid_measurement`

Four hybrid key-establishment variants:

4. P-256 + ML-KEM-512 + CatKDF
5. P-256 + ML-KEM-512 + CasKDF
6. X25519 + ML-KEM-512 + CatKDF
7. X25519 + ML-KEM-512 + CasKDF

Runtime marker: `HYBRID_OVERALL=PASS`

### RSA experiments (Experiments 8–10)

Three separate Zephyr applications for RSA measurement:

8. RSA-2048-OAEP-SHA-256 (application: `tests/zephyr/rsa_oaep_measurement`)
9. RSA-OAEP + ML-KEM-512 + CatKDF (application: `tests/zephyr/rsa_mlkem_catkdf_measurement`)
10. RSA-OAEP + ML-KEM-512 + CasKDF (application: `tests/zephyr/rsa_mlkem_caskdf_measurement`)

Runtime markers: `PQTH_PASS` and `PQTH_END`

## Cryptographic implementation

The repository contains a curated implementation of classical, post-quantum, and hybrid key-establishment algorithms. The repository integrates an external mlkem-native checkout and uses Mbed TLS and TF-PSA-Crypto supplied by the pinned Zephyr workspace through PSA Crypto interfaces.

## Validation and performance characteristics

All ten logical experiment configurations build successfully for the Nordic nRF52840 DK using the `nrf52840dk/nrf52840` Zephyr board target, which uses an Arm Cortex-M4F processor. The retained runtime-completion evidence was generated using `native_sim/native/64`. Physical nRF52840 execution, hardware timing, power consumption, runtime stack usage, side-channel behavior, and production entropy quality have not yet been validated.

The four P-256/X25519 hybrid suites are **ETSI-PARTIAL** profiles. The RSA experiments are **PROJECT-PROFILE / EXPERIMENTAL / NOT AN ETSI-DEFINED CIPHERSUITE**.

RSA-2048 is not post-quantum secure. RSAES-OAEP represents key transport via a project-level encapsulation adapter; it is not ECDH and does not authenticate the sender. Simulation results do not establish security or validate real-time performance.

## Dependencies and provenance

External dependencies are documented in 'third_party/manifest.yml' and 'docs/source-provenance.txt'. The Zephyr workspace and SDK are external and not packaged. Mbed TLS and TF-PSA-Crypto are supplied by the external pinned Zephyr workspace; they are not included in this repository.
