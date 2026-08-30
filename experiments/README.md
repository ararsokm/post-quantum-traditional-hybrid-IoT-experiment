# Experiment Mapping

This repository contains ten logical experiments implemented by five configurable Zephyr applications.

## Experiment matrix

| Experiment | Type | Algorithm(s) | Application | Selector | Runtime marker |
|-----------|------|-------------|-------------|----------|-----------------|
| E01 | Algorithm | P-256 | `algorithm_measurement` | `configs/p256.conf` | `STAGE5NIB_OVERALL=PASS` |
| E02 | Algorithm | X25519 | `algorithm_measurement` | `configs/x25519.conf` | `STAGE5NIB_OVERALL=PASS` |
| E03 | Algorithm | ML-KEM-512 | `algorithm_measurement` | `configs/ml-kem-512.conf` | `STAGE5NIB_OVERALL=PASS` |
| E04 | Hybrid | P-256 + ML-KEM-512 + CatKDF | `hybrid_measurement` | `configs/4097.conf` | `HYBRID_OVERALL=PASS` |
| E05 | Hybrid | P-256 + ML-KEM-512 + CasKDF | `hybrid_measurement` | `configs/4098.conf` | `HYBRID_OVERALL=PASS` |
| E06 | Hybrid | X25519 + ML-KEM-512 + CatKDF | `hybrid_measurement` | `configs/4353.conf` | `HYBRID_OVERALL=PASS` |
| E07 | Hybrid | X25519 + ML-KEM-512 + CasKDF | `hybrid_measurement` | `configs/4354.conf` | `HYBRID_OVERALL=PASS` |
| E08 | RSA | RSA-2048-OAEP-SHA-256 | `rsa_oaep_measurement` | — | `PQTH_PASS`, `PQTH_END` |
| E09 | Hybrid RSA | RSA-OAEP + ML-KEM-512 + CatKDF | `rsa_mlkem_catkdf_measurement` | — | `PQTH_PASS`, `PQTH_END` |
| E10 | Hybrid RSA | RSA-OAEP + ML-KEM-512 + CasKDF | `rsa_mlkem_caskdf_measurement` | — | `PQTH_PASS`, `PQTH_END` |

## Experiments 1–3: Algorithm measurement

Application: `tests/zephyr/algorithm_measurement`

Three independent experiments measure single-algorithm performance:

- **E01:** P-256 ECDH using PSA Crypto via Mbed TLS
- **E02:** X25519 ECDH using PSA Crypto via Mbed TLS
- **E03:** ML-KEM-512 key encapsulation using mlkem-native

Configuration: Select one of `p256.conf`, `x25519.conf`, or `ml-kem-512.conf`.

Runtime completion: The application emits `STAGE5NIB_OVERALL=PASS` when measurement concludes successfully.


Numeric suite identifiers (where applicable) are authoritative in source: consult src/core/suite_registry.c for exact registered values.


## Experiments 8–10: RSA baseline and hybrid RSA

Three separate Zephyr applications implement RSA-2048 measurement:

- **E08:** RSA-2048-OAEP-SHA-256 (`tests/zephyr/rsa_oaep_measurement`)
- **E09:** RSA-OAEP + ML-KEM-512 + CatKDF (`tests/zephyr/rsa_mlkem_catkdf_measurement`)
- **E10:** RSA-OAEP + ML-KEM-512 + CasKDF (`tests/zephyr/rsa_mlkem_caskdf_measurement`)

Runtime completion: All three experiments emit both `PQTH_PASS` and `PQTH_END` on successful completion.

A native simulation process may remain active after the application has emitted both completion markers. An external timeout may therefore return exit status 124 even though the experiment completed successfully. In such a case, the completion markers are the authoritative functional result, and the timeout is classified as `PASS_AFTER_COMPLETION`.

## Validation target

All ten experiments were built and executed using the Zephyr native simulation target:

```
native_sim/native/64
```

Native simulation is used for functional and reproducibility validation. It is not a production entropy-quality or hardware-performance validation target.
