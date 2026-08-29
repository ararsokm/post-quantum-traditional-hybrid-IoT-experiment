# Experiment Mapping

This repository contains ten logical experiments implemented by five configurable Zephyr applications.

## Baseline algorithms

Application: `tests/zephyr/algorithm_measurement`

1. P-256: `configs/p256.conf`
2. X25519: `configs/x25519.conf`
3. ML-KEM-512: `configs/ml-kem-512.conf`

## Hybrid constructions

Application: `tests/zephyr/hybrid_measurement`

4. P-256 + ML-KEM-512 + CatKDF: `configs/4097.conf`
5. P-256 + ML-KEM-512 + CasKDF: `configs/4098.conf`
6. X25519 + ML-KEM-512 + CatKDF: `configs/4353.conf`
7. X25519 + ML-KEM-512 + CasKDF: `configs/4354.conf`

## RSA experiments

8. RSA-2048-OAEP-SHA-256: `tests/zephyr/rsa_oaep_measurement`
9. RSA-OAEP + ML-KEM-512 + CatKDF: `tests/zephyr/rsa_mlkem_catkdf_measurement`
10. RSA-OAEP + ML-KEM-512 + CasKDF: `tests/zephyr/rsa_mlkem_caskdf_measurement`

Only the ten experiments listed above are included in this release. Standard CasKDF is used by Experiments 5, 7, and 10.
