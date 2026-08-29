# Public RSA Benchmark Fixture

The RSA measurement applications include identical copies of a fixed RSA-2048
private-key fixture:

- `tests/zephyr/rsa_oaep_measurement/src/rsa2048_private_der.inc`
- `tests/zephyr/rsa_mlkem_catkdf_measurement/src/rsa2048_private_der.inc`
- `tests/zephyr/rsa_mlkem_caskdf_measurement/src/rsa2048_private_der.inc`

The SHA-256 digest of each copy is:

`0298e4c1203b1910963973e40db99d90e17da5d219932a3bd12d453f8c890d0b`

This fixture is intentionally public and is included for deterministic,
reproducible benchmarking. It must not be used to protect operational, private,
or confidential data.
