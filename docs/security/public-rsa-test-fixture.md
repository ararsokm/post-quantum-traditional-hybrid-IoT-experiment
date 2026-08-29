# Public RSA Test Fixtures

The RSA measurement applications contain an embedded RSA-2048 private-key fixture.

This key is intentionally public and is included only to make the benchmark deterministic and reproducible. It must never be used for production cryptography, authentication, confidentiality, signing, certificate issuance, or key management.

The fixture protects no real data and is not associated with any deployed identity or system.

Applications containing the fixture:

- `tests/zephyr/rsa_oaep_measurement`
- `tests/zephyr/rsa_mlkem_catkdf_measurement`
- `tests/zephyr/rsa_mlkem_caskdf_measurement`
