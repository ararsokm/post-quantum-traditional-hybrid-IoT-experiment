# iot-pqth-bm2

Clean research prototype for traditional, post-quantum, and hybrid key-establishment experiments in constrained IoT environments.

## Status

This initialization commit contains repository structure, policy boundaries, provenance, and build placeholders. Cryptographic implementation has not yet been migrated.

The four P-256/X25519 suites are currently **ETSI-PARTIAL**. The two RSAES-OAEP suites are **PROJECT-PROFILE / EXPERIMENTAL / NOT AN ETSI-DEFINED CIPHERSUITE**.

RSA-2048 is not post-quantum secure. RSAES-OAEP is key transport represented by a project-level encapsulation adapter; it is not ECDH and does not authenticate the sender. Renode evidence is not physical-hardware evidence. Build or simulation success does not establish security.

The original repository is migration provenance only and is not a runtime dependency.

## Intended variants

- hybrid_p256_mlkem512_catkdf
- hybrid_p256_mlkem512_caskdf
- hybrid_x25519_mlkem512_catkdf
- hybrid_x25519_mlkem512_caskdf
- hybrid_rsa2048_mlkem512_catkdf
- hybrid_rsa2048_mlkem512_caskdf

## Evidence

Initialization run: `results/evidence/20260721T185734Z_iot-pqth-bm2/`.
