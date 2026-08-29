/* SPDX-License-Identifier: Apache-2.0 */
#ifndef PQTH_PROVIDER_CAPABILITY_H
#define PQTH_PROVIDER_CAPABILITY_H
#include "pqth/classical_backend.h"
#include "pqth/kem_backend.h"
#define PQTH_MECHANISM_P256_ECDH "p256-ecdh"
#define PQTH_MECHANISM_X25519 "x25519"
#define PQTH_MECHANISM_MLKEM512 "ml-kem-512"
#define PQTH_MLKEM512_PUBLIC_KEY_BYTES 800U
#define PQTH_MLKEM512_SECRET_KEY_BYTES 1632U
#define PQTH_MLKEM512_CIPHERTEXT_BYTES 768U
#define PQTH_MLKEM512_SHARED_SECRET_BYTES 32U
pqth_status pqth_suite_validate_providers(uint32_t stable_id, const pqth_classical_backend *classical, const pqth_kem_backend *kem);
#endif
