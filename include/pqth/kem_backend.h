/* SPDX-License-Identifier: Apache-2.0 */
#ifndef PQTH_KEM_BACKEND_H
#define PQTH_KEM_BACKEND_H
#include "pqth/status.h"
#include "pqth/types.h"

typedef struct pqth_kem_backend {
    const char *mechanism_id;
    const char *provider_id;
    size_t public_key_length, secret_key_length, ciphertext_length, shared_secret_length;
    pqth_status (*keypair_generate)(void *ctx, pqth_mut_bytes *public_key, pqth_mut_bytes *secret_key);
    pqth_status (*encapsulate)(void *ctx, pqth_bytes public_key, pqth_mut_bytes *ciphertext, pqth_mut_bytes *secret);
    pqth_status (*decapsulate)(void *ctx, pqth_bytes secret_key, pqth_bytes ciphertext, pqth_mut_bytes *secret);
} pqth_kem_backend;
#endif
