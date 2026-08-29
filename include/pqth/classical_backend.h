/* SPDX-License-Identifier: Apache-2.0 */
#ifndef PQTH_CLASSICAL_BACKEND_H
#define PQTH_CLASSICAL_BACKEND_H
#include "pqth/status.h"
#include "pqth/types.h"

typedef struct pqth_classical_backend {
    const char *mechanism_id;
    const char *provider_id;
    pqth_classical_mechanism_type mechanism_type;
    size_t secret_length;
    size_t encapsulation_length;
    pqth_status (*keypair_generate)(void *ctx, uint32_t *key_handle);
    pqth_status (*public_export)(void *ctx, uint32_t key_handle, pqth_mut_bytes *public_key);
    pqth_status (*public_validate)(void *ctx, pqth_bytes public_key);
    pqth_status (*encapsulate)(void *ctx, pqth_bytes recipient_public, pqth_bytes domain_label,
                               pqth_mut_bytes *encapsulation, pqth_mut_bytes *secret);
    pqth_status (*decapsulate)(void *ctx, uint32_t recipient_key_handle, pqth_bytes domain_label,
                               pqth_bytes encapsulation, pqth_mut_bytes *secret);
    pqth_status (*key_destroy)(void *ctx, uint32_t key_handle);
} pqth_classical_backend;
#endif
