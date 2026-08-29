/* SPDX-License-Identifier: Apache-2.0 */
#ifndef PQTH_MLKEM512_NATIVE_BACKEND_H
#define PQTH_MLKEM512_NATIVE_BACKEND_H

#include <stddef.h>
#include <stdint.h>

#include "pqth/kem_backend.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef pqth_status (*pqth_mlkem512_entropy_fn)(
    void *entropy_context,
    uint8_t *output,
    size_t output_length);

typedef struct pqth_mlkem512_native_context {
    pqth_mlkem512_entropy_fn entropy;
    void *entropy_context;
} pqth_mlkem512_native_context;

extern const pqth_kem_backend pqth_mlkem512_native_backend_descriptor;

void pqth_mlkem512_native_context_init(
    pqth_mlkem512_native_context *context,
    pqth_mlkem512_entropy_fn entropy,
    void *entropy_context);

void pqth_mlkem512_native_context_clear(
    pqth_mlkem512_native_context *context);

#ifdef __cplusplus
}
#endif

#endif
