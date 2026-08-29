/* SPDX-License-Identifier: Apache-2.0 */
#ifndef PQTH_TYPES_H
#define PQTH_TYPES_H
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

typedef struct { uint8_t *data; size_t capacity; size_t length; } pqth_mut_bytes;
typedef struct { const uint8_t *data; size_t length; } pqth_bytes;

typedef enum {
    PQTH_CLASSICAL_AGREEMENT_BACKED = 1,
    PQTH_CLASSICAL_TRANSPORT_BACKED = 2
} pqth_classical_mechanism_type;

typedef enum { PQTH_ROLE_INITIATOR = 1, PQTH_ROLE_RESPONDER = 2 } pqth_role;
#endif
