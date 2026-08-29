/* SPDX-License-Identifier: Apache-2.0 */
#ifndef PQTH_ALGORITHM_H
#define PQTH_ALGORITHM_H

#include <stdbool.h>
#include <stdint.h>

#include "pqth/classical_backend.h"
#include "pqth/kem_backend.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    PQTH_SECURITY_CATEGORY_TRADITIONAL = 1,
    PQTH_SECURITY_CATEGORY_POST_QUANTUM = 2
} pqth_security_category;

typedef enum {
    PQTH_ALGORITHM_KIND_KEY_AGREEMENT = 1,
    PQTH_ALGORITHM_KIND_KEM = 2
} pqth_algorithm_kind;

typedef struct {
    uint32_t stable_id;
    const char *canonical_name;
    const char *display_name;
    pqth_security_category security_category;
    pqth_algorithm_kind algorithm_kind;
    const char *standard_reference;
    const char *parameter_set;
    const pqth_classical_backend *classical_backend;
    const pqth_kem_backend *kem_backend;
    bool experimental;
} pqth_algorithm;

#ifdef __cplusplus
}
#endif

#endif
