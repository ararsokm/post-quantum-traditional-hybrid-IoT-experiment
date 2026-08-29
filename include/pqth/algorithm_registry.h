/* SPDX-License-Identifier: Apache-2.0 */
#ifndef PQTH_ALGORITHM_REGISTRY_H
#define PQTH_ALGORITHM_REGISTRY_H

#include <stddef.h>
#include <stdint.h>

#include "pqth/algorithm.h"
#include "pqth/status.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Project-local catalog identifiers. These values are not wire identifiers. */
#define PQTH_ALGORITHM_ID_P256        0x00010001U
#define PQTH_ALGORITHM_ID_X25519      0x00010002U
#define PQTH_ALGORITHM_ID_MLKEM512    0x00020001U

#define PQTH_ALGORITHM_NAME_P256      "p256"
#define PQTH_ALGORITHM_NAME_X25519    "x25519"
#define PQTH_ALGORITHM_NAME_MLKEM512  "ml-kem-512"

size_t pqth_algorithm_count(void);

const pqth_algorithm *pqth_algorithm_at(
    size_t index);

const pqth_algorithm *pqth_algorithm_lookup(
    uint32_t stable_id);

const pqth_algorithm *pqth_algorithm_lookup_name(
    const char *canonical_name);

pqth_status pqth_algorithm_validate_provider(
    const pqth_algorithm *algorithm);

#ifdef __cplusplus
}
#endif

#endif
