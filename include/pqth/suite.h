/* SPDX-License-Identifier: Apache-2.0 */
#ifndef PQTH_SUITE_H
#define PQTH_SUITE_H
#include "pqth/classical_backend.h"
#include "pqth/kem_backend.h"
#include "pqth/combiner.h"

typedef enum { PQTH_STANDARDS_ETSI_PARTIAL=1, PQTH_STANDARDS_PROJECT_PROFILE=2 } pqth_standards_class;
typedef struct {
    uint32_t stable_id;
    const char *canonical_name;
    const pqth_classical_backend *classical;
    const pqth_kem_backend *kem;
    const pqth_combiner *combiner;
    pqth_standards_class standards_class;
    bool experimental;
} pqth_suite;

const pqth_suite *pqth_suite_lookup(uint32_t stable_id);
size_t pqth_suite_count(void);
#endif
