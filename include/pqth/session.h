/* SPDX-License-Identifier: Apache-2.0 */
#ifndef PQTH_SESSION_H
#define PQTH_SESSION_H
#include "pqth/suite.h"
typedef struct {
    const pqth_suite *suite;
    pqth_role role;
    pqth_bytes context;
    void *classical_ctx;
    void *kem_ctx;
    void *combiner_ctx;
} pqth_session;
#endif
