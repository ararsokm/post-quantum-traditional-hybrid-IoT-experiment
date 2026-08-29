/* SPDX-License-Identifier: Apache-2.0 */
#ifndef PQTH_POLICY_H
#define PQTH_POLICY_H
#include "pqth/suite.h"
typedef struct {
    bool permit_experimental;
    pqth_standards_class minimum_standards;
    size_t flash_limit;
    size_t ram_limit;
    size_t stack_limit;
    uint64_t latency_limit_us;
} pqth_policy;
pqth_status pqth_policy_allow(const pqth_policy *policy, const pqth_suite *suite, const char **reason);
#endif
