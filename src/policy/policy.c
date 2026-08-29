/* SPDX-License-Identifier: Apache-2.0 */
#include "pqth/policy.h"
pqth_status pqth_policy_allow(const pqth_policy *policy, const pqth_suite *suite, const char **reason) {
    if (reason != 0) *reason = "invalid input";
    if (policy == 0 || suite == 0) return PQTH_STATUS_INVALID_ARGUMENT;
    if (suite->experimental && !policy->permit_experimental) {
        if (reason != 0) *reason = "experimental suite requires explicit opt-in";
        return PQTH_STATUS_BLOCKED;
    }
    if (suite->standards_class < policy->minimum_standards) {
        if (reason != 0) *reason = "standards classification below policy minimum";
        return PQTH_STATUS_BLOCKED;
    }
    if (reason != 0) *reason = "allowed";
    return PQTH_STATUS_PASS;
}
