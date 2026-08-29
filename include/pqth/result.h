/* SPDX-License-Identifier: Apache-2.0 */
#ifndef PQTH_RESULT_H
#define PQTH_RESULT_H
#include "pqth/status.h"
#include <stddef.h>
#include <stdint.h>
typedef struct {
    pqth_status status;
    const char *mechanism_id;
    const char *provider_id;
    size_t public_length;
    size_t encapsulation_length;
    size_t component_secret_length;
    size_t final_key_length;
    uint8_t final_fingerprint[32];
    bool fingerprint_present;
    int32_t provider_status;
} pqth_result;
#endif
