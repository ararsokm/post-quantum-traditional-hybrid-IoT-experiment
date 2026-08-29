/* SPDX-License-Identifier: Apache-2.0 */
#include <stddef.h>
#include <stdint.h>

#include <zephyr/random/random.h>

#include "pqth/mlkem512_native_backend.h"

static void clear_bytes(uint8_t *output, size_t output_length)
{
    volatile uint8_t *cursor = output;

    while (output_length != 0U) {
        *cursor = 0U;
        cursor++;
        output_length--;
    }
}

pqth_status pqth_zephyr_mlkem512_entropy(
    void *entropy_context,
    uint8_t *output,
    size_t output_length)
{
    int status;

    (void)entropy_context;

    if (output == NULL && output_length != 0U) {
        return PQTH_STATUS_INVALID_ARGUMENT;
    }

    if (output_length == 0U) {
        return PQTH_STATUS_PASS;
    }

    status = sys_csrand_get(output, output_length);
    if (status != 0) {
        clear_bytes(output, output_length);
        return PQTH_STATUS_PROVIDER_ERROR;
    }

    return PQTH_STATUS_PASS;
}
