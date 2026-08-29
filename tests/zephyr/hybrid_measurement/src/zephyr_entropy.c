/* SPDX-License-Identifier: Apache-2.0 */
#include <stddef.h>
#include <stdint.h>
#include <zephyr/random/random.h>
#include "pqth/status.h"
pqth_status pqth_zephyr_mlkem512_entropy(void *context, uint8_t *output,
                                         size_t output_length)
{
    (void)context;
    if (output == NULL && output_length != 0U) {
        return PQTH_STATUS_INVALID_ARGUMENT;
    }
    return sys_csrand_get(output, output_length) == 0
        ? PQTH_STATUS_PASS : PQTH_STATUS_PROVIDER_ERROR;
}
