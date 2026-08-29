/* SPDX-License-Identifier: Apache-2.0 */
#include "measurement.h"

#include <stddef.h>
#include <stdint.h>
#include <zephyr/sys/printk.h>

static int failures;

void pqth_measurement_emit(const char *name, int passed)
{
    printk("%s=%s\n", name, passed ? "PASS" : "FAIL");
    if (!passed) {
        failures++;
    }
}

int pqth_measurement_failures(void)
{
    return failures;
}

int pqth_measurement_all_zero(
    const unsigned char *buffer,
    unsigned long length)
{
    unsigned long index;

    for (index = 0UL; index < length; index++) {
        if (buffer[index] != 0U) {
            return 0;
        }
    }

    return 1;
}

void pqth_measurement_clear(void *buffer, unsigned long length)
{
    volatile uint8_t *current = buffer;

    while (length != 0UL) {
        *current = 0U;
        current++;
        length--;
    }
}
