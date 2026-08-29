/* SPDX-License-Identifier: Apache-2.0 */
#include "pqth/zeroization.h"
void pqth_secure_zero(void *memory, size_t length) {
    volatile unsigned char *p = (volatile unsigned char *)memory;
    if (p == 0) return;
    while (length-- != 0U) *p++ = 0U;
}
