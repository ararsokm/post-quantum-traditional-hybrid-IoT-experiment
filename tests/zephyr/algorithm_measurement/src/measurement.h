/* SPDX-License-Identifier: Apache-2.0 */
#ifndef PQTH_MEASUREMENT_H
#define PQTH_MEASUREMENT_H

int pqth_measure_classical(void);
int pqth_measure_kem(void);
void pqth_measurement_emit(const char *name, int passed);
int pqth_measurement_failures(void);
int pqth_measurement_all_zero(const unsigned char *buffer, unsigned long length);
void pqth_measurement_clear(void *buffer, unsigned long length);

#endif
