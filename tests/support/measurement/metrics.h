/* SPDX-License-Identifier: Apache-2.0 */
#ifndef PQTH_MEASUREMENT_METRICS_H
#define PQTH_MEASUREMENT_METRICS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <zephyr/timing/types.h>

typedef struct {
    const char *operation;
    timing_t start;
    timing_t end;
    uint64_t cycles_raw;
    uint64_t cycles;
    uint64_t ns;
    bool timing_valid;
} pqth_metric_sample;

void pqth_metrics_init(void);
void pqth_metrics_begin(
    pqth_metric_sample *sample,
    const char *operation
);
void pqth_metrics_end(
    pqth_metric_sample *sample
);
void pqth_metrics_emit(
    const pqth_metric_sample *sample
);
void pqth_metrics_object(
    const char *name,
    size_t bytes
);
void pqth_metrics_environment(void);
void pqth_metrics_stack(void);

#endif
