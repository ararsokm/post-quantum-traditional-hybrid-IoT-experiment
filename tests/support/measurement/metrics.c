/* SPDX-License-Identifier: Apache-2.0 */

#include "metrics.h"

#include <inttypes.h>
#include <string.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <zephyr/sys_clock.h>
#include <zephyr/timing/timing.h>

#define TIMING_OVERHEAD_SAMPLES 101U

static bool timing_ready;
static bool timing_overhead_ready;
static uint64_t timing_frequency_hz;
static uint64_t timing_selftest_cycles;
static uint64_t timing_selftest_ns;
static uint64_t timing_read_overhead_cycles;
static uint64_t timing_overhead_samples[
    TIMING_OVERHEAD_SAMPLES
];

static void token(const char *text)
{
    while (*text) {
        char character = *text++;

        if (character >= 'a' && character <= 'z') {
            character = (char)(
                character - 'a' + 'A'
            );
        }

        if (
            (character >= 'A' && character <= 'Z')
            || (character >= '0' && character <= '9')
        ) {
            printk("%c", character);
        } else {
            printk("_");
        }
    }
}

static uint64_t timing_measure_read_overhead(void)
{
    uint32_t index;

    for (
        index = 0U;
        index < TIMING_OVERHEAD_SAMPLES;
        ++index
    ) {
        timing_t start;
        timing_t end;

        start = timing_counter_get();
        end = timing_counter_get();

        timing_overhead_samples[index] =
            timing_cycles_get(
                &start,
                &end
            );
    }

    for (
        index = 1U;
        index < TIMING_OVERHEAD_SAMPLES;
        ++index
    ) {
        uint64_t value =
            timing_overhead_samples[index];

        uint32_t position = index;

        while (
            position > 0U
            && timing_overhead_samples[
                position - 1U
            ] > value
        ) {
            timing_overhead_samples[position] =
                timing_overhead_samples[
                    position - 1U
                ];

            --position;
        }

        timing_overhead_samples[position] =
            value;
    }

    return timing_overhead_samples[
        TIMING_OVERHEAD_SAMPLES / 2U
    ];
}

static bool timing_selftest(void)
{
    timing_t start;
    timing_t end;

    start = timing_counter_get();

    k_busy_wait(1000);

    end = timing_counter_get();

    timing_selftest_cycles = timing_cycles_get(
        &start,
        &end
    );

    timing_selftest_ns = timing_cycles_to_ns(
        timing_selftest_cycles
    );

    return (
        timing_selftest_cycles > 0U
        && timing_selftest_ns > 0U
    );
}

void pqth_metrics_init(void)
{
    timing_init();
    timing_start();

    timing_frequency_hz = timing_freq_get();
    timing_ready = timing_selftest();

    if (timing_ready) {
        timing_read_overhead_cycles =
            timing_measure_read_overhead();

        /*
         * Calibration is complete even when Renode reports
         * zero observable advancement across an immediate
         * counter-read pair.
         */
        timing_overhead_ready = true;
    }

    printk(
        "METRICS_SCHEMA_VERSION=3\n"
    );

    printk(
        "METRICS_SYSTEM_CLOCK_FREQUENCY_HZ=%"
        PRIu32 "\n",
        sys_clock_hw_cycles_per_sec()
    );

    printk(
        "METRICS_TIMING_SOURCE=zephyr-timing\n"
    );

    printk(
        "METRICS_TIMING_BACKEND=cortex-m-dwt\n"
    );

    printk(
        "METRICS_TIMING_EVIDENCE_CLASS=MODEL_DEPENDENT\n"
    );

    printk(
        "METRICS_TIMING_PHYSICAL_STATUS=NOT_RUN\n"
    );

    printk(
        "METRICS_TIMING_COUNTER_FREQUENCY_HZ=%"
        PRIu64 "\n",
        timing_frequency_hz
    );

    printk(
        "METRICS_TIMING_COUNTER_SELFTEST_CYCLES=%"
        PRIu64 "\n",
        timing_selftest_cycles
    );

    printk(
        "METRICS_TIMING_COUNTER_SELFTEST_NS=%"
        PRIu64 "\n",
        timing_selftest_ns
    );

    printk(
        "METRICS_TIMING_COUNTER_STATUS=%s\n",
        timing_ready ? "PASS" : "BLOCKED"
    );

    printk(
        "METRICS_TIMING_READ_OVERHEAD_SAMPLES=%u\n",
        TIMING_OVERHEAD_SAMPLES
    );

    printk(
        "METRICS_TIMING_READ_OVERHEAD_CYCLES=%"
        PRIu64 "\n",
        timing_read_overhead_cycles
    );

    printk(
        "METRICS_TIMING_READ_OVERHEAD_STATUS=%s\n",
        timing_overhead_ready
            ? "PASS"
            : "BLOCKED"
    );

    printk(
        "METRICS_TIMING_READ_OVERHEAD_CLASS=%s\n",
        !timing_overhead_ready
            ? "UNAVAILABLE"
            : (
                timing_read_overhead_cycles == 0U
                    ? "MODEL_ZERO"
                    : "MEASURED_NONZERO"
            )
    );

    printk(
        "METRICS_TIMING_CORRECTION_APPLIED=%s\n",
        (
            timing_overhead_ready
            && timing_read_overhead_cycles > 0U
        )
            ? "YES"
            : "NO"
    );
}

void pqth_metrics_begin(
    pqth_metric_sample *sample,
    const char *operation
)
{
    if (sample == NULL || operation == NULL) {
        return;
    }

    memset(sample, 0, sizeof(*sample));
    sample->operation = operation;

    if (!timing_ready) {
        return;
    }

    sample->start = timing_counter_get();
}

void pqth_metrics_end(
    pqth_metric_sample *sample
)
{
    if (
        sample == NULL
        || sample->operation == NULL
        || !timing_ready
    ) {
        return;
    }

    sample->end = timing_counter_get();

    sample->cycles_raw = timing_cycles_get(
        &sample->start,
        &sample->end
    );

    if (
        timing_overhead_ready
        && sample->cycles_raw
            > timing_read_overhead_cycles
    ) {
        sample->cycles = (
            sample->cycles_raw
            - timing_read_overhead_cycles
        );
    } else {
        sample->cycles = 0U;
    }

    sample->ns = timing_cycles_to_ns(
        sample->cycles
    );

    sample->timing_valid = (
        timing_ready
        && timing_overhead_ready
        && sample->cycles_raw
            > timing_read_overhead_cycles
        && sample->cycles > 0U
        && sample->ns > 0U
    );
}

void pqth_metrics_emit(
    const pqth_metric_sample *sample
)
{
    if (
        sample == NULL
        || sample->operation == NULL
    ) {
        return;
    }

    printk("METRIC_");
    token(sample->operation);
    printk(
        "_CYCLES_RAW=%" PRIu64 "\n",
        sample->cycles_raw
    );

    printk("METRIC_");
    token(sample->operation);
    printk(
        "_CYCLES=%" PRIu64 "\n",
        sample->cycles
    );

    printk("METRIC_");
    token(sample->operation);
    printk(
        "_NS=%" PRIu64 "\n",
        sample->ns
    );

    printk("METRIC_");
    token(sample->operation);
    printk(
        "_TIMING_STATUS=%s\n",
        sample->timing_valid
            ? "PASS"
            : "BLOCKED"
    );
}

void pqth_metrics_object(
    const char *name,
    size_t bytes
)
{
    if (name == NULL) {
        return;
    }

    printk("METRIC_OBJECT_");
    token(name);
    printk("_BYTES=%zu\n", bytes);
}

void pqth_metrics_environment(void)
{
    printk(
        "METRIC_HEAP_CONFIGURED_BYTES=%d\n",
        CONFIG_HEAP_MEM_POOL_SIZE
    );

    printk(
        "METRIC_ENTROPY_CLASS=%s\n",
        IS_ENABLED(CONFIG_TEST_RANDOM_GENERATOR)
            ? "TEST_ONLY"
            : "TARGET_CONFIGURED"
    );
}

void pqth_metrics_stack(void)
{
#if defined(CONFIG_THREAD_STACK_INFO)
    size_t unused = 0U;
    size_t configured = CONFIG_MAIN_STACK_SIZE;
    int result = k_thread_stack_space_get(
        k_current_get(),
        &unused
    );

    if (result == 0) {
        printk(
            "METRIC_STACK_CONFIGURED_BYTES=%zu\n",
            configured
        );

        printk(
            "METRIC_STACK_UNUSED_BYTES=%zu\n",
            unused
        );

        printk(
            "METRIC_STACK_HIGH_WATER_BYTES=%zu\n",
            configured >= unused
                ? configured - unused
                : 0U
        );

        printk(
            "METRIC_STACK_WATERMARK_STATUS=PASS\n"
        );
    } else {
        printk(
            "METRIC_STACK_WATERMARK_STATUS=UNAVAILABLE\n"
        );
    }
#else
    printk(
        "METRIC_STACK_WATERMARK_STATUS=NOT_ENABLED\n"
    );
#endif
}
