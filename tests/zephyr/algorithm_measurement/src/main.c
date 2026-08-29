/* SPDX-License-Identifier: Apache-2.0 */
#include "measurement.h"

#include <zephyr/sys/printk.h>
#include "metrics.h"

#ifdef CONFIG_ARCH_POSIX
#include <nsi_main.h>
#endif

int main(void)
{
    pqth_metrics_init();
    pqth_metrics_environment();

    int status;

#if defined(CONFIG_PQTH_MEASURE_P256)
    printk("ALGORITHM_CANONICAL_NAME=p256\n");
    printk("ALGORITHM_DISPLAY_NAME=P-256\n");
    printk("ALGORITHM_SECURITY_CATEGORY=traditional\n");
    printk("ALGORITHM_KIND=key-agreement\n");
    status = pqth_measure_classical();
#elif defined(CONFIG_PQTH_MEASURE_X25519)
    printk("ALGORITHM_CANONICAL_NAME=x25519\n");
    printk("ALGORITHM_DISPLAY_NAME=X25519\n");
    printk("ALGORITHM_SECURITY_CATEGORY=traditional\n");
    printk("ALGORITHM_KIND=key-agreement\n");
    status = pqth_measure_classical();
#elif defined(CONFIG_PQTH_MEASURE_MLKEM512)
    printk("ALGORITHM_CANONICAL_NAME=ml-kem-512\n");
    printk("ALGORITHM_DISPLAY_NAME=ML-KEM-512\n");
    printk("ALGORITHM_SECURITY_CATEGORY=post-quantum\n");
    printk("ALGORITHM_KIND=kem\n");
    status = pqth_measure_kem();
#else
#error "Exactly one measurement algorithm must be selected"
#endif

    int overall_pass =
        status == 0 && pqth_measurement_failures() == 0;

#if defined(CONFIG_TEST_RANDOM_GENERATOR)
    printk("ALGORITHM_ENTROPY_CLASS=TEST_ONLY\n");
#else
    printk("ALGORITHM_ENTROPY_CLASS=TARGET_CONFIGURED\n");
#endif

    pqth_metrics_stack();

    printk(
        "STAGE5NIB_OVERALL=%s\n",
        overall_pass ? "PASS" : "FAIL");

#ifdef CONFIG_ARCH_POSIX
    nsi_exit(overall_pass ? 0 : 1);
#endif

    return overall_pass ? 0 : 1;
}
