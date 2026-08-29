/* SPDX-License-Identifier: Apache-2.0 */
#include <zephyr/sys/printk.h>
#include "hybrid_runtime.h"
#include "metrics.h"
#ifdef CONFIG_ARCH_POSIX
#include <nsi_main.h>
#endif
int main(void)
{
    int status;
    pqth_metrics_init();
    pqth_metrics_environment();
    status = pqth_hybrid_runtime_run();
#if defined(CONFIG_TEST_RANDOM_GENERATOR)
    printk("HYBRID_ENTROPY_CLASS=TEST_ONLY\n");
#else
    printk("HYBRID_ENTROPY_CLASS=TARGET_CONFIGURED\n");
#endif
    pqth_metrics_stack();
    printk("HYBRID_OVERALL=%s\n", status == 0 ? "PASS" : "FAIL");
#ifdef CONFIG_ARCH_POSIX
    nsi_exit(status == 0 ? 0 : 1);
#endif
    return status == 0 ? 0 : 1;
}
