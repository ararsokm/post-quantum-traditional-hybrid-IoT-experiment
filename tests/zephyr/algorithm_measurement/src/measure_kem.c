/* SPDX-License-Identifier: Apache-2.0 */
#include "measurement.h"
#include "metrics.h"

#include <stdint.h>
#include <string.h>
#include <zephyr/sys/printk.h>

#include "pqth/algorithm_registry.h"
#include "pqth/mlkem512_native_backend.h"
#include "pqth/provider_operation.h"

pqth_status pqth_zephyr_mlkem512_entropy(
    void *context,
    uint8_t *output,
    size_t output_length);

int pqth_measure_kem(void)
{
    const pqth_algorithm *algorithm;
    const pqth_kem_backend *backend;
    pqth_mlkem512_native_context context;
    pqth_result result;
    uint8_t public_key[800];
    uint8_t secret_key[1632];
    uint8_t ciphertext[768];
    uint8_t initiator_secret[32];
    uint8_t responder_secret[32];
    pqth_mut_bytes public_output = {
        public_key, sizeof(public_key), 0U
    };
    pqth_mut_bytes secret_key_output = {
        secret_key, sizeof(secret_key), 0U
    };
    pqth_mut_bytes ciphertext_output = {
        ciphertext, sizeof(ciphertext), 0U
    };
    pqth_mut_bytes initiator_output = {
        initiator_secret, sizeof(initiator_secret), 0U
    };
    pqth_mut_bytes responder_output = {
        responder_secret, sizeof(responder_secret), 0U
    };
    pqth_bytes public_input;
    pqth_bytes secret_key_input;
    pqth_bytes ciphertext_input;
    pqth_status status;
    pqth_metric_sample metric_sample;

    algorithm = pqth_algorithm_lookup(
        PQTH_ALGORITHM_ID_MLKEM512);
    pqth_measurement_emit(
        "ALGORITHM_REGISTRY",
        algorithm != NULL &&
        strcmp(algorithm->display_name, "ML-KEM-512") == 0);

    if (algorithm == NULL) {
        return -1;
    }

    pqth_measurement_emit(
        "ALGORITHM_PROVIDER_VALIDATION",
        pqth_algorithm_validate_provider(algorithm) ==
            PQTH_STATUS_PASS);

    backend = algorithm->kem_backend;
    pqth_measurement_emit(
        "ALGORITHM_PROVIDER_PROVENANCE",
        backend != NULL &&
        strcmp(
            backend->provider_id,
            "pqcp-mlkem-native-mlkem512") == 0);

    if (backend == NULL) {
        return -1;
    }

    pqth_mlkem512_native_context_init(
        &context,
        pqth_zephyr_mlkem512_entropy,
        NULL);

    pqth_metrics_begin(&metric_sample, "keygen");
    status = pqth_kem_keypair_call(
        backend,
        &context,
        &public_output,
        &secret_key_output,
        &result);
    pqth_metrics_end(&metric_sample);
    pqth_metrics_emit(&metric_sample);
    pqth_measurement_emit(
        "ALGORITHM_KEYPAIR",
        status == PQTH_STATUS_PASS &&
        public_output.length == 800U &&
        secret_key_output.length == 1632U);
    if (status == PQTH_STATUS_PASS) {
        pqth_metrics_object("public_key", public_output.length);
        pqth_metrics_object(
            "secret_key",
            secret_key_output.length);
        pqth_measurement_emit(
            "ALGORITHM_SIZE_KEYPAIR",
            result.public_length == public_output.length &&
            public_output.length == backend->public_key_length &&
            secret_key_output.length ==
                backend->secret_key_length);
    }

    public_input.data = public_key;
    public_input.length = public_output.length;

    pqth_metrics_begin(&metric_sample, "encap");
    status = pqth_kem_encapsulate_call(
        backend,
        &context,
        public_input,
        &ciphertext_output,
        &initiator_output,
        &result);
    pqth_metrics_end(&metric_sample);
    pqth_metrics_emit(&metric_sample);
    pqth_measurement_emit(
        "ALGORITHM_ENCAPSULATE",
        status == PQTH_STATUS_PASS &&
        ciphertext_output.length == 768U &&
        initiator_output.length == 32U);
    if (status == PQTH_STATUS_PASS) {
        pqth_metrics_object(
            "ciphertext",
            ciphertext_output.length);
        pqth_metrics_object(
            "shared_secret",
            initiator_output.length);
        pqth_measurement_emit(
            "ALGORITHM_SIZE_CIPHERTEXT",
            result.encapsulation_length ==
                ciphertext_output.length &&
            ciphertext_output.length ==
                backend->ciphertext_length);
        pqth_measurement_emit(
            "ALGORITHM_SIZE_SHARED_SECRET",
            result.component_secret_length ==
                initiator_output.length &&
            initiator_output.length ==
                backend->shared_secret_length);
        printk(
            "ALGORITHM_RAW_OBJECT_FULL_BYTES=%u\n",
            (unsigned int)(
                public_output.length +
                ciphertext_output.length));
        printk(
            "ALGORITHM_RAW_OBJECT_SESSION_BYTES=%u\n",
            (unsigned int)ciphertext_output.length);
        printk(
            "ALGORITHM_RAW_OBJECT_RECIPIENT_BYTES=%u\n",
            (unsigned int)public_output.length);
        printk(
            "ALGORITHM_RAW_OBJECT_RESPONSE_BYTES=%u\n",
            (unsigned int)ciphertext_output.length);
    }

    secret_key_input.data = secret_key;
    secret_key_input.length = secret_key_output.length;
    ciphertext_input.data = ciphertext;
    ciphertext_input.length = ciphertext_output.length;

    pqth_metrics_begin(&metric_sample, "decap");
    status = pqth_kem_decapsulate_call(
        backend,
        &context,
        secret_key_input,
        ciphertext_input,
        &responder_output,
        &result);
    pqth_metrics_end(&metric_sample);
    pqth_metrics_emit(&metric_sample);
    pqth_measurement_emit(
        "ALGORITHM_DECAPSULATE",
        status == PQTH_STATUS_PASS &&
        responder_output.length == 32U);

    pqth_measurement_emit(
        "ALGORITHM_SECRET_EQUAL",
        initiator_output.length == responder_output.length &&
        initiator_output.length == 32U &&
        memcmp(
            initiator_secret,
            responder_secret,
            32U) == 0);

    pqth_mlkem512_native_context_clear(&context);
    pqth_measurement_clear(secret_key, sizeof(secret_key));
    pqth_measurement_clear(
        initiator_secret,
        sizeof(initiator_secret));
    pqth_measurement_clear(
        responder_secret,
        sizeof(responder_secret));

    pqth_measurement_emit(
        "ALGORITHM_CONTEXT_CLEARING",
        pqth_measurement_all_zero(
            (const unsigned char *)&context,
            sizeof(context)));
    pqth_measurement_emit(
        "ALGORITHM_SECRET_CLEARING",
        pqth_measurement_all_zero(
            secret_key,
            sizeof(secret_key)) &&
        pqth_measurement_all_zero(
            initiator_secret,
            sizeof(initiator_secret)) &&
        pqth_measurement_all_zero(
            responder_secret,
            sizeof(responder_secret)));

    return pqth_measurement_failures() == 0 ? 0 : -1;
}
