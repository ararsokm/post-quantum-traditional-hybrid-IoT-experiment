/* SPDX-License-Identifier: Apache-2.0 */
#include "measurement.h"
#include "metrics.h"

#include <psa/crypto.h>
#include <stdint.h>
#include <string.h>
#include <zephyr/sys/printk.h>

#include "pqth/algorithm_registry.h"
#include "pqth/provider_operation.h"

#if defined(CONFIG_PQTH_MEASURE_P256)
#define SELECTED_ID PQTH_ALGORITHM_ID_P256
#define SELECTED_NAME "P-256"
#define EXPECTED_PROVIDER "psa-p256"
#define PUBLIC_LENGTH 65U
#elif defined(CONFIG_PQTH_MEASURE_X25519)
#define SELECTED_ID PQTH_ALGORITHM_ID_X25519
#define SELECTED_NAME "X25519"
#define EXPECTED_PROVIDER "psa-x25519"
#define PUBLIC_LENGTH 32U
#else
#error "Classical measurement requires P-256 or X25519"
#endif

int pqth_measure_classical(void)
{
    const pqth_algorithm *algorithm;
    const pqth_classical_backend *backend;
    pqth_result result;
    uint32_t recipient = 0U;
    uint8_t public_key[65];
    uint8_t encapsulation[65];
    uint8_t initiator_secret[32];
    uint8_t responder_secret[32];
    pqth_mut_bytes public_output = {
        public_key, sizeof(public_key), 0U
    };
    pqth_mut_bytes encapsulation_output = {
        encapsulation, sizeof(encapsulation), 0U
    };
    pqth_mut_bytes initiator_output = {
        initiator_secret, sizeof(initiator_secret), 0U
    };
    pqth_mut_bytes responder_output = {
        responder_secret, sizeof(responder_secret), 0U
    };
    pqth_bytes empty = {NULL, 0U};
    pqth_bytes peer;
    pqth_status status;
    pqth_metric_sample metric_sample;
    int destroy_ok = 0;

    pqth_measurement_emit(
        "ALGORITHM_PSA_INIT",
        psa_crypto_init() == PSA_SUCCESS);

    algorithm = pqth_algorithm_lookup(SELECTED_ID);
    pqth_measurement_emit(
        "ALGORITHM_REGISTRY",
        algorithm != NULL &&
        strcmp(algorithm->display_name, SELECTED_NAME) == 0);

    if (algorithm == NULL) {
        return -1;
    }

    pqth_measurement_emit(
        "ALGORITHM_PROVIDER_VALIDATION",
        pqth_algorithm_validate_provider(algorithm) ==
            PQTH_STATUS_PASS);

    backend = algorithm->classical_backend;
    pqth_measurement_emit(
        "ALGORITHM_PROVIDER_PROVENANCE",
        backend != NULL &&
        strcmp(backend->provider_id, EXPECTED_PROVIDER) == 0);

    if (backend == NULL) {
        return -1;
    }

    pqth_metrics_begin(&metric_sample, "keygen");
    status = pqth_classical_keypair_call(
        backend, NULL, &recipient, &result);
    pqth_metrics_end(&metric_sample);
    pqth_metrics_emit(&metric_sample);
    pqth_measurement_emit(
        "ALGORITHM_KEYPAIR",
        status == PQTH_STATUS_PASS && recipient != 0U);

    pqth_metrics_begin(&metric_sample, "public_export");
    status = pqth_classical_public_export_call(
        backend, NULL, recipient, &public_output, &result);
    pqth_metrics_end(&metric_sample);
    pqth_metrics_emit(&metric_sample);
    pqth_measurement_emit(
        "ALGORITHM_PUBLIC_EXPORT",
        status == PQTH_STATUS_PASS &&
        public_output.length == PUBLIC_LENGTH);
    if (status == PQTH_STATUS_PASS) {
        pqth_metrics_object("public_key", public_output.length);
        pqth_measurement_emit(
            "ALGORITHM_SIZE_PUBLIC_KEY",
            result.public_length == public_output.length &&
            public_output.length == backend->encapsulation_length);
    }

    peer.data = public_key;
    peer.length = public_output.length;

    pqth_metrics_begin(&metric_sample, "public_validate");
    status = pqth_classical_public_validate_call(
        backend, NULL, peer, &result);
    pqth_metrics_end(&metric_sample);
    pqth_metrics_emit(&metric_sample);
    pqth_measurement_emit(
        "ALGORITHM_PUBLIC_VALIDATE",
        status == PQTH_STATUS_PASS);

    pqth_metrics_begin(&metric_sample, "encap");
    status = pqth_classical_encapsulate_call(
        backend,
        NULL,
        peer,
        empty,
        &encapsulation_output,
        &initiator_output,
        &result);
    pqth_metrics_end(&metric_sample);
    pqth_metrics_emit(&metric_sample);
    pqth_measurement_emit(
        "ALGORITHM_ENCAPSULATE",
        status == PQTH_STATUS_PASS &&
        encapsulation_output.length == PUBLIC_LENGTH &&
        initiator_output.length == 32U);
    if (status == PQTH_STATUS_PASS) {
        pqth_metrics_object(
            "encapsulation",
            encapsulation_output.length);
        pqth_metrics_object(
            "shared_secret",
            initiator_output.length);
        pqth_measurement_emit(
            "ALGORITHM_SIZE_ENCAPSULATION",
            result.encapsulation_length ==
                encapsulation_output.length &&
            encapsulation_output.length ==
                backend->encapsulation_length);
        pqth_measurement_emit(
            "ALGORITHM_SIZE_SHARED_SECRET",
            result.component_secret_length ==
                initiator_output.length &&
            initiator_output.length == backend->secret_length);
        printk(
            "ALGORITHM_RAW_OBJECT_FULL_BYTES=%u\n",
            (unsigned int)(
                public_output.length +
                encapsulation_output.length));
        printk(
            "ALGORITHM_RAW_OBJECT_SESSION_BYTES=%u\n",
            (unsigned int)encapsulation_output.length);
        printk(
            "ALGORITHM_RAW_OBJECT_RECIPIENT_BYTES=%u\n",
            (unsigned int)public_output.length);
        printk(
            "ALGORITHM_RAW_OBJECT_RESPONSE_BYTES=%u\n",
            (unsigned int)encapsulation_output.length);
    }

    peer.data = encapsulation;
    peer.length = encapsulation_output.length;

    pqth_metrics_begin(&metric_sample, "decap");
    status = pqth_classical_decapsulate_call(
        backend,
        NULL,
        recipient,
        empty,
        peer,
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

    if (recipient != 0U) {
        destroy_ok = pqth_classical_key_destroy_call(
            backend,
            NULL,
            recipient,
            &result) == PQTH_STATUS_PASS;
    }

    pqth_measurement_emit(
        "ALGORITHM_KEY_DESTROY",
        destroy_ok);

    pqth_measurement_clear(public_key, sizeof(public_key));
    pqth_measurement_clear(encapsulation, sizeof(encapsulation));
    pqth_measurement_clear(
        initiator_secret,
        sizeof(initiator_secret));
    pqth_measurement_clear(
        responder_secret,
        sizeof(responder_secret));

    pqth_measurement_emit(
        "ALGORITHM_SECRET_CLEARING",
        pqth_measurement_all_zero(
            initiator_secret,
            sizeof(initiator_secret)) &&
        pqth_measurement_all_zero(
            responder_secret,
            sizeof(responder_secret)));

    return pqth_measurement_failures() == 0 ? 0 : -1;
}
