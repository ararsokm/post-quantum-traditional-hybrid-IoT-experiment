/* SPDX-License-Identifier: Apache-2.0 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <psa/crypto.h>
#include <zephyr/sys/printk.h>

#include "metrics.h"
#include "rsa2048_private_der.inc"

#define RSA_BITS                 2048U
#define RSA_CIPHERTEXT_BYTES     256U
#define RSA_SEED_BYTES           32U
#define RSA_PUBLIC_BUFFER_BYTES  512U

static const uint8_t oaep_label[] = {
    0x50U, 0x51U, 0x54U, 0x48U,
    0x00U, 0x01U, 0xF0U, 0x01U,
    0x00U, 0x01U
};

static void secure_clear(void *buffer, size_t length)
{
    volatile uint8_t *cursor =
        (volatile uint8_t *)buffer;

    while (length > 0U) {
        *cursor = 0U;
        cursor++;
        length--;
    }
}

int main(void)
{
    psa_key_attributes_t attributes =
        PSA_KEY_ATTRIBUTES_INIT;

    psa_key_id_t private_key = 0;
    psa_key_id_t public_key = 0;
    psa_status_t status;

    pqth_metric_sample key_import_metric;
    pqth_metric_sample public_export_metric;
    pqth_metric_sample public_import_metric;
    pqth_metric_sample seed_generate_metric;
    pqth_metric_sample encrypt_metric;
    pqth_metric_sample decrypt_metric;
    pqth_metric_sample complete_metric;

    uint8_t seed[RSA_SEED_BYTES];
    uint8_t recovered[RSA_SEED_BYTES + 1U];
    uint8_t ciphertext[RSA_CIPHERTEXT_BYTES];
    uint8_t public_key_der[RSA_PUBLIC_BUFFER_BYTES];

    size_t recovered_length = 0U;
    size_t ciphertext_length = 0U;
    size_t public_key_der_length = 0U;

    int result = 1;

    memset(seed, 0, sizeof(seed));
    memset(recovered, 0, sizeof(recovered));
    memset(ciphertext, 0, sizeof(ciphertext));
    memset(public_key_der, 0, sizeof(public_key_der));

    printk("PQTH_START\n");
    printk("PQTH_SCHEMA 3\n");
    printk(
        "PQTH_VARIANT "
        "rsa2048_oaep_sha256_measurement\n"
    );
    printk("PQTH_PROVIDER psa-crypto\n");
    printk("PQTH_RSA_CONSTRUCTION RSAES_OAEP\n");
    printk("PQTH_RSA_KEY_BITS 2048\n");
    printk("PQTH_RSA_HASH SHA_256\n");
    printk(
        "PQTH_RSA_PROVISIONING "
        "PREGENERATED_KEY_IMPORT\n"
    );
    printk(
        "PQTH_RSA_MIGRATION_ROLE "
        "LEGACY_COMPATIBILITY\n"
    );
    printk("PQTH_RSA_QUANTUM_STATUS VULNERABLE\n");

    pqth_metrics_init();
    pqth_metrics_environment();

    pqth_metrics_object(
        "rsa_private_key_pkcs1_der",
        rsa_extension_test_keys_rsa2048_private_der_len
    );

    pqth_metrics_object(
        "rsa_ciphertext",
        RSA_CIPHERTEXT_BYTES
    );

    pqth_metrics_object(
        "transport_seed",
        RSA_SEED_BYTES
    );

    status = psa_crypto_init();

    if (status != PSA_SUCCESS) {
        printk(
            "PQTH_COMPONENT_STATUS "
            "operation=psa_crypto_init result=FAIL\n"
        );
        goto cleanup;
    }

    printk(
        "PQTH_COMPONENT_STATUS "
        "operation=psa_crypto_init result=PASS\n"
    );

    /*
     * The complete window includes cryptographic operations,
     * key-attribute setup, validation, and in-memory handling.
     *
     * Metric UART output is emitted only after this window ends.
     */
    pqth_metrics_begin(
        &complete_metric,
        "rsa_complete"
    );

    psa_set_key_type(
        &attributes,
        PSA_KEY_TYPE_RSA_KEY_PAIR
    );

    psa_set_key_bits(
        &attributes,
        RSA_BITS
    );

    psa_set_key_usage_flags(
        &attributes,
        PSA_KEY_USAGE_DECRYPT |
        PSA_KEY_USAGE_EXPORT
    );

    psa_set_key_algorithm(
        &attributes,
        PSA_ALG_RSA_OAEP(PSA_ALG_SHA_256)
    );

    pqth_metrics_begin(
        &key_import_metric,
        "rsa_key_import"
    );

    status = psa_import_key(
        &attributes,
        rsa_extension_test_keys_rsa2048_private_der,
        rsa_extension_test_keys_rsa2048_private_der_len,
        &private_key
    );

    pqth_metrics_end(&key_import_metric);

    if (status != PSA_SUCCESS) {
        goto cleanup;
    }

    psa_reset_key_attributes(&attributes);

    pqth_metrics_begin(
        &public_export_metric,
        "rsa_public_export"
    );

    status = psa_export_public_key(
        private_key,
        public_key_der,
        sizeof(public_key_der),
        &public_key_der_length
    );

    pqth_metrics_end(&public_export_metric);

    if (status != PSA_SUCCESS) {
        goto cleanup;
    }

    psa_set_key_type(
        &attributes,
        PSA_KEY_TYPE_RSA_PUBLIC_KEY
    );

    psa_set_key_bits(
        &attributes,
        RSA_BITS
    );

    psa_set_key_usage_flags(
        &attributes,
        PSA_KEY_USAGE_ENCRYPT
    );

    psa_set_key_algorithm(
        &attributes,
        PSA_ALG_RSA_OAEP(PSA_ALG_SHA_256)
    );

    pqth_metrics_begin(
        &public_import_metric,
        "rsa_public_import"
    );

    status = psa_import_key(
        &attributes,
        public_key_der,
        public_key_der_length,
        &public_key
    );

    pqth_metrics_end(&public_import_metric);

    if (status != PSA_SUCCESS) {
        goto cleanup;
    }

    psa_reset_key_attributes(&attributes);

    pqth_metrics_begin(
        &seed_generate_metric,
        "rsa_seed_generate"
    );

    status = psa_generate_random(
        seed,
        sizeof(seed)
    );

    pqth_metrics_end(&seed_generate_metric);

    if (status != PSA_SUCCESS) {
        goto cleanup;
    }

    pqth_metrics_begin(
        &encrypt_metric,
        "rsa_oaep_encrypt"
    );

    status = psa_asymmetric_encrypt(
        public_key,
        PSA_ALG_RSA_OAEP(PSA_ALG_SHA_256),
        seed,
        sizeof(seed),
        oaep_label,
        sizeof(oaep_label),
        ciphertext,
        sizeof(ciphertext),
        &ciphertext_length
    );

    pqth_metrics_end(&encrypt_metric);

    if (
        status != PSA_SUCCESS ||
        ciphertext_length !=
            RSA_CIPHERTEXT_BYTES
    ) {
        goto cleanup;
    }

    pqth_metrics_begin(
        &decrypt_metric,
        "rsa_oaep_decrypt"
    );

    status = psa_asymmetric_decrypt(
        private_key,
        PSA_ALG_RSA_OAEP(PSA_ALG_SHA_256),
        ciphertext,
        ciphertext_length,
        oaep_label,
        sizeof(oaep_label),
        recovered,
        sizeof(recovered),
        &recovered_length
    );

    pqth_metrics_end(&decrypt_metric);

    if (
        status != PSA_SUCCESS ||
        recovered_length != sizeof(seed) ||
        memcmp(
            seed,
            recovered,
            sizeof(seed)
        ) != 0
    ) {
        goto cleanup;
    }

    pqth_metrics_end(&complete_metric);

    /*
     * Emit only after all measured windows close.
     */
    pqth_metrics_emit(&key_import_metric);
    pqth_metrics_emit(&public_export_metric);
    pqth_metrics_emit(&public_import_metric);
    pqth_metrics_emit(&seed_generate_metric);
    pqth_metrics_emit(&encrypt_metric);
    pqth_metrics_emit(&decrypt_metric);
    pqth_metrics_emit(&complete_metric);

    pqth_metrics_object(
        "rsa_public_key_exported_der",
        public_key_der_length
    );

    pqth_metrics_object(
        "rsa_ciphertext_observed",
        ciphertext_length
    );

    pqth_metrics_stack();

    result = 0;
    printk("PQTH_PASS\n");

cleanup:
    psa_reset_key_attributes(&attributes);

    if (public_key != 0) {
        (void)psa_destroy_key(public_key);
    }

    if (private_key != 0) {
        (void)psa_destroy_key(private_key);
    }

    secure_clear(seed, sizeof(seed));
    secure_clear(recovered, sizeof(recovered));
    secure_clear(ciphertext, sizeof(ciphertext));
    secure_clear(
        public_key_der,
        sizeof(public_key_der)
    );

    if (result != 0) {
        printk("PQTH_FAIL\n");
    }

    printk("PQTH_END\n");

    return result;
}
