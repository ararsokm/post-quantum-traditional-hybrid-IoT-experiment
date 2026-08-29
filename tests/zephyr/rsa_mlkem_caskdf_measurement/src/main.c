/* SPDX-License-Identifier: Apache-2.0 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <psa/crypto.h>
#include <zephyr/sys/printk.h>

#include "metrics.h"
#include "pqth/combiner.h"
#include "pqth/kem_backend.h"
#include "pqth/mlkem512_native_backend.h"
#include "pqth/psa_crypto_backend.h"
#include "pqth/provider_capability.h"

#include "rsa2048_private_der.inc"

#define RSA_BITS                    2048U
#define RSA_SECRET_BYTES            32U
#define RSA_CIPHERTEXT_BYTES        256U
#define RSA_PUBLIC_BUFFER_BYTES     512U

#define MLKEM_PUBLIC_BYTES          800U
#define MLKEM_SECRET_KEY_BYTES      1632U
#define MLKEM_CIPHERTEXT_BYTES      768U
#define MLKEM_SECRET_BYTES          32U

pqth_status pqth_zephyr_mlkem512_entropy(
    void *context,
    uint8_t *output,
    size_t output_length
);

static const uint8_t oaep_label[] = {
    0x50U, 0x51U, 0x54U, 0x48U,
    0x2DU, 0x52U, 0x53U, 0x41U
};

static const uint8_t caskdf_label1[32] = {
    0x52U, 0x53U, 0x41U, 0x32U,
    0x30U, 0x34U, 0x38U, 0x2DU,
    0x4FU, 0x41U, 0x45U, 0x50U,
    0x2DU, 0x43U, 0x41U, 0x53U,
    0x4BU, 0x44U, 0x46U, 0x2DU,
    0x52U, 0x4FU, 0x55U, 0x4EU,
    0x44U, 0x2DU, 0x30U, 0x31U
};

static const uint8_t caskdf_label2[32] = {
    0x4DU, 0x4CU, 0x4BU, 0x45U,
    0x4DU, 0x35U, 0x31U, 0x32U,
    0x2DU, 0x43U, 0x41U, 0x53U,
    0x4BU, 0x44U, 0x46U, 0x2DU,
    0x52U, 0x4FU, 0x55U, 0x4EU,
    0x44U, 0x2DU, 0x30U, 0x32U,
    0x2DU, 0x42U, 0x4DU, 0x32U
};

static const uint8_t caskdf_info1[] =
    "RSA2048-OAEP-MLKEM512-CASKDF-R1";

static const uint8_t caskdf_info2[] =
    "RSA2048-OAEP-MLKEM512-CASKDF-R2";

static void secure_clear(void *buffer, size_t length)
{
    volatile uint8_t *cursor =
        (volatile uint8_t *)buffer;

    while (length > 0U) {
        *cursor++ = 0U;
        length--;
    }
}

int main(void)
{
    psa_key_attributes_t attributes =
        PSA_KEY_ATTRIBUTES_INIT;

    psa_key_id_t rsa_private_key = 0;
    psa_key_id_t rsa_public_key = 0;
    psa_status_t psa_status;

    const pqth_kem_backend *kem =
        &pqth_mlkem512_native_backend_descriptor;

    const struct pqth_crypto_backend *crypto = NULL;

    pqth_mlkem512_native_context mlkem_context = {0};

    pqth_metric_sample rsa_key_import_metric;
    pqth_metric_sample rsa_public_export_metric;
    pqth_metric_sample rsa_public_import_metric;
    pqth_metric_sample rsa_seed_generate_metric;
    pqth_metric_sample rsa_encrypt_metric;
    pqth_metric_sample rsa_decrypt_metric;
    pqth_metric_sample mlkem_keygen_metric;
    pqth_metric_sample mlkem_encap_metric;
    pqth_metric_sample mlkem_decap_metric;
    pqth_metric_sample caskdf_initiator_metric;
    pqth_metric_sample caskdf_responder_metric;
    pqth_metric_sample caskdf_complete_metric;

    uint8_t rsa_secret_initiator[RSA_SECRET_BYTES];
    uint8_t rsa_secret_responder[RSA_SECRET_BYTES];
    uint8_t rsa_ciphertext[RSA_CIPHERTEXT_BYTES];
    uint8_t rsa_public_der[RSA_PUBLIC_BUFFER_BYTES];

    uint8_t mlkem_public_key[MLKEM_PUBLIC_BYTES];
    uint8_t mlkem_secret_key[MLKEM_SECRET_KEY_BYTES];
    uint8_t mlkem_ciphertext[MLKEM_CIPHERTEXT_BYTES];
    uint8_t mlkem_secret_initiator[MLKEM_SECRET_BYTES];
    uint8_t mlkem_secret_responder[MLKEM_SECRET_BYTES];

    struct pqth_caskdf_outputs caskdf_initiator;
    struct pqth_caskdf_outputs caskdf_responder;

    pqth_mut_bytes mlkem_public_output = {
        mlkem_public_key,
        sizeof(mlkem_public_key),
        0U
    };

    pqth_mut_bytes mlkem_secret_key_output = {
        mlkem_secret_key,
        sizeof(mlkem_secret_key),
        0U
    };

    pqth_mut_bytes mlkem_ciphertext_output = {
        mlkem_ciphertext,
        sizeof(mlkem_ciphertext),
        0U
    };

    pqth_mut_bytes mlkem_secret_initiator_output = {
        mlkem_secret_initiator,
        sizeof(mlkem_secret_initiator),
        0U
    };

    pqth_mut_bytes mlkem_secret_responder_output = {
        mlkem_secret_responder,
        sizeof(mlkem_secret_responder),
        0U
    };

    pqth_bytes mlkem_public_input;
    pqth_bytes mlkem_secret_key_input;
    pqth_bytes mlkem_ciphertext_input;

    size_t rsa_public_der_length = 0U;
    size_t rsa_ciphertext_length = 0U;
    size_t rsa_secret_responder_length = 0U;

    pqth_status pqth_status;
    int combiner_status;
    int result = 1;

    memset(
        rsa_secret_initiator,
        0,
        sizeof(rsa_secret_initiator)
    );

    memset(
        rsa_secret_responder,
        0,
        sizeof(rsa_secret_responder)
    );

    memset(
        rsa_ciphertext,
        0,
        sizeof(rsa_ciphertext)
    );

    memset(
        rsa_public_der,
        0,
        sizeof(rsa_public_der)
    );

    memset(
        mlkem_public_key,
        0,
        sizeof(mlkem_public_key)
    );

    memset(
        mlkem_secret_key,
        0,
        sizeof(mlkem_secret_key)
    );

    memset(
        mlkem_ciphertext,
        0,
        sizeof(mlkem_ciphertext)
    );

    memset(
        mlkem_secret_initiator,
        0,
        sizeof(mlkem_secret_initiator)
    );

    memset(
        mlkem_secret_responder,
        0,
        sizeof(mlkem_secret_responder)
    );

    memset(
        &caskdf_initiator,
        0,
        sizeof(caskdf_initiator)
    );

    memset(
        &caskdf_responder,
        0,
        sizeof(caskdf_responder)
    );

    printk("PQTH_START\n");
    printk(
        "PQTH_VARIANT "
        "rsa2048_oaep_mlkem512_caskdf\n"
    );
    printk("PQTH_CLASSIFICATION PROJECT_EXPERIMENTAL\n");
    printk("PQTH_ETSI_CONFORMANCE NOT_CLAIMED\n");
    printk("PQTH_ENTROPY_CLASS TEST_ONLY\n");
    printk("PQTH_TIMING_EVIDENCE_CLASS RENODE_MODEL_DWT\n");
    printk("PQTH_PHYSICAL_TIMING_STATUS NOT_RUN\n");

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
        "mlkem_public_key",
        MLKEM_PUBLIC_BYTES
    );

    pqth_metrics_object(
        "mlkem_secret_key",
        MLKEM_SECRET_KEY_BYTES
    );

    pqth_metrics_object(
        "mlkem_ciphertext",
        MLKEM_CIPHERTEXT_BYTES
    );

    pqth_metrics_object(
        "hybrid_secret",
        PQTH_CASKDF_OUTPUT_BYTES
    );

    if (pqth_psa_crypto_backend_init() != 0) {
        printk(
            "PQTH_COMPONENT_STATUS "
            "operation=psa_crypto_backend result=FAIL\n"
        );
        goto cleanup;
    }

    crypto = pqth_psa_crypto_backend();

    if (
        crypto == NULL ||
        crypto->hkdf_sha256_spans == NULL
    ) {
        printk(
            "PQTH_COMPONENT_STATUS "
            "operation=psa_crypto_backend result=FAIL\n"
        );
        goto cleanup;
    }

    printk(
        "PQTH_COMPONENT_STATUS "
        "operation=psa_crypto_backend result=PASS\n"
    );

    pqth_mlkem512_native_context_init(
        &mlkem_context,
        pqth_zephyr_mlkem512_entropy,
        NULL
    );

    /*
     * The complete window includes the RSA transport,
     * ML-KEM establishment and CasKDF derivation.
     * UART metric emission and cleanup are excluded.
     */
    pqth_metrics_begin(
        &caskdf_complete_metric,
        "caskdf_complete"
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
        &rsa_key_import_metric,
        "rsa_key_import"
    );

    psa_status = psa_import_key(
        &attributes,
        rsa_extension_test_keys_rsa2048_private_der,
        rsa_extension_test_keys_rsa2048_private_der_len,
        &rsa_private_key
    );

    pqth_metrics_end(&rsa_key_import_metric);

    if (psa_status != PSA_SUCCESS) {
        goto cleanup;
    }

    psa_reset_key_attributes(&attributes);

    pqth_metrics_begin(
        &rsa_public_export_metric,
        "rsa_public_export"
    );

    psa_status = psa_export_public_key(
        rsa_private_key,
        rsa_public_der,
        sizeof(rsa_public_der),
        &rsa_public_der_length
    );

    pqth_metrics_end(&rsa_public_export_metric);

    if (psa_status != PSA_SUCCESS) {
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
        &rsa_public_import_metric,
        "rsa_public_import"
    );

    psa_status = psa_import_key(
        &attributes,
        rsa_public_der,
        rsa_public_der_length,
        &rsa_public_key
    );

    pqth_metrics_end(&rsa_public_import_metric);

    if (psa_status != PSA_SUCCESS) {
        goto cleanup;
    }

    psa_reset_key_attributes(&attributes);

    pqth_metrics_begin(
        &rsa_seed_generate_metric,
        "rsa_seed_generate"
    );

    psa_status = psa_generate_random(
        rsa_secret_initiator,
        sizeof(rsa_secret_initiator)
    );

    pqth_metrics_end(&rsa_seed_generate_metric);

    if (psa_status != PSA_SUCCESS) {
        goto cleanup;
    }

    pqth_metrics_begin(
        &rsa_encrypt_metric,
        "rsa_oaep_encrypt"
    );

    psa_status = psa_asymmetric_encrypt(
        rsa_public_key,
        PSA_ALG_RSA_OAEP(PSA_ALG_SHA_256),
        rsa_secret_initiator,
        sizeof(rsa_secret_initiator),
        oaep_label,
        sizeof(oaep_label),
        rsa_ciphertext,
        sizeof(rsa_ciphertext),
        &rsa_ciphertext_length
    );

    pqth_metrics_end(&rsa_encrypt_metric);

    if (
        psa_status != PSA_SUCCESS ||
        rsa_ciphertext_length !=
            RSA_CIPHERTEXT_BYTES
    ) {
        goto cleanup;
    }

    pqth_metrics_begin(
        &rsa_decrypt_metric,
        "rsa_oaep_decrypt"
    );

    psa_status = psa_asymmetric_decrypt(
        rsa_private_key,
        PSA_ALG_RSA_OAEP(PSA_ALG_SHA_256),
        rsa_ciphertext,
        rsa_ciphertext_length,
        oaep_label,
        sizeof(oaep_label),
        rsa_secret_responder,
        sizeof(rsa_secret_responder),
        &rsa_secret_responder_length
    );

    pqth_metrics_end(&rsa_decrypt_metric);

    if (
        psa_status != PSA_SUCCESS ||
        rsa_secret_responder_length !=
            RSA_SECRET_BYTES ||
        memcmp(
            rsa_secret_initiator,
            rsa_secret_responder,
            RSA_SECRET_BYTES
        ) != 0
    ) {
        goto cleanup;
    }

    pqth_metrics_begin(
        &mlkem_keygen_metric,
        "mlkem_keygen"
    );

    pqth_status = kem->keypair_generate(
        &mlkem_context,
        &mlkem_public_output,
        &mlkem_secret_key_output
    );

    pqth_metrics_end(&mlkem_keygen_metric);

    if (
        pqth_status != PQTH_STATUS_PASS ||
        mlkem_public_output.length !=
            MLKEM_PUBLIC_BYTES ||
        mlkem_secret_key_output.length !=
            MLKEM_SECRET_KEY_BYTES
    ) {
        goto cleanup;
    }

    mlkem_public_input.data = mlkem_public_key;
    mlkem_public_input.length =
        mlkem_public_output.length;

    pqth_metrics_begin(
        &mlkem_encap_metric,
        "mlkem_encap"
    );

    pqth_status = kem->encapsulate(
        &mlkem_context,
        mlkem_public_input,
        &mlkem_ciphertext_output,
        &mlkem_secret_initiator_output
    );

    pqth_metrics_end(&mlkem_encap_metric);

    if (
        pqth_status != PQTH_STATUS_PASS ||
        mlkem_ciphertext_output.length !=
            MLKEM_CIPHERTEXT_BYTES ||
        mlkem_secret_initiator_output.length !=
            MLKEM_SECRET_BYTES
    ) {
        goto cleanup;
    }

    mlkem_secret_key_input.data =
        mlkem_secret_key;
    mlkem_secret_key_input.length =
        mlkem_secret_key_output.length;

    mlkem_ciphertext_input.data =
        mlkem_ciphertext;
    mlkem_ciphertext_input.length =
        mlkem_ciphertext_output.length;

    pqth_metrics_begin(
        &mlkem_decap_metric,
        "mlkem_decap"
    );

    pqth_status = kem->decapsulate(
        &mlkem_context,
        mlkem_secret_key_input,
        mlkem_ciphertext_input,
        &mlkem_secret_responder_output
    );

    pqth_metrics_end(&mlkem_decap_metric);

    if (
        pqth_status != PQTH_STATUS_PASS ||
        mlkem_secret_responder_output.length !=
            MLKEM_SECRET_BYTES ||
        memcmp(
            mlkem_secret_initiator,
            mlkem_secret_responder,
            MLKEM_SECRET_BYTES
        ) != 0
    ) {
        goto cleanup;
    }

    pqth_metrics_begin(
        &caskdf_initiator_metric,
        "caskdf_initiator"
    );

    combiner_status = pqth_caskdf_sha256_2round(
        crypto,
        NULL,
        0U,
        rsa_secret_initiator,
        sizeof(rsa_secret_initiator),
        mlkem_secret_initiator,
        sizeof(mlkem_secret_initiator),
        rsa_public_der,
        rsa_public_der_length,
        rsa_ciphertext,
        rsa_ciphertext_length,
        mlkem_public_key,
        mlkem_public_output.length,
        mlkem_ciphertext,
        mlkem_ciphertext_output.length,
        caskdf_label1,
        sizeof(caskdf_label1),
        caskdf_label2,
        sizeof(caskdf_label2),
        caskdf_info1,
        sizeof(caskdf_info1) - 1U,
        caskdf_info2,
        sizeof(caskdf_info2) - 1U,
        &caskdf_initiator
    );

    pqth_metrics_end(&caskdf_initiator_metric);

    if (combiner_status != 0) {
        goto cleanup;
    }

    pqth_metrics_begin(
        &caskdf_responder_metric,
        "caskdf_responder"
    );

    combiner_status = pqth_caskdf_sha256_2round(
        crypto,
        NULL,
        0U,
        rsa_secret_responder,
        sizeof(rsa_secret_responder),
        mlkem_secret_responder,
        sizeof(mlkem_secret_responder),
        rsa_public_der,
        rsa_public_der_length,
        rsa_ciphertext,
        rsa_ciphertext_length,
        mlkem_public_key,
        mlkem_public_output.length,
        mlkem_ciphertext,
        mlkem_ciphertext_output.length,
        caskdf_label1,
        sizeof(caskdf_label1),
        caskdf_label2,
        sizeof(caskdf_label2),
        caskdf_info1,
        sizeof(caskdf_info1) - 1U,
        caskdf_info2,
        sizeof(caskdf_info2) - 1U,
        &caskdf_responder
    );

    pqth_metrics_end(&caskdf_responder_metric);

    if (
        combiner_status != 0 ||
        memcmp(
            &caskdf_initiator,
            &caskdf_responder,
            sizeof(caskdf_initiator)
        ) != 0
    ) {
        goto cleanup;
    }

    pqth_metrics_end(&caskdf_complete_metric);

    /*
     * Emit only after the complete workflow window closes.
     */
    pqth_metrics_emit(&rsa_key_import_metric);
    pqth_metrics_emit(&rsa_public_export_metric);
    pqth_metrics_emit(&rsa_public_import_metric);
    pqth_metrics_emit(&rsa_seed_generate_metric);
    pqth_metrics_emit(&rsa_encrypt_metric);
    pqth_metrics_emit(&rsa_decrypt_metric);
    pqth_metrics_emit(&mlkem_keygen_metric);
    pqth_metrics_emit(&mlkem_encap_metric);
    pqth_metrics_emit(&mlkem_decap_metric);
    pqth_metrics_emit(&caskdf_initiator_metric);
    pqth_metrics_emit(&caskdf_responder_metric);
    pqth_metrics_emit(&caskdf_complete_metric);

    pqth_metrics_stack();

    printk(
        "PQTH_COMPONENT_STATUS "
        "operation=rsa_round_trip result=PASS\n"
    );

    printk(
        "PQTH_COMPONENT_STATUS "
        "operation=mlkem_round_trip result=PASS\n"
    );

    printk(
        "PQTH_COMPONENT_STATUS "
        "operation=caskdf_equal result=PASS\n"
    );

    printk("PQTH_CASKDF_WORKFLOW PASS\n");
    printk("PQTH_PASS\n");

    result = 0;

cleanup:
    psa_reset_key_attributes(&attributes);

    if (rsa_public_key != 0) {
        (void)psa_destroy_key(rsa_public_key);
    }

    if (rsa_private_key != 0) {
        (void)psa_destroy_key(rsa_private_key);
    }

    pqth_mlkem512_native_context_clear(
        &mlkem_context
    );

    secure_clear(
        rsa_secret_initiator,
        sizeof(rsa_secret_initiator)
    );

    secure_clear(
        rsa_secret_responder,
        sizeof(rsa_secret_responder)
    );

    secure_clear(
        mlkem_secret_key,
        sizeof(mlkem_secret_key)
    );

    secure_clear(
        mlkem_secret_initiator,
        sizeof(mlkem_secret_initiator)
    );

    secure_clear(
        mlkem_secret_responder,
        sizeof(mlkem_secret_responder)
    );

    secure_clear(
        &caskdf_initiator,
        sizeof(caskdf_initiator)
    );

    secure_clear(
        &caskdf_responder,
        sizeof(caskdf_responder)
    );

    if (result != 0) {
        printk("PQTH_FAIL\n");
    }

    printk("PQTH_END\n");

    return result;
}
