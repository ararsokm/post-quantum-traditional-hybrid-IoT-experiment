/* SPDX-License-Identifier: Apache-2.0 */
#include "pqth/psa_x25519_backend.h"
#include "pqth/provider_capability.h"

#include <psa/crypto.h>
#include <string.h>

static void clear_output(pqth_mut_bytes *output)
{
    if (output == NULL) return;
    if (output->data != NULL && output->capacity != 0U) {
        memset(output->data, 0, output->capacity);
    }
    output->length = 0U;
}

pqth_status pqth_psa_x25519_status_to_pqth_status(int32_t value)
{
    psa_status_t status = (psa_status_t)value;
    if (status == PSA_SUCCESS) return PQTH_STATUS_PASS;
    if (status == PSA_ERROR_INVALID_ARGUMENT ||
        status == PSA_ERROR_INVALID_HANDLE) return PQTH_STATUS_INVALID_ARGUMENT;
    if (status == PSA_ERROR_BUFFER_TOO_SMALL) return PQTH_STATUS_BUFFER_TOO_SMALL;
    if (status == PSA_ERROR_NOT_SUPPORTED) return PQTH_STATUS_UNSUPPORTED;
    return PQTH_STATUS_PROVIDER_ERROR;
}

static pqth_status keypair_generate(void *ctx, uint32_t *handle)
{
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key = 0;
    psa_status_t status;
    (void)ctx;
    if (handle == NULL) return PQTH_STATUS_INVALID_ARGUMENT;
    *handle = 0U;
    psa_set_key_type(&attributes,
        PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY));
    psa_set_key_bits(&attributes, 255U);
    psa_set_key_algorithm(&attributes, PSA_ALG_ECDH);
    psa_set_key_usage_flags(&attributes,
        PSA_KEY_USAGE_DERIVE | PSA_KEY_USAGE_EXPORT);
    status = psa_generate_key(&attributes, &key);
    psa_reset_key_attributes(&attributes);
    if (status == PSA_SUCCESS) *handle = (uint32_t)key;
    return pqth_psa_x25519_status_to_pqth_status(status);
}

static pqth_status public_export(void *ctx, uint32_t handle,
                                 pqth_mut_bytes *public_key)
{
    psa_status_t status;
    size_t length = 0U;
    (void)ctx;
    clear_output(public_key);
    if (public_key == NULL || public_key->data == NULL)
        return PQTH_STATUS_INVALID_ARGUMENT;
    if (public_key->capacity < 32U) return PQTH_STATUS_BUFFER_TOO_SMALL;
    status = psa_export_public_key((psa_key_id_t)handle,
        public_key->data, public_key->capacity, &length);
    if (status != PSA_SUCCESS || length != 32U) {
        clear_output(public_key);
        return status == PSA_SUCCESS ? PQTH_STATUS_PROVIDER_ERROR :
            pqth_psa_x25519_status_to_pqth_status(status);
    }
    public_key->length = length;
    return PQTH_STATUS_PASS;
}

static pqth_status public_validate(void *ctx, pqth_bytes public_key)
{
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t temporary = 0;
    psa_status_t status;
    psa_status_t destroy_status;
    (void)ctx;
    if (public_key.data == NULL || public_key.length != 32U)
        return PQTH_STATUS_INVALID_ARGUMENT;
    psa_set_key_type(&attributes,
        PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_MONTGOMERY));
    psa_set_key_bits(&attributes, 255U);
    psa_set_key_algorithm(&attributes, PSA_ALG_ECDH);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
    status = psa_import_key(&attributes, public_key.data,
                            public_key.length, &temporary);
    psa_reset_key_attributes(&attributes);
    if (status != PSA_SUCCESS)
        return pqth_psa_x25519_status_to_pqth_status(status);
    destroy_status = psa_destroy_key(temporary);
    return pqth_psa_x25519_status_to_pqth_status(destroy_status);
}

static pqth_status encapsulate(void *ctx, pqth_bytes recipient_public,
                               pqth_bytes domain_label,
                               pqth_mut_bytes *encapsulation,
                               pqth_mut_bytes *secret)
{
    uint32_t ephemeral = 0U;
    psa_status_t status;
    size_t length = 0U;
    pqth_status result;
    (void)domain_label;
    clear_output(encapsulation);
    clear_output(secret);
    if (encapsulation == NULL || secret == NULL ||
        encapsulation->data == NULL || secret->data == NULL)
        return PQTH_STATUS_INVALID_ARGUMENT;
    if (encapsulation->capacity < 32U || secret->capacity < 32U)
        return PQTH_STATUS_BUFFER_TOO_SMALL;
    result = public_validate(ctx, recipient_public);
    if (result != PQTH_STATUS_PASS) return result;
    result = keypair_generate(ctx, &ephemeral);
    if (result != PQTH_STATUS_PASS) return result;
    result = public_export(ctx, ephemeral, encapsulation);
    if (result != PQTH_STATUS_PASS) goto cleanup;
    status = psa_raw_key_agreement(PSA_ALG_ECDH, (psa_key_id_t)ephemeral,
        recipient_public.data, recipient_public.length,
        secret->data, secret->capacity, &length);
    result = pqth_psa_x25519_status_to_pqth_status(status);
    if (result == PQTH_STATUS_PASS && length == 32U) secret->length = length;
    else { clear_output(encapsulation); clear_output(secret); }
cleanup:
    status = psa_destroy_key((psa_key_id_t)ephemeral);
    if (status != PSA_SUCCESS && result == PQTH_STATUS_PASS) {
        clear_output(encapsulation); clear_output(secret);
        result = pqth_psa_x25519_status_to_pqth_status(status);
    }
    return result;
}

static pqth_status decapsulate(void *ctx, uint32_t handle,
                               pqth_bytes domain_label,
                               pqth_bytes encapsulation,
                               pqth_mut_bytes *secret)
{
    psa_status_t status;
    size_t length = 0U;
    pqth_status validation;
    (void)ctx;
    (void)domain_label;
    clear_output(secret);
    if (secret == NULL || secret->data == NULL)
        return PQTH_STATUS_INVALID_ARGUMENT;
    if (secret->capacity < 32U) return PQTH_STATUS_BUFFER_TOO_SMALL;
    validation = public_validate(ctx, encapsulation);
    if (validation != PQTH_STATUS_PASS) return validation;
    status = psa_raw_key_agreement(PSA_ALG_ECDH, (psa_key_id_t)handle,
        encapsulation.data, encapsulation.length,
        secret->data, secret->capacity, &length);
    if (status != PSA_SUCCESS || length != 32U) {
        clear_output(secret);
        return status == PSA_SUCCESS ? PQTH_STATUS_PROVIDER_ERROR :
            pqth_psa_x25519_status_to_pqth_status(status);
    }
    secret->length = length;
    return PQTH_STATUS_PASS;
}

static pqth_status key_destroy(void *ctx, uint32_t handle)
{
    (void)ctx;
    return pqth_psa_x25519_status_to_pqth_status(
        psa_destroy_key((psa_key_id_t)handle));
}

const pqth_classical_backend pqth_psa_x25519_backend_descriptor = {
    PQTH_MECHANISM_X25519, "psa-x25519",
    PQTH_CLASSICAL_AGREEMENT_BACKED, 32U, 32U,
    keypair_generate, public_export, public_validate,
    encapsulate, decapsulate, key_destroy
};

const pqth_classical_backend *pqth_psa_x25519_backend(void)
{
    return &pqth_psa_x25519_backend_descriptor;
}
