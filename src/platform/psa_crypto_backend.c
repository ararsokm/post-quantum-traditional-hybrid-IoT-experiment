#include "pqth/psa_crypto_backend.h"

#include <errno.h>
#include <psa/crypto.h>
#include <stdint.h>
#include <string.h>

#define PQTH_HMAC_BLOCK_BYTES 64U
#define PQTH_HKDF_LIMIT 8160U

static void secure_zero(void *buffer, size_t length)
{
    volatile uint8_t *cursor = (volatile uint8_t *)buffer;
    size_t index;

    if (buffer == NULL) {
        return;
    }
    for (index = 0U; index < length; index++) {
        cursor[index] = 0U;
    }
}

static int status_to_errno(psa_status_t status)
{
    if (status == PSA_SUCCESS) {
        return 0;
    }
    if (status == PSA_ERROR_INVALID_ARGUMENT) {
        return -EINVAL;
    }
    if (status == PSA_ERROR_NOT_SUPPORTED) {
        return -ENOTSUP;
    }
    if (status == PSA_ERROR_INSUFFICIENT_MEMORY ||
        status == PSA_ERROR_INSUFFICIENT_STORAGE) {
        return -ENOMEM;
    }
    if (status == PSA_ERROR_BUFFER_TOO_SMALL) {
        return -EMSGSIZE;
    }
    return -EIO;
}

static int sha256_spans(const struct pqth_byte_span *spans,
                        size_t span_count,
                        uint8_t output[PQTH_SHA256_BYTES])
{
    psa_hash_operation_t operation = PSA_HASH_OPERATION_INIT;
    psa_status_t status;
    size_t output_length = 0U;
    size_t index;

    if (spans == NULL || output == NULL) {
        return -EINVAL;
    }

    status = psa_hash_setup(&operation, PSA_ALG_SHA_256);
    if (status != PSA_SUCCESS) {
        (void)psa_hash_abort(&operation);
        return status_to_errno(status);
    }

    for (index = 0U; index < span_count; index++) {
        if (spans[index].data == NULL && spans[index].length != 0U) {
            (void)psa_hash_abort(&operation);
            return -EINVAL;
        }
        if (spans[index].length == 0U) {
            continue;
        }
        status = psa_hash_update(
            &operation, spans[index].data, spans[index].length);
        if (status != PSA_SUCCESS) {
            (void)psa_hash_abort(&operation);
            return status_to_errno(status);
        }
    }

    status = psa_hash_finish(
        &operation, output, PQTH_SHA256_BYTES, &output_length);
    if (status != PSA_SUCCESS) {
        (void)psa_hash_abort(&operation);
        return status_to_errno(status);
    }
    if (output_length != PQTH_SHA256_BYTES) {
        secure_zero(output, PQTH_SHA256_BYTES);
        return -EIO;
    }
    return 0;
}

static int sha256_bytes(const uint8_t *input, size_t input_length,
                        uint8_t output[PQTH_SHA256_BYTES])
{
    struct pqth_byte_span span;

    span.data = input;
    span.length = input_length;
    return sha256_spans(&span, 1U, output);
}

static int hmac_sha256_spans(const uint8_t *key, size_t key_length,
                             const struct pqth_byte_span *spans,
                             size_t span_count,
                             uint8_t output[PQTH_SHA256_BYTES])
{
    uint8_t normalized[PQTH_HMAC_BLOCK_BYTES];
    uint8_t inner_pad[PQTH_HMAC_BLOCK_BYTES];
    uint8_t outer_pad[PQTH_HMAC_BLOCK_BYTES];
    uint8_t inner_digest[PQTH_SHA256_BYTES];
    psa_hash_operation_t operation = PSA_HASH_OPERATION_INIT;
    psa_status_t status;
    size_t digest_length = 0U;
    size_t index;
    int result = -EIO;

    if ((key == NULL && key_length != 0U) || spans == NULL || output == NULL) {
        return -EINVAL;
    }

    memset(normalized, 0, sizeof(normalized));
    if (key_length > sizeof(normalized)) {
        result = sha256_bytes(key, key_length, normalized);
        if (result != 0) {
            goto cleanup;
        }
    } else if (key_length != 0U) {
        memcpy(normalized, key, key_length);
    }

    for (index = 0U; index < sizeof(normalized); index++) {
        inner_pad[index] = (uint8_t)(normalized[index] ^ 0x36U);
        outer_pad[index] = (uint8_t)(normalized[index] ^ 0x5cU);
    }

    status = psa_hash_setup(&operation, PSA_ALG_SHA_256);
    if (status != PSA_SUCCESS) {
        result = status_to_errno(status);
        goto cleanup;
    }
    status = psa_hash_update(&operation, inner_pad, sizeof(inner_pad));
    if (status != PSA_SUCCESS) {
        result = status_to_errno(status);
        goto abort_inner;
    }
    for (index = 0U; index < span_count; index++) {
        if (spans[index].data == NULL && spans[index].length != 0U) {
            result = -EINVAL;
            goto abort_inner;
        }
        if (spans[index].length == 0U) {
            continue;
        }
        status = psa_hash_update(
            &operation, spans[index].data, spans[index].length);
        if (status != PSA_SUCCESS) {
            result = status_to_errno(status);
            goto abort_inner;
        }
    }
    status = psa_hash_finish(
        &operation, inner_digest, sizeof(inner_digest), &digest_length);
    if (status != PSA_SUCCESS || digest_length != sizeof(inner_digest)) {
        result = status_to_errno(status);
        if (status == PSA_SUCCESS) {
            result = -EIO;
        }
        goto cleanup;
    }

    operation = (psa_hash_operation_t)PSA_HASH_OPERATION_INIT;
    status = psa_hash_setup(&operation, PSA_ALG_SHA_256);
    if (status != PSA_SUCCESS) {
        result = status_to_errno(status);
        goto cleanup;
    }
    status = psa_hash_update(&operation, outer_pad, sizeof(outer_pad));
    if (status == PSA_SUCCESS) {
        status = psa_hash_update(
            &operation, inner_digest, sizeof(inner_digest));
    }
    if (status != PSA_SUCCESS) {
        result = status_to_errno(status);
        goto abort_outer;
    }
    digest_length = 0U;
    status = psa_hash_finish(
        &operation, output, PQTH_SHA256_BYTES, &digest_length);
    if (status != PSA_SUCCESS || digest_length != PQTH_SHA256_BYTES) {
        result = status_to_errno(status);
        if (status == PSA_SUCCESS) {
            result = -EIO;
        }
        goto cleanup;
    }
    result = 0;
    goto cleanup;

abort_inner:
    (void)psa_hash_abort(&operation);
    goto cleanup;
abort_outer:
    (void)psa_hash_abort(&operation);
cleanup:
    secure_zero(normalized, sizeof(normalized));
    secure_zero(inner_pad, sizeof(inner_pad));
    secure_zero(outer_pad, sizeof(outer_pad));
    secure_zero(inner_digest, sizeof(inner_digest));
    if (result != 0 && output != NULL) {
        secure_zero(output, PQTH_SHA256_BYTES);
    }
    return result;
}

static int hmac_sha256(const uint8_t *key, size_t key_length,
                       const uint8_t *input, size_t input_length,
                       uint8_t output[PQTH_SHA256_BYTES])
{
    struct pqth_byte_span span;

    span.data = input;
    span.length = input_length;
    return hmac_sha256_spans(
        key, key_length, &span, 1U, output);
}

static int hkdf_sha256_spans(const struct pqth_byte_span *ikm_spans,
                             size_t ikm_span_count,
                             const uint8_t *salt, size_t salt_length,
                             const uint8_t *info, size_t info_length,
                             uint8_t *output, size_t output_length)
{
    uint8_t zero_salt[PQTH_SHA256_BYTES] = {0};
    uint8_t prk[PQTH_SHA256_BYTES];
    uint8_t block[PQTH_SHA256_BYTES];
    struct pqth_byte_span expand_spans[3];
    const uint8_t *effective_salt = salt;
    size_t effective_salt_length = salt_length;
    size_t completed = 0U;
    size_t previous_length = 0U;
    uint8_t counter = 1U;
    int result;

    if (ikm_spans == NULL || output == NULL || output_length == 0U ||
        output_length > PQTH_HKDF_LIMIT) {
        return -EINVAL;
    }
    if (salt == NULL || salt_length == 0U) {
        effective_salt = zero_salt;
        effective_salt_length = sizeof(zero_salt);
    }
    if (info == NULL && info_length != 0U) {
        return -EINVAL;
    }

    result = hmac_sha256_spans(
        effective_salt, effective_salt_length,
        ikm_spans, ikm_span_count, prk);
    while (result == 0 && completed < output_length) {
        size_t chunk = output_length - completed;

        expand_spans[0].data = block;
        expand_spans[0].length = previous_length;
        expand_spans[1].data = info;
        expand_spans[1].length = info_length;
        expand_spans[2].data = &counter;
        expand_spans[2].length = 1U;

        result = hmac_sha256_spans(
            prk, sizeof(prk), expand_spans, 3U, block);
        if (result != 0) {
            break;
        }
        if (chunk > sizeof(block)) {
            chunk = sizeof(block);
        }
        memcpy(output + completed, block, chunk);
        completed += chunk;
        previous_length = sizeof(block);
        counter++;
    }

    secure_zero(prk, sizeof(prk));
    secure_zero(block, sizeof(block));
    if (result != 0) {
        secure_zero(output, output_length);
    }
    return result;
}

static const struct pqth_crypto_backend backend = {
    sha256_spans,
    hmac_sha256,
    hkdf_sha256_spans,
    secure_zero,
};

int pqth_psa_crypto_backend_init(void)
{
    return status_to_errno(psa_crypto_init());
}

const struct pqth_crypto_backend *pqth_psa_crypto_backend(void)
{
    return &backend;
}
