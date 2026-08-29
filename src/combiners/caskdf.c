#include "pqth/combiner.h"

#include <errno.h>
#include <stdint.h>
#include <string.h>

static void pqth_zero(const struct pqth_crypto_backend *backend,
                      void *buffer, size_t length)
{
    volatile uint8_t *cursor;
    size_t index;

    if (buffer == NULL) {
        return;
    }
    if (backend != NULL && backend->secure_zero != NULL) {
        backend->secure_zero(buffer, length);
        return;
    }
    cursor = (volatile uint8_t *)buffer;
    for (index = 0U; index < length; index++) {
        cursor[index] = 0U;
    }
}

static void pqth_put_u32be(uint8_t output[4], uint32_t value)
{
    output[0] = (uint8_t)(value >> 24);
    output[1] = (uint8_t)(value >> 16);
    output[2] = (uint8_t)(value >> 8);
    output[3] = (uint8_t)value;
}

static int pqth_cahb_hash(const struct pqth_crypto_backend *backend,
                          const uint8_t *const values[3],
                          const size_t lengths[3],
                          uint8_t output[PQTH_SHA256_BYTES])
{
    uint8_t encoded_lengths[3][4];
    struct pqth_byte_span spans[PQTH_CAHB_HASH_PARTS];
    size_t index;

    for (index = 0U; index < 3U; index++) {
        if (values[index] == NULL || lengths[index] == 0U ||
            lengths[index] > UINT32_MAX) {
            return -EINVAL;
        }
        pqth_put_u32be(encoded_lengths[index], (uint32_t)lengths[index]);
        spans[index * 2U].data = encoded_lengths[index];
        spans[index * 2U].length = sizeof(encoded_lengths[index]);
        spans[index * 2U + 1U].data = values[index];
        spans[index * 2U + 1U].length = lengths[index];
    }

    return backend->sha256_spans(spans, PQTH_CAHB_HASH_PARTS, output);
}

static int pqth_round_secret(const struct pqth_crypto_backend *backend,
                             const uint8_t *key, size_t key_length,
                             const uint8_t *const values[3],
                             const size_t lengths[3],
                             uint8_t output[PQTH_SHA256_BYTES])
{
    uint8_t context_hash[PQTH_SHA256_BYTES];
    int status;

    status = pqth_cahb_hash(backend, values, lengths, context_hash);
    if (status == 0) {
        status = backend->hmac_sha256(
            key, key_length, context_hash, sizeof(context_hash), output);
    }
    pqth_zero(backend, context_hash, sizeof(context_hash));
    return status;
}

static int pqth_hkdf_one_span(const struct pqth_crypto_backend *backend,
                              const uint8_t *ikm, size_t ikm_length,
                              const uint8_t *salt, size_t salt_length,
                              const uint8_t *info, size_t info_length,
                              uint8_t *output, size_t output_length)
{
    struct pqth_byte_span span;

    span.data = ikm;
    span.length = ikm_length;
    return backend->hkdf_sha256_spans(
        &span, 1U, salt, salt_length, info, info_length,
        output, output_length);
}

int pqth_caskdf_sha256_2round(const struct pqth_crypto_backend *backend,
                       const uint8_t *psk, size_t psk_length,
                       const uint8_t *k1, size_t k1_length,
                       const uint8_t *k2, size_t k2_length,
                       const uint8_t *ma1, size_t ma1_length,
                       const uint8_t *mb1, size_t mb1_length,
                       const uint8_t *ma2, size_t ma2_length,
                       const uint8_t *mb2, size_t mb2_length,
                       const uint8_t *label1, size_t label1_length,
                       const uint8_t *label2, size_t label2_length,
                       const uint8_t *info1, size_t info1_length,
                       const uint8_t *info2, size_t info2_length,
                       struct pqth_caskdf_outputs *outputs)
{
    const uint8_t *round1_values[3] = {k1, ma1, mb1};
    const uint8_t *round2_values[3] = {k2, ma2, mb2};
    size_t round1_lengths[3] = {k1_length, ma1_length, mb1_length};
    size_t round2_lengths[3] = {k2_length, ma2_length, mb2_length};
    uint8_t round_secret1[PQTH_SHA256_BYTES];
    uint8_t round_secret2[PQTH_SHA256_BYTES];
    uint8_t round_output1[2U * PQTH_CASKDF_OUTPUT_BYTES];
    uint8_t round_output2[2U * PQTH_CASKDF_OUTPUT_BYTES];
    int status = -EINVAL;

    if (outputs != NULL) {
        memset(outputs, 0, sizeof(*outputs));
    }
    if (backend == NULL || outputs == NULL ||
        backend->sha256_spans == NULL || backend->hmac_sha256 == NULL ||
        backend->hkdf_sha256_spans == NULL) {
        return -EINVAL;
    }
    if ((psk == NULL && psk_length != 0U) ||
        label1 == NULL || label2 == NULL ||
        info1 == NULL || info2 == NULL ||
        label1_length == 0U || label2_length == 0U) {
        return -EINVAL;
    }

    status = pqth_round_secret(
        backend, psk, psk_length,
        round1_values, round1_lengths, round_secret1);
    if (status != 0) {
        goto cleanup;
    }

    status = pqth_hkdf_one_span(
        backend, round_secret1, sizeof(round_secret1),
        label1, label1_length, info1, info1_length,
        round_output1, sizeof(round_output1));
    if (status != 0) {
        goto cleanup;
    }
    memcpy(outputs->chain_secret1, round_output1,
           PQTH_CASKDF_OUTPUT_BYTES);
    memcpy(outputs->key_material1,
           round_output1 + PQTH_CASKDF_OUTPUT_BYTES,
           PQTH_CASKDF_OUTPUT_BYTES);

    status = pqth_round_secret(
        backend, outputs->chain_secret1, PQTH_CASKDF_OUTPUT_BYTES,
        round2_values, round2_lengths, round_secret2);
    if (status != 0) {
        goto cleanup;
    }

    status = pqth_hkdf_one_span(
        backend, round_secret2, sizeof(round_secret2),
        label2, label2_length, info2, info2_length,
        round_output2, sizeof(round_output2));
    if (status != 0) {
        goto cleanup;
    }
    memcpy(outputs->chain_secret2, round_output2,
           PQTH_CASKDF_OUTPUT_BYTES);
    memcpy(outputs->key_material2,
           round_output2 + PQTH_CASKDF_OUTPUT_BYTES,
           PQTH_CASKDF_OUTPUT_BYTES);

cleanup:
    pqth_zero(backend, round_secret1, sizeof(round_secret1));
    pqth_zero(backend, round_secret2, sizeof(round_secret2));
    pqth_zero(backend, round_output1, sizeof(round_output1));
    pqth_zero(backend, round_output2, sizeof(round_output2));
    if (status != 0 && outputs != NULL) {
        memset(outputs, 0, sizeof(*outputs));
    }
    return status;
}
