#include "host_crypto_backend.h"

#include <errno.h>
#include <openssl/evp.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int fail_sha;
static int fail_hmac;
static int fail_hkdf;
static size_t zero_calls;

static void secure_zero(void *buffer, size_t length)
{
    volatile uint8_t *cursor = (volatile uint8_t *)buffer;
    size_t index;

    zero_calls++;
    if (buffer == NULL) return;
    for (index = 0U; index < length; index++) cursor[index] = 0U;
}

static int digest_spans(const struct pqth_byte_span *spans,
                        size_t span_count,
                        uint8_t output[PQTH_SHA256_BYTES])
{
    EVP_MD_CTX *context;
    unsigned int output_length = 0U;
    size_t index;
    int ok = 0;

    if (fail_sha) return -EIO;
    if (spans == NULL || output == NULL) return -EINVAL;
    context = EVP_MD_CTX_new();
    if (context == NULL) return -ENOMEM;
    if (EVP_DigestInit_ex(context, EVP_sha256(), NULL) != 1) goto cleanup;
    for (index = 0U; index < span_count; index++) {
        if (spans[index].data == NULL && spans[index].length != 0U) goto cleanup;
        if (spans[index].length != 0U &&
            EVP_DigestUpdate(context, spans[index].data, spans[index].length) != 1)
            goto cleanup;
    }
    if (EVP_DigestFinal_ex(context, output, &output_length) != 1) goto cleanup;
    if (output_length != PQTH_SHA256_BYTES) goto cleanup;
    ok = 1;
cleanup:
    EVP_MD_CTX_free(context);
    return ok ? 0 : -EIO;
}

static int digest_bytes(const uint8_t *input, size_t input_length,
                        uint8_t output[PQTH_SHA256_BYTES])
{
    struct pqth_byte_span span;
    span.data = input;
    span.length = input_length;
    return digest_spans(&span, 1U, output);
}

static int hmac_core(const uint8_t *key, size_t key_length,
                     const struct pqth_byte_span *spans, size_t span_count,
                     uint8_t output[PQTH_SHA256_BYTES])
{
    uint8_t normalized[64];
    uint8_t inner_digest[32];
    uint8_t inner_pad[64];
    uint8_t outer_pad[64];
    struct pqth_byte_span inner[16];
    struct pqth_byte_span outer[2];
    size_t index;
    int status;

    if ((key == NULL && key_length != 0U) || spans == NULL || output == NULL)
        return -EINVAL;
    if (span_count > 15U) return -EMSGSIZE;
    memset(normalized, 0, sizeof(normalized));
    if (key_length > sizeof(normalized)) {
        status = digest_bytes(key, key_length, normalized);
        if (status != 0) return status;
    } else if (key_length != 0U) {
        memcpy(normalized, key, key_length);
    }
    for (index = 0U; index < sizeof(normalized); index++) {
        inner_pad[index] = (uint8_t)(normalized[index] ^ 0x36U);
        outer_pad[index] = (uint8_t)(normalized[index] ^ 0x5cU);
    }
    inner[0].data = inner_pad;
    inner[0].length = sizeof(inner_pad);
    for (index = 0U; index < span_count; index++) inner[index + 1U] = spans[index];
    status = digest_spans(inner, span_count + 1U, inner_digest);
    if (status == 0) {
        outer[0].data = outer_pad;
        outer[0].length = sizeof(outer_pad);
        outer[1].data = inner_digest;
        outer[1].length = sizeof(inner_digest);
        status = digest_spans(outer, 2U, output);
    }
    secure_zero(normalized, sizeof(normalized));
    secure_zero(inner_digest, sizeof(inner_digest));
    secure_zero(inner_pad, sizeof(inner_pad));
    secure_zero(outer_pad, sizeof(outer_pad));
    return status;
}

static int hmac_sha256(const uint8_t *key, size_t key_length,
                       const uint8_t *input, size_t input_length,
                       uint8_t output[PQTH_SHA256_BYTES])
{
    struct pqth_byte_span span;
    if (fail_hmac) return -EIO;
    span.data = input;
    span.length = input_length;
    return hmac_core(key, key_length, &span, 1U, output);
}

static int hkdf_sha256_spans(const struct pqth_byte_span *ikm_spans,
                             size_t ikm_span_count,
                             const uint8_t *salt, size_t salt_length,
                             const uint8_t *info, size_t info_length,
                             uint8_t *output, size_t output_length)
{
    uint8_t zero_salt[32] = {0};
    uint8_t prk[32];
    uint8_t block[32];
    struct pqth_byte_span expand[3];
    size_t done = 0U;
    size_t previous_length = 0U;
    uint8_t counter = 1U;
    int status;

    if (fail_hkdf) return -EIO;
    if (ikm_spans == NULL || output == NULL || output_length > 8160U)
        return -EINVAL;
    if (salt == NULL || salt_length == 0U) {
        salt = zero_salt;
        salt_length = sizeof(zero_salt);
    }
    if (info == NULL && info_length != 0U) return -EINVAL;
    status = hmac_core(salt, salt_length, ikm_spans, ikm_span_count, prk);
    while (status == 0 && done < output_length) {
        size_t chunk = output_length - done;
        expand[0].data = block;
        expand[0].length = previous_length;
        expand[1].data = info;
        expand[1].length = info_length;
        expand[2].data = &counter;
        expand[2].length = 1U;
        status = hmac_core(prk, sizeof(prk), expand, 3U, block);
        if (chunk > sizeof(block)) chunk = sizeof(block);
        if (status == 0) memcpy(output + done, block, chunk);
        done += chunk;
        previous_length = sizeof(block);
        counter++;
    }
    secure_zero(prk, sizeof(prk));
    secure_zero(block, sizeof(block));
    return status;
}

static const struct pqth_crypto_backend backend = {
    digest_spans,
    hmac_sha256,
    hkdf_sha256_spans,
    secure_zero,
};

const struct pqth_crypto_backend *pqth_host_crypto_backend(void) { return &backend; }
void pqth_host_backend_reset(void) { fail_sha = 0; fail_hmac = 0; fail_hkdf = 0; zero_calls = 0U; }
void pqth_host_backend_fail_sha(int enabled) { fail_sha = enabled; }
void pqth_host_backend_fail_hmac(int enabled) { fail_hmac = enabled; }
void pqth_host_backend_fail_hkdf(int enabled) { fail_hkdf = enabled; }
size_t pqth_host_backend_zero_calls(void) { return zero_calls; }
