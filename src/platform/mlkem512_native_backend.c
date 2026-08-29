/* SPDX-License-Identifier: Apache-2.0 */
#include "pqth/mlkem512_native_backend.h"

#include <string.h>

#include "pqth/provider_capability.h"
#include "pqth_mlkem512_native_config.h"
#include "mlkem_native.h"

#define PQTH_MLKEM512_KEYPAIR_RANDOM_BYTES 64U
#define PQTH_MLKEM512_ENCAPSULATION_RANDOM_BYTES 32U

_Static_assert(MLKEM512_PUBLICKEYBYTES == PQTH_MLKEM512_PUBLIC_KEY_BYTES,
               "ML-KEM-512 public-key size mismatch");
_Static_assert(MLKEM512_SECRETKEYBYTES == PQTH_MLKEM512_SECRET_KEY_BYTES,
               "ML-KEM-512 secret-key size mismatch");
_Static_assert(MLKEM512_CIPHERTEXTBYTES == PQTH_MLKEM512_CIPHERTEXT_BYTES,
               "ML-KEM-512 ciphertext size mismatch");
_Static_assert(MLKEM512_BYTES == PQTH_MLKEM512_SHARED_SECRET_BYTES,
               "ML-KEM-512 shared-secret size mismatch");

static void secure_clear(void *memory, size_t length)
{
    volatile uint8_t *cursor = (volatile uint8_t *)memory;

    while (length != 0U) {
        *cursor = 0U;
        cursor++;
        length--;
    }
}

static void clear_mutable(pqth_mut_bytes *output)
{
    if (output == NULL) {
        return;
    }

    if (output->data != NULL && output->capacity != 0U) {
        secure_clear(output->data, output->capacity);
    }

    output->length = 0U;
}

static int bytes_input_valid(pqth_bytes input, size_t expected_length)
{
    return input.data != NULL && input.length == expected_length;
}

static int mutable_output_valid(
    const pqth_mut_bytes *output,
    size_t required_capacity)
{
    return output != NULL &&
           output->data != NULL &&
           output->capacity >= required_capacity;
}

static pqth_status fill_entropy(
    pqth_mlkem512_native_context *context,
    uint8_t *output,
    size_t output_length)
{
    pqth_status status;

    if (context == NULL || context->entropy == NULL || output == NULL) {
        return PQTH_STATUS_INVALID_ARGUMENT;
    }

    status = context->entropy(
        context->entropy_context,
        output,
        output_length);

    if (status != PQTH_STATUS_PASS) {
        secure_clear(output, output_length);
    }

    return status;
}

static pqth_status keypair_generate(
    void *opaque_context,
    pqth_mut_bytes *public_key,
    pqth_mut_bytes *secret_key)
{
    pqth_mlkem512_native_context *context =
        (pqth_mlkem512_native_context *)opaque_context;
    uint8_t randomness[PQTH_MLKEM512_KEYPAIR_RANDOM_BYTES];
    pqth_status status;
    int provider_status;

    clear_mutable(public_key);
    clear_mutable(secret_key);

    if (context == NULL || public_key == NULL || secret_key == NULL) {
        return PQTH_STATUS_INVALID_ARGUMENT;
    }

    if (!mutable_output_valid(public_key, PQTH_MLKEM512_PUBLIC_KEY_BYTES) ||
        !mutable_output_valid(secret_key, PQTH_MLKEM512_SECRET_KEY_BYTES)) {
        return PQTH_STATUS_BUFFER_TOO_SMALL;
    }

    status = fill_entropy(context, randomness, sizeof(randomness));
    if (status != PQTH_STATUS_PASS) {
        return status;
    }

    provider_status = pqth_mlkem512_keypair_derand(
        public_key->data,
        secret_key->data,
        randomness);

    secure_clear(randomness, sizeof(randomness));

    if (provider_status != 0) {
        clear_mutable(public_key);
        clear_mutable(secret_key);
        return PQTH_STATUS_PROVIDER_ERROR;
    }

    public_key->length = PQTH_MLKEM512_PUBLIC_KEY_BYTES;
    secret_key->length = PQTH_MLKEM512_SECRET_KEY_BYTES;
    return PQTH_STATUS_PASS;
}

static pqth_status encapsulate(
    void *opaque_context,
    pqth_bytes public_key,
    pqth_mut_bytes *ciphertext,
    pqth_mut_bytes *secret)
{
    pqth_mlkem512_native_context *context =
        (pqth_mlkem512_native_context *)opaque_context;
    uint8_t randomness[PQTH_MLKEM512_ENCAPSULATION_RANDOM_BYTES];
    pqth_status status;
    int provider_status;

    clear_mutable(ciphertext);
    clear_mutable(secret);

    if (context == NULL || ciphertext == NULL || secret == NULL) {
        return PQTH_STATUS_INVALID_ARGUMENT;
    }

    if (!bytes_input_valid(public_key, PQTH_MLKEM512_PUBLIC_KEY_BYTES)) {
        return PQTH_STATUS_INVALID_ARGUMENT;
    }

    if (!mutable_output_valid(ciphertext, PQTH_MLKEM512_CIPHERTEXT_BYTES) ||
        !mutable_output_valid(secret, PQTH_MLKEM512_SHARED_SECRET_BYTES)) {
        return PQTH_STATUS_BUFFER_TOO_SMALL;
    }

    status = fill_entropy(context, randomness, sizeof(randomness));
    if (status != PQTH_STATUS_PASS) {
        return status;
    }

    provider_status = pqth_mlkem512_enc_derand(
        ciphertext->data,
        secret->data,
        public_key.data,
        randomness);

    secure_clear(randomness, sizeof(randomness));

    if (provider_status != 0) {
        clear_mutable(ciphertext);
        clear_mutable(secret);
        return PQTH_STATUS_PROVIDER_ERROR;
    }

    ciphertext->length = PQTH_MLKEM512_CIPHERTEXT_BYTES;
    secret->length = PQTH_MLKEM512_SHARED_SECRET_BYTES;
    return PQTH_STATUS_PASS;
}

static pqth_status decapsulate(
    void *opaque_context,
    pqth_bytes secret_key,
    pqth_bytes ciphertext,
    pqth_mut_bytes *secret)
{
    int provider_status;

    (void)opaque_context;
    clear_mutable(secret);

    if (secret == NULL) {
        return PQTH_STATUS_INVALID_ARGUMENT;
    }

    if (!bytes_input_valid(secret_key, PQTH_MLKEM512_SECRET_KEY_BYTES) ||
        !bytes_input_valid(ciphertext, PQTH_MLKEM512_CIPHERTEXT_BYTES)) {
        return PQTH_STATUS_INVALID_ARGUMENT;
    }

    if (!mutable_output_valid(secret, PQTH_MLKEM512_SHARED_SECRET_BYTES)) {
        return PQTH_STATUS_BUFFER_TOO_SMALL;
    }

    provider_status = pqth_mlkem512_dec(
        secret->data,
        ciphertext.data,
        secret_key.data);

    if (provider_status != 0) {
        clear_mutable(secret);
        return PQTH_STATUS_PROVIDER_ERROR;
    }

    secret->length = PQTH_MLKEM512_SHARED_SECRET_BYTES;
    return PQTH_STATUS_PASS;
}

const pqth_kem_backend pqth_mlkem512_native_backend_descriptor = {
    PQTH_MECHANISM_MLKEM512,
    "pqcp-mlkem-native-mlkem512",
    PQTH_MLKEM512_PUBLIC_KEY_BYTES,
    PQTH_MLKEM512_SECRET_KEY_BYTES,
    PQTH_MLKEM512_CIPHERTEXT_BYTES,
    PQTH_MLKEM512_SHARED_SECRET_BYTES,
    keypair_generate,
    encapsulate,
    decapsulate
};

void pqth_mlkem512_native_context_init(
    pqth_mlkem512_native_context *context,
    pqth_mlkem512_entropy_fn entropy,
    void *entropy_context)
{
    if (context == NULL) {
        return;
    }

    context->entropy = entropy;
    context->entropy_context = entropy_context;
}

void pqth_mlkem512_native_context_clear(
    pqth_mlkem512_native_context *context)
{
    if (context != NULL) {
        secure_clear(context, sizeof(*context));
    }
}
