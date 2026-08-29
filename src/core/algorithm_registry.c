/* SPDX-License-Identifier: Apache-2.0 */
#include "pqth/algorithm_registry.h"

#include <string.h>

#include "pqth/provider_capability.h"

#if defined(PQTH_ENABLE_PSA_P256_BACKEND)
#include "pqth/psa_p256_backend.h"
#define PQTH_P256_ALGORITHM_BACKEND (&pqth_psa_p256_backend_descriptor)
#else
#define PQTH_P256_ALGORITHM_BACKEND NULL
#endif

#if defined(PQTH_ENABLE_PSA_X25519_BACKEND)
#include "pqth/psa_x25519_backend.h"
#define PQTH_X25519_ALGORITHM_BACKEND (&pqth_psa_x25519_backend_descriptor)
#else
#define PQTH_X25519_ALGORITHM_BACKEND NULL
#endif

#if defined(PQTH_ENABLE_MLKEM512_NATIVE_BACKEND)
#include "pqth/mlkem512_native_backend.h"
#define PQTH_MLKEM512_ALGORITHM_BACKEND \
    (&pqth_mlkem512_native_backend_descriptor)
#else
#define PQTH_MLKEM512_ALGORITHM_BACKEND NULL
#endif

static const pqth_algorithm algorithms[] = {
    {
        PQTH_ALGORITHM_ID_P256,
        PQTH_ALGORITHM_NAME_P256,
        "P-256",
        PQTH_SECURITY_CATEGORY_TRADITIONAL,
        PQTH_ALGORITHM_KIND_KEY_AGREEMENT,
        "NIST SP 800-56A / SP 800-186",
        "P-256",
        PQTH_P256_ALGORITHM_BACKEND,
        NULL,
        false
    },
    {
        PQTH_ALGORITHM_ID_X25519,
        PQTH_ALGORITHM_NAME_X25519,
        "X25519",
        PQTH_SECURITY_CATEGORY_TRADITIONAL,
        PQTH_ALGORITHM_KIND_KEY_AGREEMENT,
        "RFC 7748",
        "X25519",
        PQTH_X25519_ALGORITHM_BACKEND,
        NULL,
        false
    },
    {
        PQTH_ALGORITHM_ID_MLKEM512,
        PQTH_ALGORITHM_NAME_MLKEM512,
        "ML-KEM-512",
        PQTH_SECURITY_CATEGORY_POST_QUANTUM,
        PQTH_ALGORITHM_KIND_KEM,
        "FIPS 203",
        "ML-KEM-512",
        NULL,
        PQTH_MLKEM512_ALGORITHM_BACKEND,
        false
    }
};

static int text_equal(const char *left, const char *right)
{
    return left != NULL && right != NULL && strcmp(left, right) == 0;
}

static int classical_operations_complete(
    const pqth_classical_backend *backend)
{
    return backend != NULL &&
        backend->provider_id != NULL &&
        backend->keypair_generate != NULL &&
        backend->public_export != NULL &&
        backend->public_validate != NULL &&
        backend->encapsulate != NULL &&
        backend->decapsulate != NULL &&
        backend->key_destroy != NULL;
}

static int kem_operations_complete(
    const pqth_kem_backend *backend)
{
    return backend != NULL &&
        backend->provider_id != NULL &&
        backend->keypair_generate != NULL &&
        backend->encapsulate != NULL &&
        backend->decapsulate != NULL;
}

size_t pqth_algorithm_count(void)
{
    return sizeof(algorithms) / sizeof(algorithms[0]);
}

const pqth_algorithm *pqth_algorithm_at(size_t index)
{
    if (index >= pqth_algorithm_count()) {
        return NULL;
    }

    return &algorithms[index];
}

const pqth_algorithm *pqth_algorithm_lookup(uint32_t stable_id)
{
    size_t index;

    for (index = 0U; index < pqth_algorithm_count(); index++) {
        if (algorithms[index].stable_id == stable_id) {
            return &algorithms[index];
        }
    }

    return NULL;
}

const pqth_algorithm *pqth_algorithm_lookup_name(
    const char *canonical_name)
{
    size_t index;

    if (canonical_name == NULL) {
        return NULL;
    }

    for (index = 0U; index < pqth_algorithm_count(); index++) {
        if (text_equal(
                algorithms[index].canonical_name,
                canonical_name)) {
            return &algorithms[index];
        }
    }

    return NULL;
}

pqth_status pqth_algorithm_validate_provider(
    const pqth_algorithm *algorithm)
{
    const pqth_classical_backend *classical;
    const pqth_kem_backend *kem;

    if (algorithm == NULL) {
        return PQTH_STATUS_INVALID_ARGUMENT;
    }

    if (algorithm->experimental) {
        return PQTH_STATUS_BLOCKED;
    }

    switch (algorithm->stable_id) {
    case PQTH_ALGORITHM_ID_P256:
        if (!text_equal(
                algorithm->canonical_name,
                PQTH_ALGORITHM_NAME_P256) ||
            !text_equal(algorithm->display_name, "P-256") ||
            algorithm->security_category !=
                PQTH_SECURITY_CATEGORY_TRADITIONAL ||
            algorithm->algorithm_kind !=
                PQTH_ALGORITHM_KIND_KEY_AGREEMENT) {
            return PQTH_STATUS_UNSUPPORTED;
        }

        classical = algorithm->classical_backend;

        if (!classical_operations_complete(classical)) {
            return PQTH_STATUS_UNSUPPORTED;
        }

        if (!text_equal(
                classical->mechanism_id,
                PQTH_MECHANISM_P256_ECDH) ||
            classical->mechanism_type !=
                PQTH_CLASSICAL_AGREEMENT_BACKED ||
            classical->secret_length != 32U ||
            classical->encapsulation_length != 65U ||
            algorithm->kem_backend != NULL) {
            return PQTH_STATUS_UNSUPPORTED;
        }

        return PQTH_STATUS_PASS;

    case PQTH_ALGORITHM_ID_X25519:
        if (!text_equal(
                algorithm->canonical_name,
                PQTH_ALGORITHM_NAME_X25519) ||
            !text_equal(algorithm->display_name, "X25519") ||
            algorithm->security_category !=
                PQTH_SECURITY_CATEGORY_TRADITIONAL ||
            algorithm->algorithm_kind !=
                PQTH_ALGORITHM_KIND_KEY_AGREEMENT) {
            return PQTH_STATUS_UNSUPPORTED;
        }

        classical = algorithm->classical_backend;

        if (!classical_operations_complete(classical)) {
            return PQTH_STATUS_UNSUPPORTED;
        }

        if (!text_equal(
                classical->mechanism_id,
                PQTH_MECHANISM_X25519) ||
            classical->mechanism_type !=
                PQTH_CLASSICAL_AGREEMENT_BACKED ||
            classical->secret_length != 32U ||
            classical->encapsulation_length != 32U ||
            algorithm->kem_backend != NULL) {
            return PQTH_STATUS_UNSUPPORTED;
        }

        return PQTH_STATUS_PASS;

    case PQTH_ALGORITHM_ID_MLKEM512:
        if (!text_equal(
                algorithm->canonical_name,
                PQTH_ALGORITHM_NAME_MLKEM512) ||
            !text_equal(algorithm->display_name, "ML-KEM-512") ||
            algorithm->security_category !=
                PQTH_SECURITY_CATEGORY_POST_QUANTUM ||
            algorithm->algorithm_kind !=
                PQTH_ALGORITHM_KIND_KEM) {
            return PQTH_STATUS_UNSUPPORTED;
        }

        kem = algorithm->kem_backend;

        if (!kem_operations_complete(kem)) {
            return PQTH_STATUS_UNSUPPORTED;
        }

        if (!text_equal(
                kem->mechanism_id,
                PQTH_MECHANISM_MLKEM512) ||
            kem->public_key_length != 800U ||
            kem->secret_key_length != 1632U ||
            kem->ciphertext_length != 768U ||
            kem->shared_secret_length != 32U ||
            algorithm->classical_backend != NULL) {
            return PQTH_STATUS_UNSUPPORTED;
        }

        return PQTH_STATUS_PASS;

    default:
        return PQTH_STATUS_UNSUPPORTED;
    }
}
