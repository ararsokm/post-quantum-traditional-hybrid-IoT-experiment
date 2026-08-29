#include "pqth/combiner.h"

#include <errno.h>
#include <string.h>

int pqth_catkdf_sha256(const struct pqth_crypto_backend *backend,
                       const uint8_t *psk, size_t psk_length,
                       const uint8_t *classical_secret,
                       size_t classical_length,
                       const uint8_t *pq_secret, size_t pq_length,
                       const uint8_t *label, size_t label_length,
                       const uint8_t *context, size_t context_length,
                       uint8_t *output, size_t output_length)
{
    struct pqth_byte_span ikm[PQTH_CATKDF_IKM_PARTS];
    int status;

    if (output != NULL && output_length != 0U) {
        memset(output, 0, output_length);
    }
    if (backend == NULL || backend->hkdf_sha256_spans == NULL ||
        output == NULL) {
        return -EINVAL;
    }
    if ((psk == NULL && psk_length != 0U) ||
        classical_secret == NULL || pq_secret == NULL ||
        label == NULL || context == NULL) {
        return -EINVAL;
    }
    if (classical_length == 0U || pq_length == 0U ||
        label_length == 0U || context_length == 0U ||
        output_length == 0U || output_length > 8160U) {
        return -EINVAL;
    }

    ikm[0].data = psk;
    ikm[0].length = psk_length;
    ikm[1].data = classical_secret;
    ikm[1].length = classical_length;
    ikm[2].data = pq_secret;
    ikm[2].length = pq_length;

    status = backend->hkdf_sha256_spans(
        ikm, PQTH_CATKDF_IKM_PARTS,
        label, label_length,
        context, context_length,
        output, output_length);
    if (status != 0) {
        memset(output, 0, output_length);
    }
    return status;
}
