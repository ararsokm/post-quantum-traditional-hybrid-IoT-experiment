#ifndef PQTH_COMBINER_H
#define PQTH_COMBINER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PQTH_SHA256_BYTES 32U
#define PQTH_CASKDF_OUTPUT_BYTES 32U
#define PQTH_CATKDF_IKM_PARTS 3U
#define PQTH_CAHB_HASH_PARTS 6U

struct pqth_byte_span {
    const uint8_t *data;
    size_t length;
};

typedef enum {
    PQTH_COMBINER_CATKDF_SHA256 = 1,
    PQTH_COMBINER_CASKDF_SHA256_2ROUND = 2
} pqth_combiner_kind;

typedef struct {
    pqth_combiner_kind kind;
} pqth_combiner;

struct pqth_crypto_backend {
    int (*sha256_spans)(const struct pqth_byte_span *spans,
                        size_t span_count,
                        uint8_t output[PQTH_SHA256_BYTES]);
    int (*hmac_sha256)(const uint8_t *key, size_t key_length,
                       const uint8_t *input, size_t input_length,
                       uint8_t output[PQTH_SHA256_BYTES]);
    int (*hkdf_sha256_spans)(const struct pqth_byte_span *ikm_spans,
                             size_t ikm_span_count,
                             const uint8_t *salt, size_t salt_length,
                             const uint8_t *info, size_t info_length,
                             uint8_t *output, size_t output_length);
    void (*secure_zero)(void *buffer, size_t length);
};

struct pqth_caskdf_outputs {
    uint8_t chain_secret1[PQTH_CASKDF_OUTPUT_BYTES];
    uint8_t chain_secret2[PQTH_CASKDF_OUTPUT_BYTES];
    uint8_t key_material1[PQTH_CASKDF_OUTPUT_BYTES];
    uint8_t key_material2[PQTH_CASKDF_OUTPUT_BYTES];
};

int pqth_catkdf_sha256(const struct pqth_crypto_backend *backend,
                       const uint8_t *psk, size_t psk_length,
                       const uint8_t *classical_secret,
                       size_t classical_length,
                       const uint8_t *pq_secret, size_t pq_length,
                       const uint8_t *label, size_t label_length,
                       const uint8_t *context, size_t context_length,
                       uint8_t *output, size_t output_length);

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
                       struct pqth_caskdf_outputs *outputs);

#ifdef __cplusplus
}
#endif
#endif
