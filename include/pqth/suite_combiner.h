#ifndef PQTH_SUITE_COMBINER_H
#define PQTH_SUITE_COMBINER_H
#include "pqth/status.h"
#include "pqth/suite.h"
#define PQTH_SUITE_ID_P256_MLKEM512_CATKDF 4097U
#define PQTH_SUITE_ID_P256_MLKEM512_CASKDF 4098U
#define PQTH_SUITE_ID_X25519_MLKEM512_CATKDF 4353U
#define PQTH_SUITE_ID_X25519_MLKEM512_CASKDF 4354U
#define RSA2048_OAEP_MLKEM512_CATKDF 0xFFFF0001U
#define RSA2048_OAEP_MLKEM512_CASKDF 0xFFFF0002U
struct pqth_suite_catkdf_input { const uint8_t *psk; size_t psk_length; const uint8_t *classical_secret; size_t classical_length; const uint8_t *pq_secret; size_t pq_length; const uint8_t *label; size_t label_length; const uint8_t *context; size_t context_length; };
struct pqth_suite_caskdf_input { const uint8_t *psk; size_t psk_length; const uint8_t *k1; size_t k1_length; const uint8_t *k2; size_t k2_length; const uint8_t *ma1; size_t ma1_length; const uint8_t *mb1; size_t mb1_length; const uint8_t *ma2; size_t ma2_length; const uint8_t *mb2; size_t mb2_length; const uint8_t *label1; size_t label1_length; const uint8_t *label2; size_t label2_length; const uint8_t *info1; size_t info1_length; const uint8_t *info2; size_t info2_length; };
extern const pqth_combiner pqth_catkdf_sha256_combiner;
extern const pqth_combiner pqth_caskdf_sha256_2round_combiner;
pqth_status pqth_suite_catkdf_derive(uint32_t stable_id, const struct pqth_crypto_backend *backend, const struct pqth_suite_catkdf_input *input, uint8_t *output, size_t output_length);
pqth_status pqth_suite_caskdf_derive(uint32_t stable_id, const struct pqth_crypto_backend *backend, const struct pqth_suite_caskdf_input *input, struct pqth_caskdf_outputs *outputs);
#endif
