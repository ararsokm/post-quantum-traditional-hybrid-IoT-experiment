#include "pqth/suite_combiner.h"
#include <errno.h>
#include <string.h>
const pqth_combiner pqth_catkdf_sha256_combiner = { PQTH_COMBINER_CATKDF_SHA256 };
const pqth_combiner pqth_caskdf_sha256_2round_combiner = { PQTH_COMBINER_CASKDF_SHA256_2ROUND };
static pqth_status map_result(int result)
{
    if (result == 0) {
        return PQTH_STATUS_PASS;
    }
    if (result == -EINVAL) {
        return PQTH_STATUS_INVALID_ARGUMENT;
    }
    if (result == -EMSGSIZE) {
        return PQTH_STATUS_BUFFER_TOO_SMALL;
    }
    if (result == -ENOTSUP) {
        return PQTH_STATUS_UNSUPPORTED;
    }
    return PQTH_STATUS_PROVIDER_ERROR;
}
static pqth_status validate_suite(uint32_t id, pqth_combiner_kind kind) { const pqth_suite *suite=pqth_suite_lookup(id); if (suite==NULL) return PQTH_STATUS_UNSUPPORTED; if (suite->experimental) return PQTH_STATUS_BLOCKED; if (suite->combiner==NULL || suite->combiner->kind!=kind) return PQTH_STATUS_UNSUPPORTED; return PQTH_STATUS_PASS; }
pqth_status pqth_suite_catkdf_derive(uint32_t id, const struct pqth_crypto_backend *backend, const struct pqth_suite_catkdf_input *in, uint8_t *out, size_t out_len) { pqth_status s; if (out!=NULL && out_len!=0U) memset(out,0,out_len); if (backend==NULL || in==NULL || out==NULL || out_len==0U) return PQTH_STATUS_INVALID_ARGUMENT; s=validate_suite(id,PQTH_COMBINER_CATKDF_SHA256); if (s!=PQTH_STATUS_PASS) return s; return map_result(pqth_catkdf_sha256(backend,in->psk,in->psk_length,in->classical_secret,in->classical_length,in->pq_secret,in->pq_length,in->label,in->label_length,in->context,in->context_length,out,out_len)); }
pqth_status pqth_suite_caskdf_derive(uint32_t id, const struct pqth_crypto_backend *backend, const struct pqth_suite_caskdf_input *in, struct pqth_caskdf_outputs *out) { pqth_status s; if (out!=NULL) memset(out,0,sizeof(*out)); if (backend==NULL || in==NULL || out==NULL) return PQTH_STATUS_INVALID_ARGUMENT; s=validate_suite(id,PQTH_COMBINER_CASKDF_SHA256_2ROUND); if (s!=PQTH_STATUS_PASS) return s; return map_result(pqth_caskdf_sha256_2round(backend,in->psk,in->psk_length,in->k1,in->k1_length,in->k2,in->k2_length,in->ma1,in->ma1_length,in->mb1,in->mb1_length,in->ma2,in->ma2_length,in->mb2,in->mb2_length,in->label1,in->label1_length,in->label2,in->label2_length,in->info1,in->info1_length,in->info2,in->info2_length,out)); }
