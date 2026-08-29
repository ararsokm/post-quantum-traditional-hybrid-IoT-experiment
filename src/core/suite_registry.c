/* SPDX-License-Identifier: Apache-2.0 */
#include "pqth/suite.h"
#include "pqth/suite_combiner.h"
#if defined(PQTH_ENABLE_PSA_P256_BACKEND)
#include "pqth/psa_p256_backend.h"
#define PQTH_P256_BACKEND (&pqth_psa_p256_backend_descriptor)
#else
#define PQTH_P256_BACKEND 0
#endif
#if defined(PQTH_ENABLE_MLKEM512_NATIVE_BACKEND)
#include "pqth/mlkem512_native_backend.h"
#define PQTH_MLKEM512_BACKEND (&pqth_mlkem512_native_backend_descriptor)
#else
#define PQTH_MLKEM512_BACKEND 0
#endif
#if defined(PQTH_ENABLE_PSA_X25519_BACKEND)
#include "pqth/psa_x25519_backend.h"
#define PQTH_X25519_BACKEND (&pqth_psa_x25519_backend_descriptor)
#else
#define PQTH_X25519_BACKEND 0
#endif
/* Provider bindings remain compile-time gated until their platform gates pass. */
static const pqth_suite suites[] = {
 {4097U,"hybrid_p256_mlkem512_catkdf",PQTH_P256_BACKEND,PQTH_MLKEM512_BACKEND,&pqth_catkdf_sha256_combiner,PQTH_STANDARDS_ETSI_PARTIAL,false},
 {4098U,"hybrid_p256_mlkem512_caskdf",PQTH_P256_BACKEND,PQTH_MLKEM512_BACKEND,&pqth_caskdf_sha256_2round_combiner,PQTH_STANDARDS_ETSI_PARTIAL,false},
 {4353U,"hybrid_x25519_mlkem512_catkdf",PQTH_X25519_BACKEND,PQTH_MLKEM512_BACKEND,&pqth_catkdf_sha256_combiner,PQTH_STANDARDS_ETSI_PARTIAL,false},
 {4354U,"hybrid_x25519_mlkem512_caskdf",PQTH_X25519_BACKEND,PQTH_MLKEM512_BACKEND,&pqth_caskdf_sha256_2round_combiner,PQTH_STANDARDS_ETSI_PARTIAL,false},
 {RSA2048_OAEP_MLKEM512_CATKDF,"rsa2048_oaep_mlkem512_catkdf",0,0,&pqth_catkdf_sha256_combiner,PQTH_STANDARDS_PROJECT_PROFILE,true},
 {RSA2048_OAEP_MLKEM512_CASKDF,"rsa2048_oaep_mlkem512_caskdf",0,0,&pqth_caskdf_sha256_2round_combiner,PQTH_STANDARDS_PROJECT_PROFILE,true},
};
size_t pqth_suite_count(void) { return sizeof(suites)/sizeof(suites[0]); }
const pqth_suite *pqth_suite_lookup(uint32_t id) {
    size_t i; for (i=0; i<pqth_suite_count(); ++i) if (suites[i].stable_id==id) return &suites[i];
    return 0;
}
