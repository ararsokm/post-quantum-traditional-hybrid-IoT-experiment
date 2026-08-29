/* SPDX-License-Identifier: Apache-2.0 */
#include "pqth/provider_capability.h"
#include "pqth/suite.h"
#include "pqth/suite_combiner.h"
#include <string.h>
static int eq(const char *a,const char *b){return a!=0&&b!=0&&strcmp(a,b)==0;}
static int cops(const pqth_classical_backend *b){return b->provider_id!=0&&b->keypair_generate!=0&&b->public_export!=0&&b->public_validate!=0&&b->encapsulate!=0&&b->decapsulate!=0&&b->key_destroy!=0;}
static int kops(const pqth_kem_backend *b){return b->provider_id!=0&&b->keypair_generate!=0&&b->encapsulate!=0&&b->decapsulate!=0;}
static int classical_ok(const pqth_classical_backend *b,const char *id,size_t enc){return eq(b->mechanism_id,id)&&b->mechanism_type==PQTH_CLASSICAL_AGREEMENT_BACKED&&b->secret_length==32U&&b->encapsulation_length==enc&&cops(b);}
static int kem_ok(const pqth_kem_backend *b){return eq(b->mechanism_id,PQTH_MECHANISM_MLKEM512)&&b->public_key_length==800U&&b->secret_key_length==1632U&&b->ciphertext_length==768U&&b->shared_secret_length==32U&&kops(b);}
pqth_status pqth_suite_validate_providers(uint32_t id,const pqth_classical_backend *c,const pqth_kem_backend *k){const pqth_suite *s=pqth_suite_lookup(id);int ok;if(s==0)return PQTH_STATUS_UNSUPPORTED;if(s->experimental)return PQTH_STATUS_BLOCKED;if(c==0||k==0)return PQTH_STATUS_UNSUPPORTED;switch(id){case PQTH_SUITE_ID_P256_MLKEM512_CATKDF:case PQTH_SUITE_ID_P256_MLKEM512_CASKDF:ok=classical_ok(c,PQTH_MECHANISM_P256_ECDH,65U);break;case PQTH_SUITE_ID_X25519_MLKEM512_CATKDF:case PQTH_SUITE_ID_X25519_MLKEM512_CASKDF:ok=classical_ok(c,PQTH_MECHANISM_X25519,32U);break;default:return PQTH_STATUS_UNSUPPORTED;}return ok&&kem_ok(k)&&s->combiner!=0?PQTH_STATUS_PASS:PQTH_STATUS_UNSUPPORTED;}
