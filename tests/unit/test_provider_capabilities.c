/* SPDX-License-Identifier: Apache-2.0 */
#include "pqth/provider_capability.h"
#include "pqth/suite_combiner.h"
#include <assert.h>
static pqth_status ck(void*x,uint32_t*h){(void)x;if(h)*h=1U;return h?PQTH_STATUS_PASS:PQTH_STATUS_INVALID_ARGUMENT;}
static pqth_status ce(void*x,uint32_t h,pqth_mut_bytes*p){(void)x;(void)h;return p?PQTH_STATUS_PASS:PQTH_STATUS_INVALID_ARGUMENT;}
static pqth_status cv(void*x,pqth_bytes p){(void)x;(void)p;return PQTH_STATUS_PASS;}
static pqth_status cc(void*x,pqth_bytes p,pqth_bytes l,pqth_mut_bytes*e,pqth_mut_bytes*s){(void)x;(void)p;(void)l;return e&&s?PQTH_STATUS_PASS:PQTH_STATUS_INVALID_ARGUMENT;}
static pqth_status cd(void*x,uint32_t h,pqth_bytes l,pqth_bytes e,pqth_mut_bytes*s){(void)x;(void)h;(void)l;(void)e;return s?PQTH_STATUS_PASS:PQTH_STATUS_INVALID_ARGUMENT;}
static pqth_status dd(void*x,uint32_t h){(void)x;(void)h;return PQTH_STATUS_PASS;}
static pqth_status kk(void*x,pqth_mut_bytes*p,pqth_mut_bytes*s){(void)x;return p&&s?PQTH_STATUS_PASS:PQTH_STATUS_INVALID_ARGUMENT;}
static pqth_status ke(void*x,pqth_bytes p,pqth_mut_bytes*c,pqth_mut_bytes*s){(void)x;(void)p;return c&&s?PQTH_STATUS_PASS:PQTH_STATUS_INVALID_ARGUMENT;}
static pqth_status kd(void*x,pqth_bytes k,pqth_bytes c,pqth_mut_bytes*s){(void)x;(void)k;(void)c;return s?PQTH_STATUS_PASS:PQTH_STATUS_INVALID_ARGUMENT;}
static pqth_classical_backend cb(const char*id,size_t e){pqth_classical_backend b={id,"synthetic",PQTH_CLASSICAL_AGREEMENT_BACKED,32U,e,ck,ce,cv,cc,cd,dd};return b;}
static pqth_kem_backend kb(void){pqth_kem_backend b={PQTH_MECHANISM_MLKEM512,"synthetic",800U,1632U,768U,32U,kk,ke,kd};return b;}
int main(void){pqth_classical_backend p=cb(PQTH_MECHANISM_P256_ECDH,65U),x=cb(PQTH_MECHANISM_X25519,32U),bad;pqth_kem_backend k=kb(),bk;assert(pqth_suite_validate_providers(4097U,&p,&k)==PQTH_STATUS_PASS);assert(pqth_suite_validate_providers(4098U,&p,&k)==PQTH_STATUS_PASS);assert(pqth_suite_validate_providers(4353U,&x,&k)==PQTH_STATUS_PASS);assert(pqth_suite_validate_providers(4354U,&x,&k)==PQTH_STATUS_PASS);assert(pqth_suite_validate_providers(0U,&p,&k)==PQTH_STATUS_UNSUPPORTED);assert(pqth_suite_validate_providers(RSA2048_OAEP_MLKEM512_CATKDF,&p,&k)==PQTH_STATUS_BLOCKED);assert(pqth_suite_validate_providers(4097U,0,&k)==PQTH_STATUS_UNSUPPORTED);assert(pqth_suite_validate_providers(4097U,&p,0)==PQTH_STATUS_UNSUPPORTED);assert(pqth_suite_validate_providers(4097U,&x,&k)==PQTH_STATUS_UNSUPPORTED);bad=p;bad.key_destroy=0;assert(pqth_suite_validate_providers(4097U,&bad,&k)==PQTH_STATUS_UNSUPPORTED);bk=k;bk.public_key_length--;assert(pqth_suite_validate_providers(4097U,&p,&bk)==PQTH_STATUS_UNSUPPORTED);bk=k;bk.decapsulate=0;assert(pqth_suite_validate_providers(4097U,&p,&bk)==PQTH_STATUS_UNSUPPORTED);return 0;}
