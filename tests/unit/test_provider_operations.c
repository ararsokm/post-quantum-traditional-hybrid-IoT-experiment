/* SPDX-License-Identifier: Apache-2.0 */
#include "pqth/provider_operation.h"
#include <assert.h>
#include <string.h>
static pqth_status next=PQTH_STATUS_PASS;
static void write_out(pqth_mut_bytes *o,uint8_t v){if(o&&o->data){memset(o->data,v,o->capacity);o->length=o->capacity;}}
static pqth_status ck(void*x,uint32_t*h){(void)x;if(h)*h=7U;return next;}
static pqth_status kk(void*x,pqth_mut_bytes*p,pqth_mut_bytes*s){(void)x;write_out(p,1U);write_out(s,2U);return next;}
static pqth_status ke(void*x,pqth_bytes p,pqth_mut_bytes*c,pqth_mut_bytes*s){(void)x;(void)p;write_out(c,3U);write_out(s,4U);return next;}
static pqth_status kd(void*x,pqth_bytes k,pqth_bytes c,pqth_mut_bytes*s){(void)x;(void)k;(void)c;write_out(s,5U);return next;}
static int zero(const uint8_t*p,size_t n){size_t i;for(i=0U;i<n;i++)if(p[i]!=0U)return 0;return 1;}
int main(void){pqth_classical_backend cb={0};pqth_kem_backend kb={0};pqth_result r;uint32_t h=0U;uint8_t a[32],b[32];pqth_mut_bytes x={a,32U,0U},y={b,32U,0U};pqth_bytes e={0,0U};cb.mechanism_id=PQTH_MECHANISM_P256_ECDH;cb.provider_id="synthetic-classical";cb.keypair_generate=ck;kb.mechanism_id=PQTH_MECHANISM_MLKEM512;kb.provider_id="synthetic-kem";kb.keypair_generate=kk;kb.encapsulate=ke;kb.decapsulate=kd;assert(pqth_provider_probe(&cb,&kb,&r)==PQTH_STATUS_PASS);next=PQTH_STATUS_PROVIDER_ERROR;assert(pqth_classical_keypair_call(&cb,0,&h,&r)==PQTH_STATUS_PROVIDER_ERROR);assert(h==0U);next=PQTH_STATUS_BUFFER_TOO_SMALL;memset(a,0xa5,32U);memset(b,0xa5,32U);assert(pqth_kem_encapsulate_call(&kb,0,e,&x,&y,&r)==PQTH_STATUS_BUFFER_TOO_SMALL);assert(zero(a,32U)&&zero(b,32U)&&x.length==0U&&y.length==0U);assert(r.provider_status==PQTH_STATUS_BUFFER_TOO_SMALL);next=PQTH_STATUS_INVALID_ARGUMENT;memset(a,0xa5,32U);assert(pqth_kem_decapsulate_call(&kb,0,e,e,&x,&r)==PQTH_STATUS_INVALID_ARGUMENT);assert(zero(a,32U)&&x.length==0U);kb.encapsulate=0;assert(pqth_kem_encapsulate_call(&kb,0,e,&x,&y,&r)==PQTH_STATUS_UNSUPPORTED);assert(pqth_kem_keypair_call(0,0,&x,&y,&r)==PQTH_STATUS_INVALID_ARGUMENT);return 0;}
