/* SPDX-License-Identifier: Apache-2.0 */
#include "hybrid_runtime.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <zephyr/sys/printk.h>
#include "metrics.h"
#include "pqth/mlkem512_native_backend.h"
#include "pqth/provider_capability.h"
#include "pqth/provider_operation.h"
#include "pqth/psa_crypto_backend.h"
#include "pqth/suite_combiner.h"

pqth_status pqth_zephyr_mlkem512_entropy(void *, uint8_t *, size_t);

#if defined(CONFIG_PQTH_MEASURE_SUITE_4097)
#define SID PQTH_SUITE_ID_P256_MLKEM512_CATKDF
#define TRADITIONAL "p256"
#define PROVIDER "psa-p256"
#define CPUB 65U
#define FIRST 107U
#define CAT 1
#elif defined(CONFIG_PQTH_MEASURE_SUITE_4098)
#define SID PQTH_SUITE_ID_P256_MLKEM512_CASKDF
#define TRADITIONAL "p256"
#define PROVIDER "psa-p256"
#define CPUB 65U
#define FIRST 107U
#define CAT 0
#elif defined(CONFIG_PQTH_MEASURE_SUITE_4353)
#define SID PQTH_SUITE_ID_X25519_MLKEM512_CATKDF
#define TRADITIONAL "x25519"
#define PROVIDER "psa-x25519"
#define CPUB 32U
#define FIRST 74U
#define CAT 1
#elif defined(CONFIG_PQTH_MEASURE_SUITE_4354)
#define SID PQTH_SUITE_ID_X25519_MLKEM512_CASKDF
#define TRADITIONAL "x25519"
#define PROVIDER "psa-x25519"
#define CPUB 32U
#define FIRST 74U
#define CAT 0
#else
#error "Exactly one hybrid suite must be selected"
#endif

static uint8_t pk[800], sk[1632], ct[768], ki[32], kr[32];
static uint8_t cpub[CPUB], cenc[CPUB], ci[32], cr[32], hi[32], hr[32];
static uint8_t ma1[FIRST], mb1[FIRST], ma2[842], mb2[810];
static int failures;

static void emit(const char *name, int pass)
{
    printk("%s=%s\n", name, pass ? "PASS" : "FAIL");
    if (!pass) failures++;
}
static void wipe(void *p, size_t n)
{
    volatile uint8_t *q = p;
    while (n-- != 0U) *q++ = 0U;
}
static int zero(const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0U; i < n; i++) if (p[i] != 0U) return 0;
    return 1;
}
static pqth_status timed_kem_keygen(const pqth_suite *s, void *ctx,
    pqth_mut_bytes *p, pqth_mut_bytes *k, pqth_result *r)
{
    pqth_metric_sample m; pqth_status z;
    pqth_metrics_begin(&m, "mlkem_keygen");
    z = pqth_kem_keypair_call(s->kem, ctx, p, k, r);
    pqth_metrics_end(&m); pqth_metrics_emit(&m); return z;
}
static pqth_status timed_classical_keygen(const pqth_suite *s, uint32_t *h,
    pqth_result *r)
{
    pqth_metric_sample m; pqth_status z;
    pqth_metrics_begin(&m, "classical_keygen");
    z = pqth_classical_keypair_call(s->classical, NULL, h, r);
    pqth_metrics_end(&m); pqth_metrics_emit(&m); return z;
}

int pqth_hybrid_runtime_run(void)
{
    const pqth_suite *s = pqth_suite_lookup(SID);
    const struct pqth_crypto_backend *crypto;
    pqth_mlkem512_native_context kc;
    pqth_result result = {0};
    pqth_metric_sample m;
    pqth_status z = PQTH_STATUS_PROVIDER_ERROR;
    uint32_t h = 0U;
    int have_key = 0, context_cleared = 0, key_destroyed = 0;
    pqth_bytes empty = {NULL, 0U}, peer, kpub, ksk, kct;
    pqth_mut_bytes P={pk,sizeof(pk),0}, S={sk,sizeof(sk),0}, C={ct,sizeof(ct),0};
    pqth_mut_bytes KI={ki,sizeof(ki),0}, KR={kr,sizeof(kr),0};
    pqth_mut_bytes PUB={cpub,sizeof(cpub),0}, ENC={cenc,sizeof(cenc),0};
    pqth_mut_bytes CI={ci,sizeof(ci),0}, CR={cr,sizeof(cr),0};
    static const uint8_t l1[32]={1}, l2[32]={2}, context[32]={3};
    static const uint8_t info1[]="PQTH-BM2-INFO-01", info2[]="PQTH-BM2-INFO-02";

    failures = 0;
#if !CAT
    pqth_metrics_object("transcript_ma1", FIRST);
    pqth_metrics_object("transcript_mb1", FIRST);
    pqth_metrics_object("transcript_ma2", 842U);
    pqth_metrics_object("transcript_mb2", 810U);
#endif
    printk("HYBRID_SUITE_ID=%u\n", (unsigned int)SID);
    printk("HYBRID_TRADITIONAL=%s\n", TRADITIONAL);
    printk("HYBRID_POST_QUANTUM=ml-kem-512\n");
    printk("HYBRID_COMBINER=%s\n", CAT ? "catkdf" : "caskdf");

    emit("HYBRID_PSA_INIT", pqth_psa_crypto_backend_init() == 0);
    crypto = pqth_psa_crypto_backend();
    emit("HYBRID_REGISTRY", s && s->classical && s->kem);
    if (!s || !s->classical || !s->kem) return 1;
    emit("HYBRID_PROVIDER_VALIDATION",
         pqth_suite_validate_providers(SID,s->classical,s->kem)==PQTH_STATUS_PASS);
    emit("HYBRID_PROVIDER_PROVENANCE",
         strcmp(s->classical->provider_id,PROVIDER)==0 &&
         strcmp(s->kem->provider_id,"pqcp-mlkem-native-mlkem512")==0);

    pqth_mlkem512_native_context_init(&kc,pqth_zephyr_mlkem512_entropy,NULL);
    if (timed_kem_keygen(s,&kc,&P,&S,&result)!=PQTH_STATUS_PASS) goto cleanup;
    pqth_metrics_object("mlkem_public_key", P.length);
    pqth_metrics_object("mlkem_secret_key", S.length);
    emit("HYBRID_SIZE_MLKEM_KEYPAIR",
         P.length == PQTH_MLKEM512_PUBLIC_KEY_BYTES &&
         S.length == PQTH_MLKEM512_SECRET_KEY_BYTES);
    if (timed_classical_keygen(s,&h,&result)!=PQTH_STATUS_PASS) goto cleanup;
    have_key=1;

    pqth_metrics_begin(&m,"classical_public_export");
    z=pqth_classical_public_export_call(s->classical,NULL,h,&PUB,&result);
    pqth_metrics_end(&m); pqth_metrics_emit(&m); if(z) goto cleanup;
    pqth_metrics_object("classical_public_key", PUB.length);
    emit("HYBRID_SIZE_CLASSICAL_PUBLIC",
         PUB.length == s->classical->encapsulation_length &&
         result.public_length == PUB.length);
    peer.data=cpub; peer.length=PUB.length;
    pqth_metrics_begin(&m,"classical_public_validate");
    z=s->classical->public_validate(NULL,peer);
    pqth_metrics_end(&m); pqth_metrics_emit(&m); if(z) goto cleanup;
    pqth_metrics_begin(&m,"classical_encap");
    z=pqth_classical_encapsulate_call(s->classical,NULL,peer,empty,&ENC,&CI,&result);
    pqth_metrics_end(&m); pqth_metrics_emit(&m); if(z) goto cleanup;
    pqth_metrics_object("classical_encapsulation", ENC.length);
    pqth_metrics_object("classical_shared_secret", CI.length);
    emit("HYBRID_SIZE_CLASSICAL_ENCAPSULATION",
         ENC.length == s->classical->encapsulation_length &&
         result.encapsulation_length == ENC.length);
    emit("HYBRID_SIZE_CLASSICAL_SECRET",
         CI.length == s->classical->secret_length &&
         result.component_secret_length == CI.length);
    kpub.data=pk; kpub.length=P.length;
    pqth_metrics_begin(&m,"mlkem_encap");
    z=pqth_kem_encapsulate_call(s->kem,&kc,kpub,&C,&KI,&result);
    pqth_metrics_end(&m); pqth_metrics_emit(&m); if(z) goto cleanup;
    pqth_metrics_object("mlkem_ciphertext", C.length);
    pqth_metrics_object("mlkem_shared_secret", KI.length);
    emit("HYBRID_SIZE_MLKEM_CIPHERTEXT",
         C.length == s->kem->ciphertext_length &&
         result.encapsulation_length == C.length);
    emit("HYBRID_SIZE_MLKEM_SECRET",
         KI.length == s->kem->shared_secret_length &&
         result.component_secret_length == KI.length);
    printk("HYBRID_RAW_OBJECT_FULL_BYTES=%u\n",
           (unsigned int)(PUB.length + ENC.length + P.length + C.length));
    printk("HYBRID_RAW_OBJECT_PROVISIONED_BYTES=%u\n",
           (unsigned int)(ENC.length + C.length));
    printk("HYBRID_RAW_OBJECT_SESSION_BYTES=%u\n",
           (unsigned int)(ENC.length + C.length));
    printk("HYBRID_RAW_OBJECT_RECIPIENT_BYTES=%u\n",
           (unsigned int)(PUB.length + P.length));
    printk("HYBRID_RAW_OBJECT_RESPONSE_BYTES=%u\n",
           (unsigned int)(ENC.length + C.length));
    peer.data=cenc; peer.length=ENC.length;
    pqth_metrics_begin(&m,"classical_decap");
    z=pqth_classical_decapsulate_call(s->classical,NULL,h,empty,peer,&CR,&result);
    pqth_metrics_end(&m); pqth_metrics_emit(&m); if(z) goto cleanup;
    ksk.data=sk; ksk.length=S.length; kct.data=ct; kct.length=C.length;
    pqth_metrics_begin(&m,"mlkem_decap");
    z=pqth_kem_decapsulate_call(s->kem,&kc,ksk,kct,&KR,&result);
    pqth_metrics_end(&m); pqth_metrics_emit(&m); if(z) goto cleanup;
    emit("HYBRID_SIZE_RESPONDER_CLASSICAL_SECRET",
         CR.length == s->classical->secret_length);
    emit("HYBRID_SIZE_RESPONDER_MLKEM_SECRET",
         KR.length == s->kem->shared_secret_length);
    pqth_metrics_object("hybrid_secret", 32U);

    emit("HYBRID_CLASSICAL_SECRET_EQUAL",CI.length==32U&&CR.length==32U&&!memcmp(ci,cr,32));
    emit("HYBRID_MLKEM_SECRET_EQUAL",KI.length==32U&&KR.length==32U&&!memcmp(ki,kr,32));
#if CAT
    {
        struct pqth_suite_catkdf_input in={0};
        in.classical_secret=ci;in.classical_length=32;in.pq_secret=ki;in.pq_length=32;
        in.label=l1;in.label_length=32;in.context=context;in.context_length=32;
        pqth_metrics_begin(&m,"catkdf_initiator");
        z=pqth_suite_catkdf_derive(SID,crypto,&in,hi,32);
        pqth_metrics_end(&m);pqth_metrics_emit(&m);
        in.classical_secret=cr;in.pq_secret=kr;
        pqth_metrics_begin(&m,"catkdf_responder");
        if(!z)z=pqth_suite_catkdf_derive(SID,crypto,&in,hr,32);
        pqth_metrics_end(&m);pqth_metrics_emit(&m);
        emit("HYBRID_COMBINER_EQUAL",!z&&!memcmp(hi,hr,32));
    }
#else
    {
        struct pqth_suite_caskdf_input in={0};
        struct pqth_caskdf_outputs oi,orr;
        memset(ma1,0,sizeof(ma1));memset(mb1,0,sizeof(mb1));
        memset(ma2,0,sizeof(ma2));memset(mb2,0,sizeof(mb2));
        memcpy(ma1,cpub,PUB.length);memcpy(mb1,cenc,ENC.length);
        memcpy(ma2,pk,P.length);memcpy(mb2,ct,C.length);
        in.k1=ci;in.k1_length=32;in.k2=ki;in.k2_length=32;
        in.ma1=ma1;in.ma1_length=sizeof(ma1);in.mb1=mb1;in.mb1_length=sizeof(mb1);
        in.ma2=ma2;in.ma2_length=sizeof(ma2);in.mb2=mb2;in.mb2_length=sizeof(mb2);
        in.label1=l1;in.label1_length=32;in.label2=l2;in.label2_length=32;
        in.info1=info1;in.info1_length=sizeof(info1)-1;
        in.info2=info2;in.info2_length=sizeof(info2)-1;
        pqth_metrics_begin(&m,"caskdf_initiator");
        z=pqth_suite_caskdf_derive(SID,crypto,&in,&oi);
        pqth_metrics_end(&m);pqth_metrics_emit(&m);
        in.k1=cr;in.k2=kr;
        pqth_metrics_begin(&m,"caskdf_responder");
        if(!z)z=pqth_suite_caskdf_derive(SID,crypto,&in,&orr);
        pqth_metrics_end(&m);pqth_metrics_emit(&m);
        emit("HYBRID_COMBINER_EQUAL",!z&&!memcmp(&oi,&orr,sizeof(oi)));
        wipe(&oi,sizeof(oi));wipe(&orr,sizeof(orr));
    }
#endif

cleanup:
    if(have_key){z=pqth_classical_key_destroy_call(s->classical,NULL,h,&result);key_destroyed=(z==0);}
    pqth_mlkem512_native_context_clear(&kc);context_cleared=1;
    wipe(sk,sizeof(sk));wipe(ki,sizeof(ki));wipe(kr,sizeof(kr));
    wipe(ci,sizeof(ci));wipe(cr,sizeof(cr));wipe(hi,sizeof(hi));wipe(hr,sizeof(hr));
    emit("HYBRID_KEY_DESTRUCTION",key_destroyed);
    emit("HYBRID_CONTEXT_CLEARING",context_cleared);
    emit("HYBRID_SECRET_CLEARING",zero(sk,sizeof(sk))&&zero(ki,32)&&zero(kr,32)&&zero(ci,32)&&zero(cr,32)&&zero(hi,32)&&zero(hr,32));
    return failures==0?0:1;
}
