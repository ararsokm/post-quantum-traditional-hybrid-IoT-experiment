/* SPDX-License-Identifier: Apache-2.0 */
#include "pqth/policy.h"
#include "pqth/suite_combiner.h"
#include "pqth/zeroization.h"
#include <assert.h>
#include <string.h>
int main(void) {
    unsigned char secret[32]; const char *reason=0; const pqth_suite *rsa; pqth_policy p={0};
    memset(secret,0xA5,sizeof(secret)); pqth_secure_zero(secret,sizeof(secret));
    for (size_t i=0;i<sizeof(secret);++i) assert(secret[i]==0);
    assert(pqth_suite_count()==6U);
    assert(pqth_suite_lookup(4097U)!=0); assert(pqth_suite_lookup(0U)==0);
    rsa=pqth_suite_lookup(RSA2048_OAEP_MLKEM512_CATKDF); assert(rsa!=0 && rsa->experimental);
    assert(pqth_policy_allow(&p,rsa,&reason)==PQTH_STATUS_BLOCKED);
    p.permit_experimental=true;
    assert(pqth_policy_allow(&p,rsa,&reason)==PQTH_STATUS_PASS);
    return 0;
}
