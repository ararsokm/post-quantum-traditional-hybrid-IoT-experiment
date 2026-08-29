#ifndef PQTH_HOST_CRYPTO_BACKEND_H
#define PQTH_HOST_CRYPTO_BACKEND_H

#include "pqth/combiner.h"

const struct pqth_crypto_backend *pqth_host_crypto_backend(void);
void pqth_host_backend_reset(void);
void pqth_host_backend_fail_sha(int enabled);
void pqth_host_backend_fail_hmac(int enabled);
void pqth_host_backend_fail_hkdf(int enabled);
size_t pqth_host_backend_zero_calls(void);

#endif
