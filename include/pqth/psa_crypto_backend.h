#ifndef PQTH_PSA_CRYPTO_BACKEND_H
#define PQTH_PSA_CRYPTO_BACKEND_H

#include "pqth/combiner.h"

int pqth_psa_crypto_backend_init(void);
const struct pqth_crypto_backend *pqth_psa_crypto_backend(void);

#endif
