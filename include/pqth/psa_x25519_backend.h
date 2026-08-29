/* SPDX-License-Identifier: Apache-2.0 */
#ifndef PQTH_PSA_X25519_BACKEND_H
#define PQTH_PSA_X25519_BACKEND_H

#include "pqth/classical_backend.h"

pqth_status pqth_psa_x25519_status_to_pqth_status(int32_t status);
extern const pqth_classical_backend pqth_psa_x25519_backend_descriptor;
const pqth_classical_backend *pqth_psa_x25519_backend(void);

#endif
