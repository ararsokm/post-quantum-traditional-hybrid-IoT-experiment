/* SPDX-License-Identifier: Apache-2.0 */
#ifndef PQTH_PROVIDER_OPERATION_H
#define PQTH_PROVIDER_OPERATION_H
#include "pqth/provider_capability.h"
#include "pqth/result.h"
pqth_status pqth_provider_probe(const pqth_classical_backend *classical, const pqth_kem_backend *kem, pqth_result *result);
pqth_status pqth_classical_keypair_call(const pqth_classical_backend *backend, void *ctx, uint32_t *handle, pqth_result *result);
pqth_status pqth_classical_public_export_call(const pqth_classical_backend *backend, void *ctx, uint32_t key_handle, pqth_mut_bytes *public_key, pqth_result *result);
pqth_status pqth_classical_public_validate_call(const pqth_classical_backend *backend, void *ctx, pqth_bytes public_key, pqth_result *result);
pqth_status pqth_classical_encapsulate_call(const pqth_classical_backend *backend, void *ctx, pqth_bytes recipient_public, pqth_bytes domain_label, pqth_mut_bytes *encapsulation, pqth_mut_bytes *secret, pqth_result *result);
pqth_status pqth_classical_decapsulate_call(const pqth_classical_backend *backend, void *ctx, uint32_t recipient_key_handle, pqth_bytes domain_label, pqth_bytes encapsulation, pqth_mut_bytes *secret, pqth_result *result);
pqth_status pqth_classical_key_destroy_call(const pqth_classical_backend *backend, void *ctx, uint32_t key_handle, pqth_result *result);
pqth_status pqth_kem_keypair_call(const pqth_kem_backend *backend, void *ctx, pqth_mut_bytes *public_key, pqth_mut_bytes *secret_key, pqth_result *result);
pqth_status pqth_kem_encapsulate_call(const pqth_kem_backend *backend, void *ctx, pqth_bytes public_key, pqth_mut_bytes *ciphertext, pqth_mut_bytes *secret, pqth_result *result);
pqth_status pqth_kem_decapsulate_call(const pqth_kem_backend *backend, void *ctx, pqth_bytes secret_key, pqth_bytes ciphertext, pqth_mut_bytes *secret, pqth_result *result);
#endif
