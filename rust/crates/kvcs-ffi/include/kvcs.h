/* SPDX-License-Identifier: Apache-2.0 */
#ifndef KVCS_H
#define KVCS_H
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct KvcsResult KvcsResult;
/* Borrow UTF-8 path and JSON bytes only for the duration of the call. */
KvcsResult *kvcs_v1_execute(const uint8_t *path, uint32_t path_len,
                           const uint8_t *input, uint32_t input_len);
/* Status 0 returns UTF-8 JSON; status 1 returns an ASCII error code. */
int32_t kvcs_v1_result_status(const KvcsResult *result);
/* Result bytes are read-only, not NUL-terminated, and valid until free. */
const uint8_t *kvcs_v1_result_data(const KvcsResult *result);
uint32_t kvcs_v1_result_len(const KvcsResult *result);
void kvcs_v1_result_free(KvcsResult *result);

#ifdef __cplusplus
}
#endif
#endif
