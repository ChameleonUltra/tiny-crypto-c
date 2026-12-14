/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/rsa.h>
#include "internal_ffi.h"

#if TC_ENABLE_RSA
typedef struct {
  TC_RSA_private_key key;
  TC_RSA_crt crt;
  TC_RSA_v15_options v15;
  TC_RSA_pss_options pss;
  TC_RSA_oaep_options oaep;
  size_t width;
} rsa_request;

static int key_count(uint32_t op, size_t count)
{
  switch (op) {
  case TC_FFI_RSA_ENCRYPT:
  case TC_FFI_RSA_PADDING:
    return count == 2;
  case TC_FFI_RSA_PRIVATE:
    return count == 3;
  case TC_FFI_RSA_VALIDATE:
  case TC_FFI_RSA_DERIVE_CRT:
    return count == 5;
  case TC_FFI_RSA_VALIDATE_CRT:
    return count == 8;
  case TC_FFI_RSA_SIGN_V15:
  case TC_FFI_RSA_SIGN_PSS:
  case TC_FFI_RSA_DECRYPT:
    return count == 5 || count == 8;
  default:
    return 0;
  }
}

static int32_t request_init(rsa_request* r, uint32_t op, const TC_FFI_bytes* key, size_t count,
                            uint32_t hash, uint32_t mgf, uint32_t salt, TC_FFI_bytes label,
                            TC_bytes input, const TC_FFI_entropy* entropy, const TC_bytes* writes,
                            size_t n)
{
  if (!key_count(op, count) || !key)
    return TC_FFI_ARGUMENT;
  TC_bytes parts[12] = {ffi_bytes(label),
                        input,
                        {(const uint8_t*)key, count * sizeof *key},
                        {(const uint8_t*)entropy, entropy ? sizeof *entropy : 0}};
  for (size_t i = 0; i < count; i++)
    parts[4 + i] = ffi_bytes(key[i]);
  if (!tc_internal_writes_disjoint(writes, n, parts, 4 + count))
    return TC_FFI_ARGUMENT;
  r->width = key[0].length;
  if (r->width > TC_RSA_MAX_MODULUS_BYTES || !TC_RSA_modulus_supported(r->width * 8))
    return TC_FFI_UNSUPPORTED;
  const int oaep = op == TC_FFI_RSA_ENCRYPT || op == TC_FFI_RSA_DECRYPT || op == TC_FFI_RSA_PADDING;
  const int pss = op == TC_FFI_RSA_SIGN_PSS;
  const int digest = oaep || pss || op == TC_FFI_RSA_SIGN_V15;
  if ((!oaep && label.length) || (!pss && salt) || (!oaep && !pss && mgf) || (!digest && hash))
    return TC_FFI_ARGUMENT;
  if ((digest && ffi_sha_algorithm(hash) == TC_HASH_UNKNOWN) ||
      ((oaep || pss) && ffi_sha_algorithm(mgf) == TC_HASH_UNKNOWN))
    return TC_FFI_UNSUPPORTED;
  r->v15 = (TC_RSA_v15_options){ffi_sha_algorithm(hash)};
  r->pss = (TC_RSA_pss_options){r->v15.hash, ffi_sha_algorithm(mgf), salt};
  r->oaep = (TC_RSA_oaep_options){r->v15.hash, r->pss.mgf_hash, parts[0]};
  r->crt = (TC_RSA_crt){parts[9], parts[10], parts[11]};
  r->key = (TC_RSA_private_key){{parts[4], parts[5]},
                                parts[6],
                                parts[7],
                                parts[8],
                                count == 8 && op != TC_FFI_RSA_VALIDATE_CRT ? &r->crt : NULL};
  return TC_FFI_OK;
}

static uint32_t operation_cost(const rsa_request* r, uint32_t op, uint32_t attempts)
{
  (void)r;
  (void)attempts;
  switch (op) {
#if TC_RSA_VALIDATE_KEY_MASK
  case TC_FFI_RSA_VALIDATE:
    return TC_RSA_validation_work(r->width * 8, attempts);
#endif
#if TC_RSA_VALIDATE_CRT_MASK
  case TC_FFI_RSA_VALIDATE_CRT:
    return TC_RSA_VALIDATE_CRT_WORK(r->width);
#endif
#if TC_RSA_DERIVE_CRT_MASK
  case TC_FFI_RSA_DERIVE_CRT:
    return TC_RSA_DERIVE_CRT_WORK(r->width);
#endif
#if TC_RSA_RAW_PRIVATE_MASK
  case TC_FFI_RSA_PRIVATE:
    return TC_RSA_private_work(&r->key, attempts);
#endif
#if TC_RSA_SIGN_V15_MASK
  case TC_FFI_RSA_SIGN_V15:
    return TC_RSA_sign_v15_work(&r->key, &r->v15, attempts);
#endif
#if TC_RSA_PSS_SIGN_MASK
  case TC_FFI_RSA_SIGN_PSS:
    return TC_RSA_sign_pss_work(&r->key, &r->pss, attempts);
#endif
#if TC_RSA_OAEP_ENCRYPT_MASK
  case TC_FFI_RSA_ENCRYPT:
    return TC_RSA_encrypt_oaep_work(&r->key.public_key, &r->oaep);
#endif
#if TC_RSA_OAEP_DECRYPT_MASK
  case TC_FFI_RSA_DECRYPT:
    return TC_RSA_decrypt_oaep_work(&r->key, &r->oaep, attempts);
#endif
#if TC_RSA_OAEP_MASK
  case TC_FFI_RSA_PADDING:
    return TC_RSA_oaep_work(&r->oaep, r->width);
#endif
  default:
    return 0;
  }
}

static TC_RSA_result execute(const rsa_request* r, uint32_t op, uint32_t any_odd, TC_bytes input,
                             TC_buffer output, size_t* length, TC_RSA_workspace* scratch,
                             TC_RSA_execution* execution)
{
  (void)any_odd;
  (void)input;
  (void)output;
  (void)scratch;
  (void)execution;
  *length = r->width;
  switch (op) {
#if TC_RSA_VALIDATE_KEY_MASK
  case TC_FFI_RSA_VALIDATE:
    *length = 0;
    return TC_RSA_validate_private_key(
        &r->key, any_odd ? TC_RSA_EXPONENT_ANY_ODD : TC_RSA_EXPONENT_FIPS, scratch, execution);
#endif
#if TC_RSA_VALIDATE_CRT_MASK
  case TC_FFI_RSA_VALIDATE_CRT:
    *length = 0;
    return TC_RSA_validate_crt(&r->key, &r->crt, scratch, &execution->work);
#endif
#if TC_RSA_DERIVE_CRT_MASK
  case TC_FFI_RSA_DERIVE_CRT: {
    size_t half = r->width / 2;
    *length = 3 * half;
    if (output.capacity < *length)
      return TC_RSA_LIMIT;
    TC_RSA_crt_output fields = {
        {output.data, half}, {output.data + half, half}, {output.data + 2 * half, half}};
    return TC_RSA_derive_crt(&r->key, &fields, scratch, &execution->work);
  }
#endif
#if TC_RSA_RAW_PRIVATE_MASK
  case TC_FFI_RSA_PRIVATE:
    return TC_RSA_raw_private(&r->key.public_key, r->key.d, input, output, scratch, execution);
#endif
#if TC_RSA_SIGN_V15_MASK
  case TC_FFI_RSA_SIGN_V15:
    return TC_RSA_sign_v15_digest(&r->key, &r->v15, input, output, scratch, execution);
#endif
#if TC_RSA_PSS_SIGN_MASK
  case TC_FFI_RSA_SIGN_PSS:
    return TC_RSA_sign_pss_digest(&r->key, &r->pss, input, output, scratch, execution);
#endif
#if TC_RSA_OAEP_ENCRYPT_MASK
  case TC_FFI_RSA_ENCRYPT:
    return TC_RSA_encrypt_oaep(&r->key.public_key, &r->oaep, input, output, scratch, execution);
#endif
#if TC_RSA_OAEP_DECRYPT_MASK
  case TC_FFI_RSA_DECRYPT:
    return TC_RSA_decrypt_oaep(&r->key, &r->oaep, input, output, length, scratch, execution);
#endif
  default:
    return TC_RSA_UNSUPPORTED;
  }
}
#endif

int32_t TC_FFI_CALL TC_FFI_rsa_cost(uint32_t operation, const TC_FFI_bytes* key, size_t count,
                                    uint32_t hash, uint32_t mgf, uint32_t salt, TC_FFI_bytes label,
                                    uint32_t attempts, uint32_t* cost)
{
#if TC_ENABLE_RSA
  rsa_request r;
  const TC_bytes write = {(const uint8_t*)cost, sizeof *cost};
  int32_t status = request_init(&r, operation, key, count, hash, mgf, salt, label, (TC_bytes){0},
                                NULL, &write, 1);
  if (status != TC_FFI_OK)
    return status;
  const uint32_t units = operation_cost(&r, operation, attempts);
  if (!units)
    return TC_FFI_UNSUPPORTED;
  *cost = units;
  return TC_FFI_OK;
#else
  (void)operation;
  (void)key;
  (void)count;
  (void)hash;
  (void)mgf;
  (void)salt;
  (void)label;
  (void)attempts;
  (void)cost;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_rsa_execute(uint32_t operation, const TC_FFI_bytes* key, size_t count,
                                       uint32_t hash, uint32_t mgf, uint32_t salt,
                                       TC_FFI_bytes label, uint32_t attempts, uint32_t any_odd,
                                       TC_FFI_bytes input, TC_FFI_workspace output, size_t* written,
                                       const TC_FFI_entropy* entropy, uint32_t* work)
{
#if TC_ENABLE_RSA
  rsa_request r;
  const TC_bytes writes[] = {{(const uint8_t*)written, sizeof *written},
                             {(const uint8_t*)work, sizeof *work},
                             {output.data, output.capacity}};
  int32_t status = request_init(&r, operation, key, count, hash, mgf, salt, label, ffi_bytes(input),
                                entropy, writes, 3);
  if (status != TC_FFI_OK)
    return status;
  if (any_odd > 1 || (any_odd && operation != TC_FFI_RSA_VALIDATE) ||
      (operation <= TC_FFI_RSA_DERIVE_CRT && input.length) ||
      (operation <= TC_FFI_RSA_VALIDATE_CRT && output.capacity))
    return TC_FFI_ARGUMENT;
  if (operation != TC_FFI_RSA_VALIDATE_CRT && operation != TC_FFI_RSA_DERIVE_CRT &&
      (!entropy || !entropy->fill))
    return TC_FFI_ARGUMENT;
  TC_FFI_entropy source = entropy ? *entropy : (TC_FFI_entropy){0};
  TC_RSA_execution execution = {{ffi_entropy_fill, &source}, attempts, {*work}};
  /* Signing bounds the scratch of each supported operation at this width. */
  TC_RSA_word words[TC_RSA_SIGN_WORKSPACE_WORDS(TC_RSA_MAX_MODULUS_BITS)];
  TC_RSA_workspace scratch = {words, sizeof words / sizeof *words};
  size_t length = 0;
  TC_RSA_result result = execute(&r, operation, any_odd, ffi_bytes(input), ffi_buffer(output),
                                 &length, &scratch, &execution);
  TC_secure_zero(words, sizeof words);
  *work = execution.work.remaining;
  if (result == TC_RSA_OK)
    *written = length;
  return ffi_result(result);
#else
  (void)operation;
  (void)key;
  (void)count;
  (void)hash;
  (void)mgf;
  (void)salt;
  (void)label;
  (void)attempts;
  (void)any_odd;
  (void)input;
  (void)output;
  (void)written;
  (void)entropy;
  (void)work;
  return TC_FFI_UNSUPPORTED;
#endif
}
