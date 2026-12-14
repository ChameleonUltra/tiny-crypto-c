/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/rsa.h>
#include <string.h>
#include "internal.h"
#include "internal_ffi.h"
#include "rsa_key_internal.h"

typedef struct {
  char pad;
  TC_RSA_word word;
} aligned_rsa_word;

#if TC_RSA_VERIFY_V15_MASK || TC_RSA_PSS_VERIFY_MASK || TC_RSA_RAW_PUBLIC_MASK
static int32_t rsa_scratch(const TC_FFI_workspace* workspace, size_t size, const TC_bytes* inputs,
                           size_t count, TC_bytes output, TC_RSA_workspace* native)
{
  if (!workspace || !workspace->data ||
      (uintptr_t)workspace->data % offsetof(aligned_rsa_word, word) ||
      !tc_internal_span_valid(workspace->data, workspace->capacity))
    return TC_FFI_ARGUMENT;
  if (workspace->capacity < size)
    return TC_FFI_LIMIT;

  const TC_bytes writes[] = {{workspace->data, size}, output};
  if (!tc_internal_writes_disjoint(writes, 2, inputs, count))
    return TC_FFI_ARGUMENT;
  *native = (TC_RSA_workspace){workspace->data, size / sizeof(TC_RSA_word)};
  return TC_FFI_OK;
}
#endif

int32_t TC_FFI_CALL TC_FFI_rsa_modulus_supported(size_t bits, uint32_t* supported)
{
#if TC_ENABLE_RSA
  if (!supported)
    return TC_FFI_ARGUMENT;
  *supported = (uint32_t)TC_RSA_modulus_supported(bits);
  return TC_FFI_OK;
#else
  (void)bits;
  (void)supported;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_rsa_exponent_in_fips_range(TC_FFI_bytes exponent, uint32_t* accepted)
{
#if TC_RSA_VALIDATE_KEY_MASK
  const TC_bytes value = ffi_bytes(exponent);
  const TC_bytes result = {(const uint8_t*)accepted, sizeof *accepted};
  if (!tc_internal_writes_disjoint(&result, 1, &value, 1))
    return TC_FFI_ARGUMENT;
  *accepted = (uint32_t)TC_RSA_exponent_in_fips_range(value);
  return TC_FFI_OK;
#else
  (void)exponent;
  (void)accepted;
  return TC_FFI_UNSUPPORTED;
#endif
}

size_t TC_FFI_CALL TC_FFI_rsa_public_workspace_size(size_t modulus_length)
{
#if TC_RSA_RAW_PUBLIC_MASK
  if (tc_rsa_modulus_mask(modulus_length))
    return TC_RSA_workspace_words(TC_RSA_OPERATION_RAW_PUBLIC, modulus_length * 8) *
           sizeof(TC_RSA_word);
#else
  (void)modulus_length;
#endif
  return 0;
}

size_t TC_FFI_CALL TC_FFI_rsa_public_workspace_alignment(size_t modulus_length)
{
  return TC_FFI_rsa_public_workspace_size(modulus_length) ? offsetof(aligned_rsa_word, word) : 0;
}

int32_t TC_FFI_CALL TC_FFI_rsa_raw_public(TC_FFI_bytes modulus, TC_FFI_bytes exponent,
                                          TC_FFI_bytes input, uint8_t* output, size_t capacity,
                                          const TC_FFI_workspace* workspace)
{
#if TC_RSA_RAW_PUBLIC_MASK
  const size_t size = TC_FFI_rsa_public_workspace_size(modulus.length);
  if (!size)
    return TC_FFI_UNSUPPORTED;
  const TC_bytes inputs[] = {ffi_bytes(modulus),
                             ffi_bytes(exponent),
                             ffi_bytes(input),
                             {(const uint8_t*)workspace, sizeof *workspace}};
  TC_RSA_workspace native;
  const int32_t status =
      rsa_scratch(workspace, size, inputs, 4, (TC_bytes){output, capacity}, &native);
  if (status != TC_FFI_OK)
    return status;
  const TC_RSA_public_key key = {inputs[0], inputs[1]};
  TC_work_budget work = {TC_RSA_public_work(&key)};
  return ffi_result(
      TC_RSA_raw_public(&key, inputs[2], (TC_buffer){output, capacity}, &native, &work));
#else
  (void)modulus;
  (void)exponent;
  (void)input;
  (void)output;
  (void)capacity;
  (void)workspace;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_rsa_encode_digest(uint32_t scheme, uint32_t hash, uint32_t mgf_hash,
                                             TC_FFI_bytes digest, TC_FFI_bytes salt,
                                             uint8_t* encoded, size_t modulus_length)
{
#if TC_RSA_ENCODE_V15_MASK || TC_RSA_PSS_ENCODE_MASK
  const TC_hash_algorithm algorithm = ffi_sha_algorithm(hash);
  if (algorithm == TC_HASH_UNKNOWN)
    return TC_FFI_UNSUPPORTED;
  const TC_buffer output = {encoded, modulus_length};
#if TC_RSA_ENCODE_V15_MASK
  if (scheme == TC_FFI_RSA_V15) {
    if (mgf_hash || salt.length)
      return TC_FFI_ARGUMENT;
    const TC_RSA_v15_options options = {algorithm};
    TC_work_budget work = {TC_RSA_encode_v15_work(&options, modulus_length)};
    return ffi_result(TC_RSA_encode_v15_digest(&options, ffi_bytes(digest), output, &work));
  }
#endif
#if TC_RSA_PSS_ENCODE_MASK
  if (scheme == TC_FFI_RSA_PSS) {
    const TC_RSA_pss_options options = {algorithm, ffi_sha_algorithm(mgf_hash), salt.length};
    if (options.mgf_hash == TC_HASH_UNKNOWN)
      return TC_FFI_UNSUPPORTED;
    TC_work_budget work = {TC_RSA_encode_pss_work(&options, modulus_length)};
    return ffi_result(
        TC_RSA_encode_pss_digest(&options, ffi_bytes(digest), ffi_bytes(salt), output, &work));
  }
#endif
#else
  (void)scheme;
  (void)hash;
  (void)mgf_hash;
  (void)digest;
  (void)salt;
  (void)encoded;
  (void)modulus_length;
#endif
  return TC_FFI_UNSUPPORTED;
}

size_t TC_FFI_CALL TC_FFI_rsa_workspace_size(uint32_t scheme, size_t modulus_length)
{
#if TC_RSA_VERIFY_V15_MASK || TC_RSA_PSS_VERIFY_MASK
  /* The native VERIFY workspace also covers prepared keys. Check the
   * one-shot selector before converting a supported byte length to bits. */
  const unsigned widths = scheme == TC_FFI_RSA_V15   ? TC_RSA_VERIFY_V15_MASK
                          : scheme == TC_FFI_RSA_PSS ? TC_RSA_PSS_VERIFY_MASK
                                                     : 0;
  if (widths & tc_rsa_modulus_mask(modulus_length))
    return TC_RSA_workspace_words(TC_RSA_OPERATION_VERIFY, modulus_length * 8) *
           sizeof(TC_RSA_word);
#else
  (void)scheme;
  (void)modulus_length;
#endif
  return 0;
}

size_t TC_FFI_CALL TC_FFI_rsa_workspace_alignment(uint32_t scheme, size_t modulus_length)
{
  return TC_FFI_rsa_workspace_size(scheme, modulus_length) ? offsetof(aligned_rsa_word, word) : 0;
}

#define RSA_PREPARED_WIDTHS (TC_RSA_VERIFY_V15_PREPARED_MASK | TC_RSA_PSS_VERIFY_PREPARED_MASK)

#if TC_RSA_VERIFY_V15_MASK || TC_RSA_PSS_VERIFY_MASK || RSA_PREPARED_WIDTHS
/* Exactly one key form is supplied. Let the verifier distinguish unavailable
 * algorithms from invalid inputs even when the work query returns zero. */
static int32_t verify_rsa(const TC_RSA_public_key* key, const TC_RSA_prepared_public_key* prepared,
                          uint32_t scheme, TC_hash_algorithm algorithm, uint32_t mgf_hash,
                          size_t salt_length, TC_bytes digest, TC_bytes signature,
                          const TC_RSA_workspace* scratch)
{
  (void)key;
  (void)prepared;
  if (algorithm == TC_HASH_UNKNOWN)
    return TC_FFI_UNSUPPORTED;
  if (scheme == TC_FFI_RSA_V15) {
    if (mgf_hash || salt_length)
      return TC_FFI_ARGUMENT;
#if TC_RSA_VERIFY_V15_MASK || TC_RSA_VERIFY_V15_PREPARED_MASK
    const TC_RSA_v15_options options = {algorithm};
#if TC_RSA_VERIFY_V15_PREPARED_MASK
    if (prepared) {
      TC_work_budget work = {TC_RSA_verify_v15_prepared_work(prepared, &options)};
      return ffi_result(
          TC_RSA_verify_v15_prepared(prepared, &options, digest, signature, scratch, &work));
    }
#endif
#if TC_RSA_VERIFY_V15_MASK
    if (key) {
      TC_work_budget work = {TC_RSA_verify_v15_work(key, &options)};
      return ffi_result(TC_RSA_verify_v15_digest(key, &options, digest, signature, scratch, &work));
    }
#endif
#endif
  }
#if TC_RSA_PSS_VERIFICATION_MASK
  if (scheme == TC_FFI_RSA_PSS) {
    const TC_RSA_pss_options options = {algorithm, ffi_sha_algorithm(mgf_hash), salt_length};
    if (options.mgf_hash == TC_HASH_UNKNOWN)
      return TC_FFI_UNSUPPORTED;
#if TC_RSA_PSS_VERIFY_PREPARED_MASK
    if (prepared) {
      TC_work_budget work = {TC_RSA_verify_pss_prepared_work(prepared, &options)};
      return ffi_result(
          TC_RSA_verify_pss_prepared(prepared, &options, digest, signature, scratch, &work));
    }
#endif
#if TC_RSA_PSS_VERIFY_MASK
    if (key) {
      TC_work_budget work = {TC_RSA_verify_pss_work(key, &options)};
      return ffi_result(TC_RSA_verify_pss_digest(key, &options, digest, signature, scratch, &work));
    }
#endif
  }
#endif
  return TC_FFI_UNSUPPORTED;
}
#endif

int32_t TC_FFI_CALL TC_FFI_rsa_verify_digest(uint32_t scheme, uint32_t hash, uint32_t mgf_hash,
                                             size_t salt_length, const uint8_t* modulus,
                                             size_t modulus_length, const uint8_t* exponent,
                                             size_t exponent_length, const uint8_t* digest,
                                             size_t digest_length, const uint8_t* signature,
                                             size_t signature_length,
                                             const TC_FFI_workspace* workspace)
{
#if TC_RSA_VERIFY_V15_MASK || TC_RSA_PSS_VERIFY_MASK
  const size_t size = TC_FFI_rsa_workspace_size(scheme, modulus_length);
  const TC_hash_algorithm algorithm = ffi_sha_algorithm(hash);
  if (!size || algorithm == TC_HASH_UNKNOWN)
    return TC_FFI_UNSUPPORTED;
  if (scheme == TC_FFI_RSA_V15 && (mgf_hash || salt_length))
    return TC_FFI_ARGUMENT;
  const TC_bytes inputs[] = {{modulus, modulus_length},
                             {exponent, exponent_length},
                             {digest, digest_length},
                             {signature, signature_length},
                             {(const uint8_t*)workspace, sizeof *workspace}};
  TC_RSA_workspace native;
  const int32_t status = rsa_scratch(workspace, size, inputs, 5, (TC_bytes){NULL, 0}, &native);
  if (status != TC_FFI_OK)
    return status;
  const TC_RSA_public_key key = {inputs[0], inputs[1]};
  return verify_rsa(&key, NULL, scheme, algorithm, mgf_hash, salt_length, inputs[2], inputs[3],
                    &native);
#else
  (void)scheme;
  (void)hash;
  (void)mgf_hash;
  (void)salt_length;
  (void)modulus;
  (void)modulus_length;
  (void)exponent;
  (void)exponent_length;
  (void)digest;
  (void)digest_length;
  (void)signature;
  (void)signature_length;
  (void)workspace;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if RSA_PREPARED_WIDTHS
/* Keep pointers out of the caller's bytes. Rebuild borrowed spans from checked
 * lengths each time. The two key slots are each one modulus wide, followed by
 * the Montgomery cache and then the reusable verification scratch. */
typedef struct {
  uint32_t marker;
  uint16_t width;
  uint16_t exponent_length;
} prepared_header;

static int32_t prepared_storage(const TC_FFI_workspace* storage, const TC_bytes* inputs,
                                size_t count)
{
  if (!storage || !storage->data || (uintptr_t)storage->data % offsetof(aligned_rsa_word, word))
    return TC_FFI_ARGUMENT;
  const TC_bytes region = {storage->data, storage->capacity};
  const TC_bytes descriptor = {(const uint8_t*)storage, sizeof *storage};
  if (!tc_internal_writes_disjoint(&region, 1, &descriptor, 1) ||
      !tc_internal_writes_disjoint(&region, 1, inputs, count))
    return TC_FFI_ARGUMENT;
  return storage->capacity < sizeof(prepared_header) ? TC_FFI_LIMIT : TC_FFI_OK;
}

static void prepared_layout(uint8_t* bytes, prepared_header header,
                            TC_RSA_prepared_public_key* setup, TC_RSA_workspace* scratch)
{
  uint8_t* modulus = bytes + sizeof header;
  const size_t width = header.width;
  setup->key.modulus = (TC_bytes){modulus, width};
  setup->key.exponent = (TC_bytes){modulus + width, header.exponent_length};
  setup->r2 = (TC_RSA_workspace){(TC_RSA_word*)(void*)(modulus + 2 * width),
                                 TC_RSA_PREPARE_CACHE_WORDS(width * 8)};
  setup->marker = header.marker;
  *scratch = (TC_RSA_workspace){setup->r2.words + setup->r2.capacity,
                                TC_RSA_VERIFY_WORKSPACE_WORDS(width * 8)};
}

static int32_t open_prepared(const TC_FFI_workspace* storage, const TC_bytes* inputs, size_t count,
                             TC_RSA_prepared_public_key* setup, TC_RSA_workspace* scratch)
{
  const int32_t status = prepared_storage(storage, inputs, count);
  if (status != TC_FFI_OK)
    return status;
  prepared_header header;
  memcpy(&header, storage->data, sizeof header);
  const size_t required = TC_FFI_rsa_prepared_size(header.width);
  if (!required || !header.exponent_length || header.exponent_length > header.width)
    return TC_FFI_STATE;
  if (storage->capacity < required)
    return TC_FFI_LIMIT;
  prepared_layout(storage->data, header, setup, scratch);
  return TC_FFI_OK;
}
#endif

size_t TC_FFI_CALL TC_FFI_rsa_prepared_size(size_t modulus_length)
{
#if RSA_PREPARED_WIDTHS
  if (RSA_PREPARED_WIDTHS & tc_rsa_modulus_mask(modulus_length)) {
    const size_t bits = modulus_length * 8;
    return sizeof(prepared_header) + 2 * modulus_length +
           (TC_RSA_PREPARE_CACHE_WORDS(bits) + TC_RSA_VERIFY_WORKSPACE_WORDS(bits)) *
               sizeof(TC_RSA_word);
  }
#else
  (void)modulus_length;
#endif
  return 0;
}

size_t TC_FFI_CALL TC_FFI_rsa_prepared_alignment(size_t modulus_length)
{
  return TC_FFI_rsa_prepared_size(modulus_length) ? offsetof(aligned_rsa_word, word) : 0;
}

int32_t TC_FFI_CALL TC_FFI_rsa_prepare_public_key(const TC_FFI_workspace* storage,
                                                  TC_FFI_bytes modulus, TC_FFI_bytes exponent)
{
#if RSA_PREPARED_WIDTHS
  const size_t required = TC_FFI_rsa_prepared_size(modulus.length);
  if (!required)
    return TC_FFI_UNSUPPORTED;
  const TC_bytes inputs[] = {ffi_bytes(modulus), ffi_bytes(exponent)};
  const int32_t status = prepared_storage(storage, inputs, 2);
  if (status != TC_FFI_OK)
    return status;
  if (storage->capacity < required)
    return TC_FFI_LIMIT;
  TC_secure_zero(storage->data, required);
  if (!exponent.length || exponent.length > modulus.length)
    return TC_FFI_INVALID;
  prepared_header header = {0, (uint16_t)modulus.length, (uint16_t)exponent.length};
  TC_RSA_prepared_public_key setup;
  TC_RSA_workspace scratch;
  prepared_layout(storage->data, header, &setup, &scratch);
  uint8_t* key_bytes = (uint8_t*)storage->data + sizeof header;
  memcpy(key_bytes, modulus.data, modulus.length);
  memcpy(key_bytes + modulus.length, exponent.data, exponent.length);
  const TC_RSA_public_key key = setup.key;
  const TC_RSA_workspace cache = setup.r2;
  TC_work_budget work = {TC_RSA_PREPARE_WORK(modulus.length * 8)};
  const TC_RSA_result result = TC_RSA_prepare_public_key(&setup, &key, &cache, &scratch, &work);
  if (result == TC_RSA_OK) {
    header.marker = setup.marker;
    memcpy(storage->data, &header, sizeof header);
  } else {
    TC_secure_zero(storage->data, required);
  }
  TC_RSA_prepared_public_key_clear(&setup);
  return ffi_result(result);
#else
  (void)storage;
  (void)modulus;
  (void)exponent;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_rsa_prepared_public_work(const TC_FFI_workspace* storage, uint32_t* work)
{
#if RSA_PREPARED_WIDTHS
  const TC_bytes output = {(const uint8_t*)work, sizeof *work};
  const TC_bytes descriptor = {(const uint8_t*)storage, sizeof *storage};
  if (!tc_internal_writes_disjoint(&output, 1, &descriptor, 1))
    return TC_FFI_ARGUMENT;
  TC_RSA_prepared_public_key setup;
  TC_RSA_workspace scratch;
  const int32_t status = open_prepared(storage, &output, 1, &setup, &scratch);
  if (status != TC_FFI_OK)
    return status;
  const uint32_t cost = TC_RSA_prepared_public_work(&setup);
  if (!cost)
    return TC_FFI_STATE;
  *work = cost;
  return TC_FFI_OK;
#else
  (void)storage;
  (void)work;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_rsa_verify_prepared(const TC_FFI_workspace* storage, uint32_t scheme,
                                               uint32_t hash, uint32_t mgf_hash, size_t salt_length,
                                               TC_FFI_bytes digest, TC_FFI_bytes signature)
{
#if RSA_PREPARED_WIDTHS
  const TC_bytes inputs[] = {ffi_bytes(digest), ffi_bytes(signature)};
  TC_RSA_prepared_public_key setup;
  TC_RSA_workspace scratch;
  const int32_t status = open_prepared(storage, inputs, 2, &setup, &scratch);
  if (status != TC_FFI_OK)
    return status;
  return verify_rsa(NULL, &setup, scheme, ffi_sha_algorithm(hash), mgf_hash, salt_length, inputs[0],
                    inputs[1], &scratch);
#else
  (void)storage;
  (void)scheme;
  (void)hash;
  (void)mgf_hash;
  (void)salt_length;
  (void)digest;
  (void)signature;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_rsa_prepared_clear(const TC_FFI_workspace* storage)
{
#if RSA_PREPARED_WIDTHS
  const int32_t status = prepared_storage(storage, NULL, 0);
  if (status != TC_FFI_OK)
    return status;
  TC_secure_zero(storage->data, storage->capacity);
  return TC_FFI_OK;
#else
  (void)storage;
  return TC_FFI_UNSUPPORTED;
#endif
}
