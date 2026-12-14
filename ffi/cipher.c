/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/aes_dynamic.h>
#include <tiny_crypto/stream.h>
#include "des_internal.h"
#include "internal_ffi.h"
#include <string.h>

typedef struct {
  TC_AES_dynamic_key key;
  uint8_t iv[TC_AES_BLOCKLEN];
  uint8_t loaded;
} dynamic_state;

typedef union {
  struct TC_AES_key_ctx block;
  struct TC_AES_ctx aes;
  dynamic_state dynamic;
  struct TC_DES_ctx des;
#if TC_ENABLE_CHACHA20
  struct TC_ChaCha20_ctx chacha;
#endif
#if TC_ENABLE_SALSA20
  struct TC_Salsa20_ctx salsa;
#endif
} cipher_state;

/* Each entry holds the native function for exactly one public operation.
 * Only the index, never a function pointer, travels through foreign storage. */
typedef enum { AES_BLOCK, AES, DYNAMIC, DES_BLOCK, DES, DES_BITS } family;
typedef struct {
  uint32_t mode, direction;
  family kind;
  unsigned widths;
  union {
    TC_status (*block)(const struct TC_AES_key_ctx*, TC_buffer);
    TC_status (*aes)(struct TC_AES_ctx*, TC_buffer);
    TC_status (*dynamic)(const TC_AES_dynamic_key*, TC_buffer);
    TC_status (*cbc)(const TC_AES_dynamic_key*, TC_buffer, TC_buffer);
    TC_status (*des_block)(const struct TC_DES_ctx*, TC_buffer);
    TC_status (*des)(struct TC_DES_ctx*, TC_buffer);
    TC_status (*bits)(struct TC_DES_ctx*, TC_buffer, size_t);
  } run;
} cipher_entry;

static const cipher_entry ciphers[] = {
#if TC_ENABLE_AES && TC_AES_ENABLE_ECB_ENCRYPT
    {TC_FFI_AES_ECB, TC_FFI_ENCRYPT, AES_BLOCK, 0, {.block = TC_AES_ECB_encrypt}},
#endif
#if TC_ENABLE_AES && TC_AES_ENABLE_ECB_DECRYPT
    {TC_FFI_AES_ECB, TC_FFI_DECRYPT, AES_BLOCK, 0, {.block = TC_AES_ECB_decrypt}},
#endif
#if TC_ENABLE_AES && TC_AES_ENABLE_CBC_ENCRYPT
    {TC_FFI_AES_CBC, TC_FFI_ENCRYPT, AES, 0, {.aes = TC_AES_CBC_encrypt}},
#endif
#if TC_ENABLE_AES && TC_AES_ENABLE_CBC_DECRYPT
    {TC_FFI_AES_CBC, TC_FFI_DECRYPT, AES, 0, {.aes = TC_AES_CBC_decrypt}},
#endif
#if TC_ENABLE_AES && TC_AES_ENABLE_CTR
    {TC_FFI_AES_CTR, 0, AES, 0, {.aes = TC_AES_CTR_crypt}},
#endif
#if TC_ENABLE_AES && TC_AES_ENABLE_OFB
    {TC_FFI_AES_OFB, 0, AES, 0, {.aes = TC_AES_OFB_crypt}},
#endif
#if TC_AES_DYNAMIC_BLOCK_ENCRYPT_MASK
    {TC_FFI_AES_DYNAMIC_BLOCK,
     TC_FFI_ENCRYPT,
     DYNAMIC,
     TC_AES_DYNAMIC_BLOCK_ENCRYPT_MASK,
     {.dynamic = TC_AES_dynamic_encrypt}},
#endif
#if TC_AES_DYNAMIC_BLOCK_DECRYPT_MASK
    {TC_FFI_AES_DYNAMIC_BLOCK,
     TC_FFI_DECRYPT,
     DYNAMIC,
     TC_AES_DYNAMIC_BLOCK_DECRYPT_MASK,
     {.dynamic = TC_AES_dynamic_decrypt}},
#endif
#if TC_AES_DYNAMIC_CBC_ENCRYPT_MASK
    {TC_FFI_AES_DYNAMIC_CBC,
     TC_FFI_ENCRYPT,
     DYNAMIC,
     TC_AES_DYNAMIC_CBC_ENCRYPT_MASK,
     {.cbc = TC_AES_dynamic_CBC_encrypt}},
#endif
#if TC_AES_DYNAMIC_CBC_DECRYPT_MASK
    {TC_FFI_AES_DYNAMIC_CBC,
     TC_FFI_DECRYPT,
     DYNAMIC,
     TC_AES_DYNAMIC_CBC_DECRYPT_MASK,
     {.cbc = TC_AES_dynamic_CBC_decrypt}},
#endif
#if TC_ENABLE_DES && TC_DES_ENABLE_ECB_ENCRYPT
    {TC_FFI_DES_ECB, TC_FFI_ENCRYPT, DES_BLOCK, 0, {.des_block = TC_DES_ECB_encrypt}},
#endif
#if TC_ENABLE_DES && TC_DES_ENABLE_ECB_DECRYPT
    {TC_FFI_DES_ECB, TC_FFI_DECRYPT, DES_BLOCK, 0, {.des_block = TC_DES_ECB_decrypt}},
#endif
#if TC_ENABLE_DES && TC_DES_ENABLE_CBC_ENCRYPT
    {TC_FFI_DES_CBC, TC_FFI_ENCRYPT, DES, 0, {.des = TC_DES_CBC_encrypt}},
#endif
#if TC_ENABLE_DES && TC_DES_ENABLE_CBC_DECRYPT
    {TC_FFI_DES_CBC, TC_FFI_DECRYPT, DES, 0, {.des = TC_DES_CBC_decrypt}},
#endif
#if TC_ENABLE_DES && TC_DES_ENABLE_CBC_ENCRYPT_INVERSE
    {TC_FFI_DES_CBC_INVERSE, TC_FFI_ENCRYPT, DES, 0, {.des = TC_DES_CBC_encrypt_inverse}},
#endif
#if TC_ENABLE_DES && TC_DES_ENABLE_CBC_DECRYPT_INVERSE
    {TC_FFI_DES_CBC_INVERSE, TC_FFI_DECRYPT, DES, 0, {.des = TC_DES_CBC_decrypt_inverse}},
#endif
#if TC_ENABLE_DES && TC_DES_ENABLE_CTR
    {TC_FFI_DES_CTR, 0, DES, 0, {.des = TC_DES_CTR_crypt}},
#endif
#if TC_ENABLE_DES && TC_DES_ENABLE_OFB
    {TC_FFI_DES_OFB, 0, DES, 0, {.des = TC_DES_OFB_crypt}},
#endif
#if TC_ENABLE_DES && TC_DES_ENABLE_CFB1_ENCRYPT
    {TC_FFI_DES_CFB1, TC_FFI_ENCRYPT, DES_BITS, 0, {.bits = TC_DES_CFB1_encrypt}},
#endif
#if TC_ENABLE_DES && TC_DES_ENABLE_CFB1_DECRYPT
    {TC_FFI_DES_CFB1, TC_FFI_DECRYPT, DES_BITS, 0, {.bits = TC_DES_CFB1_decrypt}},
#endif
#if TC_ENABLE_DES && TC_DES_ENABLE_CFB8_ENCRYPT
    {TC_FFI_DES_CFB8, TC_FFI_ENCRYPT, DES, 0, {.des = TC_DES_CFB8_encrypt}},
#endif
#if TC_ENABLE_DES && TC_DES_ENABLE_CFB8_DECRYPT
    {TC_FFI_DES_CFB8, TC_FFI_DECRYPT, DES, 0, {.des = TC_DES_CFB8_decrypt}},
#endif
#if TC_ENABLE_DES && TC_DES_ENABLE_CFB64_ENCRYPT
    {TC_FFI_DES_CFB64, TC_FFI_ENCRYPT, DES, 0, {.des = TC_DES_CFB64_encrypt}},
#endif
#if TC_ENABLE_DES && TC_DES_ENABLE_CFB64_DECRYPT
    {TC_FFI_DES_CFB64, TC_FFI_DECRYPT, DES, 0, {.des = TC_DES_CFB64_decrypt}},
#endif
    {0, 0, AES_BLOCK, 0, {.block = NULL}},
};

enum { HEADER = 2, STREAM_TAG = 0x3f, CIPHER_TAG = 0x40 };
#define ENTRY_COUNT (sizeof ciphers / sizeof *ciphers - 1)

static size_t state_size(const cipher_entry* entry, size_t key_length)
{
  switch (entry->kind) {
  case AES_BLOCK:
    return key_length == TC_AES_KEYLEN ? sizeof(struct TC_AES_key_ctx) : 0;
  case AES:
    return key_length == TC_AES_KEYLEN ? sizeof(struct TC_AES_ctx) : 0;
  case DYNAMIC:
    return TC_AES_WIDTH_ALLOWED(entry->widths, key_length) ? sizeof(dynamic_state) : 0;
  default:
    return tc_des_ctx_keylen_supported(key_length) ? sizeof(struct TC_DES_ctx) : 0;
  }
}

static const cipher_entry* find_cipher(uint32_t mode, uint32_t direction)
{
  if (direction == TC_FFI_ENCRYPT || direction == TC_FFI_DECRYPT)
    for (const cipher_entry* item = ciphers; item->mode; ++item)
      if (item->mode == mode && (!item->direction || item->direction == direction))
        return item;
  return NULL;
}

size_t TC_FFI_CALL TC_FFI_cipher_workspace_size(uint32_t mode, uint32_t direction,
                                                size_t key_length)
{
  const cipher_entry* entry = find_cipher(mode, direction);
  size_t size = entry ? state_size(entry, key_length) : 0;
  return size ? HEADER + size : 0;
}

static TC_status schedule(family kind, cipher_state* state, TC_bytes key)
{
  (void)state;
  (void)key;
  switch (kind) {
#if TC_ENABLE_AES
  case AES_BLOCK:
    return TC_AES_key_init(&state->block, key);
  case AES:
    return TC_AES_init(&state->aes, key);
#endif
#if TC_AES_DYNAMIC_KEY_MASK
  case DYNAMIC:
    return TC_AES_dynamic_key_init(&state->dynamic.key, key);
#endif
#if TC_DES_PUBLIC
  case DES_BLOCK:
  case DES:
  case DES_BITS:
    return TC_DES_init(&state->des, key);
#endif
  default:
    return TC_ERROR;
  }
}

int32_t TC_FFI_CALL TC_FFI_cipher_init(uint32_t mode, uint32_t direction, const uint8_t* key,
                                       size_t key_length, const TC_FFI_workspace* workspace)
{
  const cipher_entry* entry = find_cipher(mode, direction);
  size_t size = entry ? state_size(entry, key_length) : 0;
  if (!size)
    return TC_FFI_UNSUPPORTED;
  if (!ffi_workspace_disjoint(workspace, key, key_length))
    return TC_FFI_ARGUMENT;
  if (workspace->capacity < HEADER + size)
    return TC_FFI_LIMIT;
  uint8_t* storage = workspace->data;
  TC_secure_zero(storage, workspace->capacity);
  cipher_state state;
  memset(&state, 0, sizeof state);
  TC_status result = schedule(entry->kind, &state, (TC_bytes){key, key_length});
  if (result == TC_OK) {
    storage[0] = (uint8_t)(CIPHER_TAG + (entry - ciphers));
    storage[1] = (uint8_t)key_length;
    memcpy(storage + HEADER, &state, size);
  }
  TC_secure_zero(&state, sizeof state);
  return ffi_result(result);
}

size_t TC_FFI_CALL TC_FFI_stream_cipher_workspace_size(uint32_t algorithm)
{
  switch (algorithm) {
#if TC_ENABLE_CHACHA20
  case TC_FFI_CHACHA20:
    return HEADER + sizeof(struct TC_ChaCha20_ctx);
#endif
#if TC_ENABLE_SALSA20
  case TC_FFI_SALSA20:
    return HEADER + sizeof(struct TC_Salsa20_ctx);
#endif
  default:
    return 0;
  }
}

int32_t TC_FFI_CALL TC_FFI_stream_cipher_init(uint32_t algorithm, TC_FFI_bytes key,
                                              TC_FFI_bytes nonce, uint64_t counter,
                                              const TC_FFI_workspace* workspace)
{
#if TC_ENABLE_CHACHA20 || TC_ENABLE_SALSA20
  size_t required = TC_FFI_stream_cipher_workspace_size(algorithm);
  if (!required)
    return TC_FFI_UNSUPPORTED;
  if (!ffi_workspace_disjoint(workspace, key.data, key.length) ||
      !ffi_workspace_disjoint(workspace, nonce.data, nonce.length))
    return TC_FFI_ARGUMENT;
  if (workspace->capacity < required)
    return TC_FFI_LIMIT;
  uint8_t* storage = workspace->data;
  TC_secure_zero(storage, workspace->capacity);
  cipher_state state;
  TC_status result = TC_ERROR;
#if TC_ENABLE_CHACHA20
  if (algorithm == TC_FFI_CHACHA20 && counter <= UINT32_MAX)
    result = TC_ChaCha20_init(&state.chacha, ffi_bytes(key), ffi_bytes(nonce), (uint32_t)counter);
#endif
#if TC_ENABLE_SALSA20
  if (algorithm == TC_FFI_SALSA20)
    result = TC_Salsa20_init(&state.salsa, ffi_bytes(key), ffi_bytes(nonce), counter);
#endif
  if (result == TC_OK) {
    storage[0] = STREAM_TAG;
    storage[1] = (uint8_t)algorithm;
    memcpy(storage + HEADER, &state, required - HEADER);
  }
  TC_secure_zero(&state, sizeof state);
  return result == TC_ERROR ? TC_FFI_ARGUMENT : ffi_result(result);
#else
  (void)algorithm;
  (void)key;
  (void)nonce;
  (void)counter;
  (void)workspace;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_ENABLE_CHACHA20 || TC_ENABLE_SALSA20
static int32_t stream_update(uint32_t algorithm, cipher_state* state, TC_buffer data)
{
  switch (algorithm) {
#if TC_ENABLE_CHACHA20
  case TC_FFI_CHACHA20:
    return ffi_result(TC_ChaCha20_xor(&state->chacha, data));
#endif
#if TC_ENABLE_SALSA20
  case TC_FFI_SALSA20:
    return ffi_result(TC_Salsa20_xor(&state->salsa, data));
#endif
  default:
    return TC_FFI_ARGUMENT;
  }
}
#endif

static int32_t load_iv(const cipher_entry* entry, cipher_state* state, TC_bytes iv)
{
  if (entry->kind == AES_BLOCK || entry->kind == DES_BLOCK ||
      entry->mode == TC_FFI_AES_DYNAMIC_BLOCK)
    return TC_FFI_ARGUMENT;
  if (entry->kind == DES || entry->kind == DES_BITS) {
#if TC_ENABLE_DES && TC_DES_NEEDS_IV
    if (iv.length == TC_DES_BLOCKLEN)
      return ffi_result(TC_DES_set_iv(&state->des, iv));
#endif
    return TC_FFI_ARGUMENT;
  }
  if (iv.length != TC_AES_BLOCKLEN)
    return TC_FFI_ARGUMENT;
  if (entry->kind == DYNAMIC) {
    memcpy(state->dynamic.iv, iv.data, iv.length);
    state->dynamic.loaded = 1;
    return TC_FFI_OK;
  }
#if TC_ENABLE_AES && TC_AES_HAVE_IV
  return ffi_result(TC_AES_set_iv(&state->aes, iv));
#else
  return TC_FFI_UNSUPPORTED;
#endif
}

static int32_t transform(const cipher_entry* entry, cipher_state* state, TC_buffer data,
                         int partial, size_t bits)
{
  if (partial && entry->kind != DES_BITS)
    return TC_FFI_ARGUMENT;
  const size_t n = data.capacity;
  switch (entry->kind) {
  case AES_BLOCK:
    if (n != TC_AES_BLOCKLEN)
      return TC_FFI_ARGUMENT;
    return ffi_result(entry->run.block(&state->block, data));
  case AES:
    if (entry->mode == TC_FFI_AES_CBC && n % TC_AES_BLOCKLEN)
      return TC_FFI_ARGUMENT;
    return ffi_result(entry->run.aes(&state->aes, data));
  case DYNAMIC: {
    dynamic_state* ctx = &state->dynamic;
    if (entry->mode == TC_FFI_AES_DYNAMIC_BLOCK) {
      if (n != TC_AES_BLOCKLEN)
        return TC_FFI_ARGUMENT;
      return ffi_result(entry->run.dynamic(&ctx->key, data));
    }
    if (n % TC_AES_BLOCKLEN)
      return TC_FFI_ARGUMENT;
    if (!ctx->loaded)
      return TC_FFI_ERROR;
    TC_status result = entry->run.cbc(&ctx->key, (TC_buffer){ctx->iv, sizeof ctx->iv}, data);
    if (result != TC_OK)
      ctx->loaded = 0;
    return ffi_result(result);
  }
  case DES_BLOCK:
    if (n != TC_DES_BLOCKLEN)
      return TC_FFI_ARGUMENT;
    return ffi_result(entry->run.des_block(&state->des, data));
  case DES:
    if ((entry->mode == TC_FFI_DES_CBC || entry->mode == TC_FFI_DES_CBC_INVERSE) &&
        n % TC_DES_BLOCKLEN)
      return TC_FFI_ARGUMENT;
    return ffi_result(entry->run.des(&state->des, data));
  case DES_BITS:
    if (partial ? bits / 8 + (bits % 8 != 0) > n : n > SIZE_MAX / 8)
      return TC_FFI_ARGUMENT;
    return ffi_result(entry->run.bits(&state->des, data, partial ? bits : n * 8));
  }
  return TC_FFI_UNSUPPORTED;
}

static int32_t apply(const TC_FFI_workspace* workspace, const TC_bytes* iv, TC_buffer data,
                     int partial, size_t bits)
{
  if (!ffi_workspace_disjoint(workspace, iv ? iv->data : data.data,
                              iv ? iv->length : data.capacity) ||
      workspace->capacity < HEADER)
    return TC_FFI_ARGUMENT;
  uint8_t* storage = workspace->data;
  const cipher_entry* entry = NULL;
  size_t size;
#if TC_ENABLE_CHACHA20 || TC_ENABLE_SALSA20
  if (storage[0] == STREAM_TAG) {
    size_t required = TC_FFI_stream_cipher_workspace_size(storage[1]);
    if (iv || partial || !required)
      return TC_FFI_ARGUMENT;
    size = required - HEADER;
  } else
#endif
  {
    if (storage[0] < CIPHER_TAG || storage[0] >= CIPHER_TAG + ENTRY_COUNT)
      return TC_FFI_ARGUMENT;
    entry = &ciphers[storage[0] - CIPHER_TAG];
    size = state_size(entry, storage[1]);
  }
  if (!size || workspace->capacity < HEADER + size)
    return TC_FFI_ARGUMENT;
  /* The foreign storage may be unaligned. Retain native cleanup on errors. */
  cipher_state state;
  memcpy(&state, storage + HEADER, size);
  int32_t result;
#if TC_ENABLE_CHACHA20 || TC_ENABLE_SALSA20
  if (!entry)
    result = stream_update(storage[1], &state, data);
  else
#endif
    result = iv ? load_iv(entry, &state, *iv) : transform(entry, &state, data, partial, bits);
  memcpy(storage + HEADER, &state, size);
  TC_secure_zero(&state, sizeof state);
  return result;
}

int32_t TC_FFI_CALL TC_FFI_cipher_set_iv(const TC_FFI_workspace* workspace, const uint8_t* iv,
                                         size_t iv_length)
{
  return apply(workspace, &(TC_bytes){iv, iv_length}, (TC_buffer){NULL, 0}, 0, 0);
}

int32_t TC_FFI_CALL TC_FFI_cipher_update(const TC_FFI_workspace* workspace, uint8_t* data,
                                         size_t length)
{
  return apply(workspace, NULL, (TC_buffer){data, length}, 0, 0);
}

int32_t TC_FFI_CALL TC_FFI_cipher_update_bits(const TC_FFI_workspace* workspace, uint8_t* data,
                                              size_t capacity, size_t bit_length)
{
  return apply(workspace, NULL, (TC_buffer){data, capacity}, 1, bit_length);
}

int32_t TC_FFI_CALL TC_FFI_cipher_clear(const TC_FFI_workspace* workspace)
{
  return ffi_workspace_clear(workspace, 1);
}
