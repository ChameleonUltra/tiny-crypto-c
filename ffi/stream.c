/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/aes_dynamic.h>
#include <tiny_crypto/blake2.h>
#include <tiny_crypto/des.h>
#include <tiny_crypto/hash.h>
#include <tiny_crypto/md5.h>
#include <tiny_crypto/kmac.h>
#include "mac_internal.h"
#include "internal_ffi.h"
#include <string.h>

/* The private tag distinguishes a digest from a keyed stream with the same
 * public ID. Only the descriptor table contains function pointers. */
typedef enum { DIGEST, HMAC, CMAC, DYNAMIC_CMAC, KMAC, ISO9797 } stream_kind;
typedef enum { INIT, SET_IV, UPDATE, FINAL, KMAC_FINAL, KMAC_SHORT } stream_operation;
typedef struct {
  TC_bytes custom;
  uint32_t algorithm;
  uint32_t padding;
  size_t digest_length;
} stream_options;

static inline int finishing(stream_operation op)
{
  return op == FINAL || op == KMAC_FINAL || op == KMAC_SHORT;
}

typedef struct {
  stream_kind kind;
  uint32_t id;
  size_t output_size;
  size_t workspace_size;
  TC_status (*apply)(stream_operation op, uint8_t* storage, TC_bytes input, TC_buffer output,
                     const stream_options* options);
} stream_entry;

/* Operate on a typed local copy so the foreign byte buffer needs neither
 * alignment nor a C effective type. Only pointer-free contexts belong here.
 * Commit successful transitions and wipe the copy on every exit. */
#define TYPED_ADAPTER(name, type, clear, init, set_iv, final)                                      \
  static TC_status apply_##name(stream_operation op, uint8_t* storage, TC_bytes input,             \
                                TC_buffer output, const stream_options* options)                   \
  {                                                                                                \
    type ctx;                                                                                      \
    (void)options;                                                                                 \
    TC_status result;                                                                              \
    if (op == INIT) {                                                                              \
      memset(&ctx, 0, sizeof ctx);                                                                 \
      result = init;                                                                               \
    } else {                                                                                       \
      memcpy(&ctx, storage, sizeof ctx);                                                           \
      if (op == SET_IV)                                                                            \
        result = set_iv;                                                                           \
      else if (op == UPDATE)                                                                       \
        result = TC_##name##_update(&ctx, input);                                                  \
      else                                                                                         \
        result = final;                                                                            \
    }                                                                                              \
    if (result == TC_OK && !finishing(op))                                                         \
      memcpy(storage, &ctx, sizeof ctx);                                                           \
    clear(&ctx);                                                                                   \
    return result;                                                                                 \
  }

#define ADAPTER(name, init, set_iv, final)                                                         \
  TYPED_ADAPTER(name, struct TC_##name##_ctx, TC_##name##_ctx_clear, init, set_iv, final)

#if TC_AES_DYNAMIC_CMAC_MASK
TYPED_ADAPTER(AES_dynamic_CMAC, TC_AES_dynamic_CMAC, TC_AES_dynamic_CMAC_clear,
              TC_AES_WIDTH_ALLOWED(TC_AES_DYNAMIC_CMAC_MASK, input.length)
                  ? TC_AES_dynamic_CMAC_init(&ctx, input)
                  : TC_RESULT_ARGUMENT,
              TC_ERROR, TC_AES_dynamic_CMAC_final(&ctx, output))
#endif

#define DIGEST_ADAPTER(name)                                                                       \
  ADAPTER(name, TC_##name##_init(&ctx), TC_ERROR, TC_##name##_final(&ctx, output.data))
#define HMAC_ADAPTER(name)                                                                         \
  ADAPTER(name, TC_##name##_init(&ctx, input), TC_ERROR, TC_##name##_final(&ctx, output.data))
#define CMAC_ADAPTER(name)                                                                         \
  ADAPTER(name, TC_##name##_init(&ctx, input), TC_##name##_set_iv(&ctx, input),                    \
          TC_##name##_final(&ctx, output))
#define STREAM(kind, name, size) kind##_ADAPTER(name)
#include "stream_algorithms.inc"
#undef STREAM
#undef CMAC_ADAPTER
#undef HMAC_ADAPTER
#undef DIGEST_ADAPTER
/* These streams need additional arguments at initialization. Keep their
 * private tags out of the public HMAC and CMAC algorithm lookup. */
enum { KMAC_ID = 0x7e, ISO9797_ID = 0x7f, MAC_FLAG = 0x80 };
#if TC_KMAC256_CAN_GENERATE_STREAM
ADAPTER(KMAC256, TC_KMAC256_init(&ctx, input, options->custom), TC_ERROR,
        op == KMAC_SHORT ? TC_KMAC256_final_short_tag(&ctx, output)
                         : TC_KMAC256_final(&ctx, output))
static const stream_entry kmac_stream = {KMAC, KMAC_ID, 0, 1 + sizeof(struct TC_KMAC256_ctx),
                                         apply_KMAC256};
#endif
#if TC_DES_ISO9797_DIRECTION_MASK(GENERATE_STREAM)
ADAPTER(DES_ISO9797,
        TC_DES_ISO9797_init(&ctx, (TC_DES_ISO9797_algorithm)options->algorithm,
                            (TC_DES_ISO9797_padding)options->padding, input),
        TC_ERROR, TC_DES_ISO9797_final(&ctx, output))
static const stream_entry iso_stream = {ISO9797, ISO9797_ID, TC_DES_BLOCKLEN,
                                        1 + sizeof(struct TC_DES_ISO9797_ctx), apply_DES_ISO9797};
#endif
#if TC_ENABLE_BLAKE2
ADAPTER(BLAKE2B, TC_BLAKE2B_init(&ctx, options->digest_length, input), TC_ERROR,
        TC_BLAKE2B_final(&ctx, output))
ADAPTER(BLAKE2S, TC_BLAKE2S_init(&ctx, options->digest_length, input), TC_ERROR,
        TC_BLAKE2S_final(&ctx, output))
#endif
#undef ADAPTER
#undef TYPED_ADAPTER

/* BLAKE2 uses the digest lifecycle with an explicit output length. Keep
 * these selectors out of the fixed-size hash_init lookup. */
static const stream_entry* blake2_find(uint32_t algorithm)
{
#if TC_ENABLE_BLAKE2
  static const stream_entry b = {DIGEST, TC_FFI_BLAKE2B, TC_BLAKE2B_MAX_DIGESTLEN,
                                 1 + sizeof(struct TC_BLAKE2B_ctx), apply_BLAKE2B};
  static const stream_entry s = {DIGEST, TC_FFI_BLAKE2S, TC_BLAKE2S_MAX_DIGESTLEN,
                                 1 + sizeof(struct TC_BLAKE2S_ctx), apply_BLAKE2S};
  if (algorithm == b.id)
    return &b;
  if (algorithm == s.id)
    return &s;
#else
  (void)algorithm;
#endif
  return NULL;
}

#define STREAM(kind, name, size)                                                                   \
  {kind, TC_FFI_##name, size, 1 + sizeof(struct TC_##name##_ctx), apply_##name},
static const stream_entry streams[] = {
#include "stream_algorithms.inc"
#if TC_AES_DYNAMIC_CMAC_MASK
    {DYNAMIC_CMAC, TC_FFI_AES_DYNAMIC_CMAC, TC_AES_BLOCKLEN, 1 + sizeof(TC_AES_dynamic_CMAC),
     apply_AES_dynamic_CMAC},
#endif
    {DIGEST, 0, 0, 0, NULL}};
#undef STREAM

static const stream_entry* stream_find(int keyed, uint32_t algorithm)
{
  for (const stream_entry* entry = streams; entry->apply; ++entry)
    if (entry->id == algorithm && (entry->kind != DIGEST) == keyed)
      return entry;
  return NULL;
}

static const stream_entry* active_stream(int keyed, uint8_t tag)
{
  if (((tag & MAC_FLAG) != 0) != keyed)
    return NULL;
#if TC_KMAC256_CAN_GENERATE_STREAM
  if (tag == (MAC_FLAG | KMAC_ID))
    return &kmac_stream;
#endif
#if TC_DES_ISO9797_DIRECTION_MASK(GENERATE_STREAM)
  if (tag == (MAC_FLAG | ISO9797_ID))
    return &iso_stream;
#endif
  if (!keyed && (tag == TC_FFI_BLAKE2B || tag == TC_FFI_BLAKE2S))
    return blake2_find(tag);
  return stream_find(keyed, (uint32_t)(tag & (MAC_FLAG - 1)));
}

static int32_t stream_init(const stream_entry* stream, TC_bytes key, const stream_options* options,
                           const TC_FFI_workspace* workspace)
{
  if (!stream)
    return TC_FFI_UNSUPPORTED;
  if (!ffi_workspace_disjoint(workspace, key.data, key.length))
    return TC_FFI_ARGUMENT;
  if (workspace->capacity < stream->workspace_size)
    return TC_FFI_LIMIT;
  uint8_t* storage = workspace->data;
  TC_secure_zero(storage, workspace->capacity);
  TC_status result = stream->apply(INIT, storage + 1, key, (TC_buffer){NULL, 0}, options);
  if (result == TC_OK)
    storage[0] = (uint8_t)(stream->id | (stream->kind == DIGEST ? 0 : MAC_FLAG));
  return ffi_result(result);
}

static int32_t stream_apply(const TC_FFI_workspace* workspace, int keyed, stream_operation op,
                            TC_bytes input, TC_buffer output)
{
  const void* data = finishing(op) ? output.data : input.data;
  const size_t size = finishing(op) ? output.capacity : input.length;
  if ((finishing(op) && !data) || !ffi_workspace_disjoint(workspace, data, size))
    return TC_FFI_ARGUMENT;
  uint8_t* storage = workspace->data;
  const stream_entry* stream = active_stream(keyed, storage[0]);
  if (!stream)
    return TC_FFI_ARGUMENT;
  /* KMAC binds the requested length. Fixed-size final treats it as capacity. */
  if ((op == FINAL && stream->kind == KMAC) ||
      ((op == KMAC_FINAL || op == KMAC_SHORT) && stream->kind != KMAC))
    return TC_FFI_ARGUMENT;
  if (workspace->capacity < stream->workspace_size)
    return TC_FFI_LIMIT;
  if (op == FINAL) {
    size_t required = stream->output_size;
#if TC_ENABLE_BLAKE2
    /* The workspace may be unaligned. Inspect the byte-sized field only
     * after checking its entire context fits. Preserve short-output retry. */
    if (!keyed && (stream->id == TC_FFI_BLAKE2B || stream->id == TC_FFI_BLAKE2S)) {
      size_t offset = stream->id == TC_FFI_BLAKE2B ? offsetof(struct TC_BLAKE2B_ctx, digest_length)
                                                   : offsetof(struct TC_BLAKE2S_ctx, digest_length);
      required = storage[1 + offset];
      if (required == 0 || required > stream->output_size)
        return TC_FFI_ARGUMENT;
      output.capacity = required;
    }
#endif
    if (size < required)
      return TC_FFI_LIMIT;
  }
  if (op == SET_IV) {
    if (stream->kind != CMAC)
      return TC_FFI_UNSUPPORTED;
    if (size != stream->output_size)
      return TC_FFI_ARGUMENT;
  }
  TC_status result = stream->apply(op, storage + 1, input, output, NULL);
  if (finishing(op) || (op == UPDATE && result != TC_OK))
    TC_secure_zero(storage, workspace->capacity);
  return ffi_result(result);
}

size_t TC_FFI_CALL TC_FFI_blake2_workspace_size(uint32_t algorithm)
{
  const stream_entry* stream = blake2_find(algorithm);
  return stream ? stream->workspace_size : 0;
}

int32_t TC_FFI_CALL TC_FFI_blake2_init(uint32_t algorithm, size_t digest_length, const uint8_t* key,
                                       size_t key_length, const TC_FFI_workspace* workspace)
{
  const stream_entry* stream = blake2_find(algorithm);
  if (!stream)
    return TC_FFI_UNSUPPORTED;
  /* RFC 7693 section 2.1 gives each variant equal key and digest maxima. */
  if (!digest_length || digest_length > stream->output_size || key_length > stream->output_size)
    return TC_FFI_ARGUMENT;
  const stream_options options = {.digest_length = digest_length};
  return stream_init(stream, (TC_bytes){key, key_length}, &options, workspace);
}

size_t TC_FFI_CALL TC_FFI_hash_size(uint32_t algorithm)
{
  const stream_entry* stream = stream_find(0, algorithm);
  return stream ? stream->output_size : 0;
}

size_t TC_FFI_CALL TC_FFI_hash_workspace_size(uint32_t algorithm)
{
  const stream_entry* stream = stream_find(0, algorithm);
  return stream ? stream->workspace_size : 0;
}

int32_t TC_FFI_CALL TC_FFI_hash_init(uint32_t algorithm, const TC_FFI_workspace* workspace)
{
  return stream_init(stream_find(0, algorithm), (TC_bytes){NULL, 0}, NULL, workspace);
}

int32_t TC_FFI_CALL TC_FFI_hash_update(const TC_FFI_workspace* workspace, const uint8_t* input,
                                       size_t length)
{
  return stream_apply(workspace, 0, UPDATE, (TC_bytes){input, length}, (TC_buffer){NULL, 0});
}

int32_t TC_FFI_CALL TC_FFI_hash_final(const TC_FFI_workspace* workspace, uint8_t* output,
                                      size_t capacity)
{
  return stream_apply(workspace, 0, FINAL, (TC_bytes){NULL, 0}, (TC_buffer){output, capacity});
}

int32_t TC_FFI_CALL TC_FFI_hash_clear(const TC_FFI_workspace* workspace)
{
  return ffi_workspace_clear(workspace, 1);
}

size_t TC_FFI_CALL TC_FFI_mac_stream_size(uint32_t algorithm)
{
  const stream_entry* stream = stream_find(1, algorithm);
  return stream ? stream->output_size : 0;
}

size_t TC_FFI_CALL TC_FFI_mac_stream_workspace_size(uint32_t algorithm)
{
  const stream_entry* stream = stream_find(1, algorithm);
  return stream ? stream->workspace_size : 0;
}

int32_t TC_FFI_CALL TC_FFI_mac_stream_init(uint32_t algorithm, const uint8_t* key,
                                           size_t key_length, const TC_FFI_workspace* workspace)
{
  return stream_init(stream_find(1, algorithm), (TC_bytes){key, key_length}, NULL, workspace);
}

int32_t TC_FFI_CALL TC_FFI_mac_stream_set_iv(const TC_FFI_workspace* workspace, const uint8_t* iv,
                                             size_t length)
{
  return stream_apply(workspace, 1, SET_IV, (TC_bytes){iv, length}, (TC_buffer){NULL, 0});
}

int32_t TC_FFI_CALL TC_FFI_mac_stream_update(const TC_FFI_workspace* workspace,
                                             const uint8_t* input, size_t length)
{
  return stream_apply(workspace, 1, UPDATE, (TC_bytes){input, length}, (TC_buffer){NULL, 0});
}

int32_t TC_FFI_CALL TC_FFI_mac_stream_final(const TC_FFI_workspace* workspace, uint8_t* output,
                                            size_t capacity)
{
  return stream_apply(workspace, 1, FINAL, (TC_bytes){NULL, 0}, (TC_buffer){output, capacity});
}

int32_t TC_FFI_CALL TC_FFI_mac_stream_clear(const TC_FFI_workspace* workspace)
{
  return ffi_workspace_clear(workspace, 1);
}

size_t TC_FFI_CALL TC_FFI_kmac256_workspace_size(void)
{
#if TC_KMAC256_CAN_GENERATE_STREAM
  return kmac_stream.workspace_size;
#else
  return 0;
#endif
}

int32_t TC_FFI_CALL TC_FFI_kmac256_init(const uint8_t* key, size_t key_length,
                                        const uint8_t* custom, size_t custom_length,
                                        const TC_FFI_workspace* workspace)
{
#if TC_KMAC256_CAN_GENERATE_STREAM
  if (!tc_kmac_length(key_length) || !tc_kmac_length(custom_length) ||
      !ffi_workspace_disjoint(workspace, custom, custom_length))
    return TC_FFI_ARGUMENT;
  const stream_options options = {.custom = {custom, custom_length}};
  return stream_init(&kmac_stream, (TC_bytes){key, key_length}, &options, workspace);
#else
  (void)key;
  (void)key_length;
  (void)custom;
  (void)custom_length;
  (void)workspace;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_kmac256_final(const TC_FFI_workspace* workspace, uint32_t policy,
                                         uint8_t* tag, size_t tag_length)
{
  if (!TC_KMAC256_CAN_GENERATE_STREAM)
    return TC_FFI_UNSUPPORTED;
  if (!ffi_kmac_tag_valid(policy, tag, tag_length))
    return TC_FFI_ARGUMENT;
  return stream_apply(workspace, 1, policy == TC_FFI_MAC_SHORT ? KMAC_SHORT : KMAC_FINAL,
                      (TC_bytes){NULL, 0}, (TC_buffer){tag, tag_length});
}

size_t TC_FFI_CALL TC_FFI_iso9797_workspace_size(void)
{
#if TC_DES_ISO9797_DIRECTION_MASK(GENERATE_STREAM)
  return iso_stream.workspace_size;
#else
  return 0;
#endif
}

int32_t TC_FFI_CALL TC_FFI_iso9797_init(uint32_t algorithm, uint32_t padding, const uint8_t* key,
                                        size_t key_length, const TC_FFI_workspace* workspace)
{
#if TC_DES_ISO9797_DIRECTION_MASK(GENERATE_STREAM)
  if (!TC_FFI_iso9797_available(TC_FFI_MAC_STREAM, algorithm, padding, key_length))
    return TC_FFI_UNSUPPORTED;
  const stream_options options = {.algorithm = algorithm, .padding = padding};
  return stream_init(&iso_stream, (TC_bytes){key, key_length}, &options, workspace);
#else
  (void)algorithm;
  (void)padding;
  (void)key;
  (void)key_length;
  (void)workspace;
  return TC_FFI_UNSUPPORTED;
#endif
}
