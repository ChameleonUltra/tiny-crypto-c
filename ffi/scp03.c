/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <string.h>
#include <tiny_crypto/scp.h>
#include "internal_ffi.h"

int32_t TC_FFI_CALL TC_FFI_scp03_implementation_check(uint8_t implementation)
{
#if TC_SCP_ENABLE_03
  return ffi_result(TC_SCP03_implementation_check(implementation));
#else
  (void)implementation;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_SCP_ENABLE_03
static int ffi_scp03_workspace_valid(const TC_FFI_workspace* workspace)
{
  return ffi_workspace_valid(workspace, TC_SCP03_session_alignment());
}

static int ffi_scp03_begin_buffers(const TC_FFI_workspace* workspace,
                                   const TC_FFI_scp03_configuration* configuration,
                                   const TC_FFI_scp03_challenges* challenges,
                                   const TC_FFI_bytes* peer, const TC_FFI_workspace* output,
                                   size_t* written)
{
  if (!configuration || !challenges || !ffi_scp03_workspace_valid(workspace))
    return 0;
  const TC_bytes inputs[] = {{(const uint8_t*)workspace, sizeof *workspace},
                             {(const uint8_t*)configuration, sizeof *configuration},
                             {(const uint8_t*)challenges, sizeof *challenges},
                             {(const uint8_t*)peer, peer ? sizeof *peer : 0},
                             {(const uint8_t*)output, output ? sizeof *output : 0},
                             ffi_bytes(configuration->static_encryption),
                             ffi_bytes(configuration->static_mac),
                             ffi_bytes(challenges->host),
                             ffi_bytes(challenges->card),
                             peer ? ffi_bytes(*peer) : (TC_bytes){NULL, 0}};
  const TC_bytes writes[] = {{workspace->data, workspace->capacity},
                             {output ? output->data : NULL, output ? output->capacity : 0},
                             {(const uint8_t*)written, written ? sizeof *written : 0}};
  return tc_internal_writes_disjoint(writes, sizeof writes / sizeof writes[0], inputs,
                                     sizeof inputs / sizeof inputs[0]);
}

static TC_SCP03_configuration
ffi_scp03_configuration(const TC_FFI_scp03_configuration* configuration)
{
  return (TC_SCP03_configuration){.implementation = configuration->implementation,
                                  .static_encryption = ffi_bytes(configuration->static_encryption),
                                  .static_mac = ffi_bytes(configuration->static_mac)};
}
#endif

int32_t TC_FFI_CALL TC_FFI_scp03_host_begin(const TC_FFI_workspace* workspace,
                                            const TC_FFI_scp03_configuration* configuration,
                                            const TC_FFI_scp03_challenges* challenges,
                                            const TC_FFI_bytes* card_cryptogram)
{
#if TC_SCP03_ENABLE_HOST
  if (!card_cryptogram ||
      !ffi_scp03_begin_buffers(workspace, configuration, challenges, card_cryptogram, NULL, NULL))
    return TC_FFI_ARGUMENT;
  const TC_SCP03_configuration native = ffi_scp03_configuration(configuration);
  return ffi_result(TC_SCP03_host_begin(
      ffi_buffer(*workspace), &native,
      (TC_SCP03_challenges){ffi_bytes(challenges->host), ffi_bytes(challenges->card)},
      ffi_bytes(*card_cryptogram)));
#else
  (void)workspace;
  (void)configuration;
  (void)challenges;
  (void)card_cryptogram;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp03_card_begin(const TC_FFI_workspace* workspace,
                                            const TC_FFI_scp03_configuration* configuration,
                                            const TC_FFI_scp03_challenges* challenges,
                                            const TC_FFI_workspace* output, size_t* written)
{
#if TC_SCP03_ENABLE_CARD
  if (!output || !written ||
      !ffi_scp03_begin_buffers(workspace, configuration, challenges, NULL, output, written))
    return TC_FFI_ARGUMENT;
  const TC_SCP03_configuration native = ffi_scp03_configuration(configuration);
  TC_bytes cryptogram;
  const TC_SCP_result result = TC_SCP03_card_begin(
      ffi_buffer(*workspace), &native,
      (TC_SCP03_challenges){ffi_bytes(challenges->host), ffi_bytes(challenges->card)},
      ffi_buffer(*output), &cryptogram);
  if (result == TC_SCP_OK)
    *written = cryptogram.length;
  return ffi_result(result);
#else
  (void)workspace;
  (void)configuration;
  (void)challenges;
  (void)output;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp03_session_begin_rmac(const TC_FFI_workspace* workspace,
                                                    uint8_t response_security)
{
#if TC_SCP_ENABLE_03
  if (!ffi_scp03_workspace_valid(workspace))
    return TC_FFI_ARGUMENT;
  return ffi_result(TC_SCP03_session_begin_rmac(ffi_buffer(*workspace), response_security));
#else
  (void)workspace;
  (void)response_security;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp03_session_end_rmac(const TC_FFI_workspace* workspace)
{
#if TC_SCP_ENABLE_03
  if (!ffi_scp03_workspace_valid(workspace))
    return TC_FFI_ARGUMENT;
  return ffi_result(TC_SCP03_session_end_rmac(ffi_buffer(*workspace)));
#else
  (void)workspace;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp03_host_external_command(const TC_FFI_workspace* workspace,
                                                       uint8_t cla, uint8_t security_level,
                                                       const TC_FFI_workspace* output,
                                                       size_t* written)
{
#if TC_SCP03_ENABLE_HOST
  if (!output || !written || !ffi_scp03_workspace_valid(workspace))
    return TC_FFI_ARGUMENT;
  const TC_bytes inputs[] = {{(const uint8_t*)workspace, sizeof *workspace},
                             {(const uint8_t*)output, sizeof *output}};
  const TC_bytes writes[] = {{workspace->data, workspace->capacity},
                             {output->data, output->capacity},
                             {(const uint8_t*)written, sizeof *written}};
  if (!tc_internal_writes_disjoint(writes, sizeof writes / sizeof writes[0], inputs,
                                   sizeof inputs / sizeof inputs[0]))
    return TC_FFI_ARGUMENT;

  TC_SCP_command command;
  const TC_SCP_result result = TC_SCP03_host_external_command(
      ffi_buffer(*workspace), cla, security_level, ffi_buffer(*output), &command);
  if (result == TC_SCP_OK)
    *written = command.data.length;
  return ffi_result(result);
#else
  (void)workspace;
  (void)cla;
  (void)security_level;
  (void)output;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp03_host_external_finish(const TC_FFI_workspace* workspace,
                                                      uint16_t status_word)
{
#if TC_SCP03_ENABLE_HOST
  if (!ffi_scp03_workspace_valid(workspace))
    return TC_FFI_ARGUMENT;
  return ffi_result(TC_SCP03_host_external_finish(ffi_buffer(*workspace), status_word));
#else
  (void)workspace;
  (void)status_word;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp03_card_external_accept(const TC_FFI_workspace* workspace,
                                                      uint8_t cla, uint8_t ins, uint8_t p1,
                                                      uint8_t p2, const uint8_t* data,
                                                      size_t length)
{
#if TC_SCP03_ENABLE_CARD
  const TC_bytes body = {data, length};
  if (!ffi_scp03_workspace_valid(workspace) ||
      !tc_internal_writes_disjoint(&(TC_bytes){workspace->data, workspace->capacity}, 1, &body, 1))
    return TC_FFI_ARGUMENT;
  return ffi_result(TC_SCP03_card_external_accept(ffi_buffer(*workspace),
                                                  (TC_SCP_command){cla, ins, p1, p2, body}));
#else
  (void)workspace;
  (void)cla;
  (void)ins;
  (void)p1;
  (void)p2;
  (void)data;
  (void)length;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_SCP_ENABLE_03
/* Byte arrays keep this workspace movable and byte-aligned. Never retain
 * caller pointers or native buffer descriptors in the stored keys. */
typedef struct {
  uint8_t width, mode;
  uint8_t encryption[32], mac[32], rmac[32], host[16], card[16];
} scp03_keys;

static scp03_keys* key_storage(const TC_FFI_workspace* storage)
{
  if (!ffi_workspace_valid(storage, 1) || storage->capacity != sizeof(scp03_keys))
    return NULL;
  return storage->data;
}

static const scp03_keys* active_keys(const TC_FFI_workspace* storage)
{
  const scp03_keys* keys = key_storage(storage);
  return keys && (keys->width == 16 || keys->width == 24 || keys->width == 32) &&
                 (keys->mode == 8 || keys->mode == 16)
             ? keys
             : NULL;
}

static int valid_output(const TC_FFI_workspace* storage, TC_FFI_workspace output)
{
  return ffi_workspace_disjoint(storage, output.data, output.capacity);
}
#endif

size_t TC_FFI_CALL TC_FFI_scp03_keys_size(void)
{
#if TC_SCP_ENABLE_03
  return sizeof(scp03_keys);
#else
  return 0;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp03_keys_clear(const TC_FFI_workspace* storage)
{
#if TC_SCP_ENABLE_03
  scp03_keys* k = key_storage(storage);
  if (!k)
    return TC_FFI_ARGUMENT;
  TC_SCP03_session_keys keys = {
      {k->encryption, sizeof k->encryption}, {k->mac, sizeof k->mac}, {k->rmac, sizeof k->rmac}, 0};
  TC_SCP03_session_keys_clear(&keys);
  TC_secure_zero(k, sizeof *k);
  return TC_FFI_OK;
#else
  (void)storage;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp03_derive_keys(const TC_FFI_workspace* storage,
                                             const TC_FFI_scp03_configuration* config,
                                             const TC_FFI_scp03_challenges* challenges)
{
#if TC_SCP_ENABLE_03
  scp03_keys* k = key_storage(storage);
  if (!k || !config || !challenges)
    return TC_FFI_ARGUMENT;
  const TC_bytes reads[] = {{(const uint8_t*)config, sizeof *config},
                            {(const uint8_t*)challenges, sizeof *challenges},
                            ffi_bytes(config->static_encryption),
                            ffi_bytes(config->static_mac),
                            ffi_bytes(challenges->host),
                            ffi_bytes(challenges->card)};
  const TC_bytes write = {(const uint8_t*)k, sizeof *k};
  if (!tc_internal_writes_disjoint(&write, 1, reads, 6))
    return TC_FFI_ARGUMENT;
  TC_secure_zero(k, sizeof *k);
  TC_SCP_result result = TC_SCP03_implementation_check(config->implementation);
  if (result != TC_SCP_OK)
    return ffi_result(result);
  const size_t width = reads[2].length;
  const TC_SCP03_mode mode = (config->implementation & 1u) ? TC_SCP03_S16 : TC_SCP03_S8;
  if (width > sizeof k->mac)
    return TC_FFI_ARGUMENT;
  TC_SCP03_session_keys keys;
  result = TC_SCP03_session_keys_init(&keys, (TC_buffer){k->encryption, width},
                                      (TC_buffer){k->mac, width}, (TC_buffer){k->rmac, width});
  if (result != TC_SCP_OK)
    return ffi_result(result);
  result = TC_SCP03_session_keys_derive(reads[2], reads[3], mode, reads[4], reads[5], &keys);
  if (result != TC_SCP_OK) {
    TC_SCP03_session_keys_clear(&keys);
    return ffi_result(result);
  }
  k->width = (uint8_t)width;
  k->mode = (uint8_t)mode;
  memcpy(k->host, reads[4].data, k->mode);
  memcpy(k->card, reads[5].data, k->mode);
  return TC_FFI_OK;
#else
  (void)storage;
  (void)config;
  (void)challenges;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp03_derive_card_challenge(TC_FFI_bytes encryption,
                                                       TC_FFI_bytes counter, TC_FFI_bytes aid,
                                                       TC_FFI_workspace output)
{
#if TC_SCP_ENABLE_03
  if (output.capacity != 8 && output.capacity != 16)
    return TC_FFI_ARGUMENT;
  const TC_bytes reads[] = {ffi_bytes(encryption), ffi_bytes(counter), ffi_bytes(aid)};
  const TC_bytes write = {output.data, output.capacity};
  if (!tc_internal_writes_disjoint(&write, 1, reads, 3))
    return TC_FFI_ARGUMENT;
  return ffi_result(TC_SCP03_pseudorandom_card_challenge(reads[0], (TC_SCP03_mode)output.capacity,
                                                         reads[1], reads[2], ffi_buffer(output)));
#else
  (void)encryption;
  (void)counter;
  (void)aid;
  (void)output;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp03_cryptogram(const TC_FFI_workspace* storage, uint32_t sender,
                                            TC_FFI_workspace output)
{
#if TC_SCP_ENABLE_03
  const scp03_keys* k = active_keys(storage);
  if (!k || (sender != TC_FFI_SCP_HOST && sender != TC_FFI_SCP_CARD))
    return TC_FFI_ARGUMENT;
  if (!valid_output(storage, output))
    return TC_FFI_ARGUMENT;
#if TC_SCP03_ENABLE_HOST
  if (sender == TC_FFI_SCP_HOST)
    return ffi_result(TC_SCP03_host_cryptogram((TC_bytes){k->mac, k->width}, (TC_SCP03_mode)k->mode,
                                               (TC_bytes){k->host, k->mode},
                                               (TC_bytes){k->card, k->mode}, ffi_buffer(output)));
#endif
#if TC_SCP03_ENABLE_CARD
  if (sender == TC_FFI_SCP_CARD)
    return ffi_result(TC_SCP03_card_cryptogram((TC_bytes){k->mac, k->width}, (TC_SCP03_mode)k->mode,
                                               (TC_bytes){k->host, k->mode},
                                               (TC_bytes){k->card, k->mode}, ffi_buffer(output)));
#endif
  return TC_FFI_UNSUPPORTED;
#else
  (void)storage;
  (void)sender;
  (void)output;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp03_verify_cryptogram(const TC_FFI_workspace* storage, uint32_t sender,
                                                   TC_FFI_bytes proof)
{
#if TC_SCP_ENABLE_03
  const scp03_keys* k = active_keys(storage);
  if (!k || (sender != TC_FFI_SCP_HOST && sender != TC_FFI_SCP_CARD))
    return TC_FFI_ARGUMENT;
#if TC_SCP03_ENABLE_CARD
  if (sender == TC_FFI_SCP_HOST)
    return ffi_result(TC_SCP03_host_cryptogram_verify(
        (TC_bytes){k->mac, k->width}, (TC_SCP03_mode)k->mode, (TC_bytes){k->host, k->mode},
        (TC_bytes){k->card, k->mode}, ffi_bytes(proof)));
#endif
#if TC_SCP03_ENABLE_HOST
  if (sender == TC_FFI_SCP_CARD)
    return ffi_result(TC_SCP03_card_cryptogram_verify(
        (TC_bytes){k->mac, k->width}, (TC_SCP03_mode)k->mode, (TC_bytes){k->host, k->mode},
        (TC_bytes){k->card, k->mode}, ffi_bytes(proof)));
#endif
  (void)proof;
  return TC_FFI_UNSUPPORTED;
#else
  (void)storage;
  (void)sender;
  (void)proof;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp03_command_mac(const TC_FFI_workspace* storage, TC_FFI_bytes chain,
                                             TC_FFI_bytes header, TC_FFI_bytes data,
                                             TC_FFI_workspace tag, TC_FFI_workspace next)
{
#if TC_SCP_ENABLE_03
  const scp03_keys* k = active_keys(storage);
  const TC_bytes reads[] = {ffi_bytes(chain), ffi_bytes(header), ffi_bytes(data)};
  const TC_bytes writes[] = {{tag.data, tag.capacity}, {next.data, next.capacity}};
  if (!k || header.length != 4 || !valid_output(storage, tag) || !valid_output(storage, next) ||
      !tc_internal_writes_disjoint(writes, 2, reads, 3))
    return TC_FFI_ARGUMENT;
  TC_SCP_command command = {header.data[0], header.data[1], header.data[2], header.data[3],
                            reads[2]};
  return ffi_result(TC_SCP03_command_mac((TC_bytes){k->mac, k->width}, (TC_SCP03_mode)k->mode,
                                         reads[0], command, ffi_buffer(tag), ffi_buffer(next)));
#else
  (void)storage;
  (void)chain;
  (void)header;
  (void)data;
  (void)tag;
  (void)next;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp03_response_mac(const TC_FFI_workspace* storage, TC_FFI_bytes chain,
                                              TC_FFI_bytes data, uint16_t sw, TC_FFI_workspace tag)
{
#if TC_SCP_ENABLE_03
  const scp03_keys* k = active_keys(storage);
  const TC_bytes reads[] = {ffi_bytes(chain), ffi_bytes(data)};
  const TC_bytes write = {tag.data, tag.capacity};
  if (!k || !valid_output(storage, tag) || !tc_internal_writes_disjoint(&write, 1, reads, 2))
    return TC_FFI_ARGUMENT;
  return ffi_result(TC_SCP03_response_mac((TC_bytes){k->rmac, k->width}, (TC_SCP03_mode)k->mode,
                                          reads[0], reads[1], sw, ffi_buffer(tag)));
#else
  (void)storage;
  (void)chain;
  (void)data;
  (void)sw;
  (void)tag;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp03_encrypt(const TC_FFI_workspace* storage, uint32_t sender,
                                         uint32_t counter, TC_FFI_bytes input,
                                         TC_FFI_workspace data, size_t* written)
{
#if TC_SCP_ENABLE_03
  const scp03_keys* k = active_keys(storage);
  if (!k || !counter || !written || !valid_output(storage, data) ||
      !ffi_workspace_disjoint(storage, written, sizeof *written) ||
      !tc_internal_ranges_disjoint(written, sizeof *written, data.data, data.capacity))
    return TC_FFI_ARGUMENT;
  if (!tc_internal_ranges_disjoint(written, sizeof *written, input.data, input.length))
    return TC_FFI_ARGUMENT;
  const TC_bytes key = {k->encryption, k->width};
  if (sender == TC_FFI_SCP_HOST)
    return ffi_result(
        TC_SCP03_command_encrypt(key, counter, ffi_bytes(input), ffi_buffer(data), written));
  if (sender == TC_FFI_SCP_CARD)
    return ffi_result(
        TC_SCP03_response_encrypt(key, counter, ffi_bytes(input), ffi_buffer(data), written));
  return TC_FFI_ARGUMENT;
#else
  (void)storage;
  (void)sender;
  (void)counter;
  (void)input;
  (void)data;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp03_decrypt(const TC_FFI_workspace* storage, uint32_t sender,
                                         uint32_t counter, TC_FFI_workspace data, size_t* written)
{
#if TC_SCP_ENABLE_03
  const scp03_keys* k = active_keys(storage);
  if (!k || !counter || !written || !valid_output(storage, data) ||
      !ffi_workspace_disjoint(storage, written, sizeof *written) ||
      !tc_internal_ranges_disjoint(written, sizeof *written, data.data, data.capacity))
    return TC_FFI_ARGUMENT;
  const TC_bytes key = {k->encryption, k->width};
  if (sender == TC_FFI_SCP_HOST)
    return ffi_result(TC_SCP03_command_decrypt(key, counter, ffi_buffer(data), written));
  if (sender == TC_FFI_SCP_CARD)
    return ffi_result(TC_SCP03_response_decrypt(key, counter, ffi_buffer(data), written));
  return TC_FFI_ARGUMENT;
#else
  (void)storage;
  (void)sender;
  (void)counter;
  (void)data;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}
