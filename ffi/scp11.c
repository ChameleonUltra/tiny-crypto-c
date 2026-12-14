/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <string.h>
#include <tiny_crypto/scp.h>
#include "internal_ffi.h"
#include "ec_ffi_internal.h"
#include "ec_internal.h"
#include "parse_internal.h"

int32_t TC_FFI_CALL TC_FFI_scp11_authorizations_parse(TC_FFI_bytes value, size_t* layout,
                                                      size_t capacity)
{
#if TC_SCP_ENABLE_11
  const int32_t storage = ffi_check_layout(value, layout, capacity, 4);
  if (storage != TC_FFI_OK)
    return storage;
  TC_SCP11_authorizations rules;
  const TC_SCP_result status = TC_SCP11_authorizations_parse(ffi_bytes(value), &rules);
  if (status == TC_SCP_OK) {
    const TC_bytes templates[] = {rules.registry, rules.system};
    ffi_fields(value.data, templates, 2, layout);
  }
  return ffi_result(status);
#else
  (void)value;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp11_authorizations_match_aid(TC_FFI_bytes registry,
                                                          TC_FFI_bytes system, uint8_t rule,
                                                          TC_FFI_bytes aid)
{
#if TC_SCP_ENABLE_11
  const TC_SCP11_authorizations rules = {ffi_bytes(registry), ffi_bytes(system)};
  return ffi_result(
      TC_SCP11_authorizations_match_aid(&rules, (TC_SCP11_aid_rule)rule, ffi_bytes(aid)));
#else
  (void)registry;
  (void)system;
  (void)rule;
  (void)aid;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp11_authorizations_check_privileges(TC_FFI_bytes registry,
                                                                 TC_FFI_bytes requested)
{
#if TC_SCP_ENABLE_11
  const TC_SCP11_authorizations rules = {ffi_bytes(registry), {NULL, 0}};
  return ffi_result(TC_SCP11_authorizations_check_privileges(&rules, ffi_bytes(requested)));
#else
  (void)registry;
  (void)requested;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp11_authorizations_check_memory(TC_FFI_bytes system, uint8_t kind,
                                                             const uint32_t* effective_grant)
{
#if TC_SCP_ENABLE_11
  const TC_SCP11_authorizations rules = {{NULL, 0}, ffi_bytes(system)};
  return ffi_result(
      TC_SCP11_authorizations_check_memory(&rules, (TC_SCP11_memory_kind)kind, effective_grant));
#else
  (void)system;
  (void)kind;
  (void)effective_grant;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp11_authorizations_store_data(TC_FFI_bytes system, uint8_t format,
                                                           TC_FFI_bytes data)
{
#if TC_SCP_ENABLE_11
  const TC_SCP11_authorizations rules = {{NULL, 0}, ffi_bytes(system)};
  return ffi_result(TC_SCP11_authorizations_store_data(&rules, (TC_SCP11_store_data_format)format,
                                                       ffi_bytes(data)));
#else
  (void)system;
  (void)format;
  (void)data;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_SCP_ENABLE_11
static TC_EC_curve scp11_curve(uint32_t curve)
{
  return curve == TC_FFI_P192 ? TC_EC_UNKNOWN : ffi_ec_curve(curve);
}
#endif

size_t TC_FFI_CALL TC_FFI_scp11_ec_workspace_size(uint32_t curve)
{
#if TC_SCP_ENABLE_11
  return tc_ec_scp11_coordinate_bytes(scp11_curve(curve)) ? sizeof(TC_EC_workspace) : 0;
#else
  (void)curve;
  return 0;
#endif
}

size_t TC_FFI_CALL TC_FFI_scp11_ec_workspace_alignment(uint32_t curve)
{
#if TC_SCP_ENABLE_11
  return tc_ec_scp11_coordinate_bytes(scp11_curve(curve)) ? offsetof(aligned_ec_workspace, value)
                                                          : 0;
#else
  (void)curve;
  return 0;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp11_auth_command(const TC_FFI_scp11_auth_command_request* request,
                                              const TC_FFI_workspace* output, size_t* written)
{
#if TC_SCP_ENABLE_11 && TC_SCP11_ENABLE_HOST
  if (!request || !written)
    return TC_FFI_ARGUMENT;
  const TC_buffer destination = output ? ffi_buffer(*output) : (TC_buffer){NULL, 0};
  if (output && !output->data)
    return TC_FFI_ARGUMENT;
  const TC_bytes inputs[] = {
      {(const uint8_t*)request, sizeof *request},
      {(const uint8_t*)output, output ? sizeof *output : 0},
      ffi_bytes(request->host_id),
      ffi_bytes(request->ca_klcc_id),
      ffi_bytes(request->ephemeral_public),
  };
  const TC_bytes writes[] = {{destination.data, destination.capacity},
                             {(const uint8_t*)written, sizeof *written}};
  if (!tc_internal_writes_disjoint(writes, sizeof writes / sizeof writes[0], inputs,
                                   sizeof inputs / sizeof inputs[0]))
    return TC_FFI_ARGUMENT;

  const TC_SCP11_auth_parameters parameters = {(TC_SCP11_variant)request->variant,
                                               request->key_usage,
                                               request->key_length,
                                               request->key_version,
                                               inputs[2],
                                               inputs[3]};
  size_t crt_length;
  return ffi_result(TC_SCP11_auth_command_data(scp11_curve(request->curve), &parameters, inputs[4],
                                               destination, written, &crt_length));
#else
  (void)request;
  (void)output;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}

size_t TC_FFI_CALL TC_FFI_scp11_auth_response_size(uint32_t curve)
{
#if TC_SCP_ENABLE_11
  return TC_SCP11_auth_response_size(scp11_curve(curve));
#else
  (void)curve;
  return 0;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp11_auth_response(uint32_t curve, TC_FFI_bytes sd_public,
                                               TC_FFI_bytes receipt, TC_FFI_workspace output,
                                               size_t* written)
{
#if TC_SCP_ENABLE_11
  return ffi_result(TC_SCP11_auth_response_data(scp11_curve(curve), ffi_bytes(sd_public),
                                                ffi_bytes(receipt), ffi_buffer(output), written));
#else
  (void)curve;
  (void)sd_public;
  (void)receipt;
  (void)output;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp11_auth_response_parse(uint32_t curve, TC_FFI_bytes response,
                                                     size_t* point_offset, size_t* point_length,
                                                     size_t* receipt_offset)
{
#if TC_SCP_ENABLE_11
  const TC_bytes input = ffi_bytes(response);
  const TC_bytes writes[] = {{(const uint8_t*)point_offset, sizeof *point_offset},
                             {(const uint8_t*)point_length, sizeof *point_length},
                             {(const uint8_t*)receipt_offset, sizeof *receipt_offset}};
  if (!tc_internal_writes_disjoint(writes, 3, &input, 1))
    return TC_FFI_ARGUMENT;
  TC_SCP11_auth_response fields;
  const TC_SCP_result status = TC_SCP11_auth_response_parse(scp11_curve(curve), input, &fields);
  if (status == TC_SCP_OK) {
    *point_offset = (size_t)(fields.sd_public.data - input.data);
    *point_length = fields.sd_public.length;
    *receipt_offset = (size_t)(fields.receipt.data - input.data);
  }
  return ffi_result(status);
#else
  (void)curve;
  (void)response;
  (void)point_offset;
  (void)point_length;
  (void)receipt_offset;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp11_shared_info(uint32_t curve, uint8_t key_version,
                                             TC_FFI_bytes command, TC_FFI_bytes sin_or_group,
                                             TC_FFI_bytes sdin, TC_FFI_workspace output,
                                             size_t* written)
{
#if TC_SCP_ENABLE_11
  const TC_bytes inputs[] = {ffi_bytes(command), ffi_bytes(sin_or_group), ffi_bytes(sdin)};
  const TC_bytes writes[] = {{output.data, output.capacity},
                             {(const uint8_t*)written, sizeof *written}};
  if (!tc_internal_writes_disjoint(writes, 2, inputs, 3))
    return TC_FFI_ARGUMENT;
  const TC_EC_curve selected = scp11_curve(curve);
  TC_SCP11_auth_command parsed;
  TC_SCP_result status = TC_SCP11_auth_command_parse(selected, key_version, inputs[0], &parsed);
  if (status != TC_SCP_OK)
    return ffi_result(status);
  if (!output.data && !output.capacity) {
    /* Handshake scratch contains both coordinate-sized secrets followed by SharedInfo. */
    size_t scratch;
    status = TC_SCP11_handshake_scratch_size(selected, parsed.parameters.variant,
                                             parsed.parameters.host_id.length, inputs[1].length,
                                             inputs[2].length, &scratch);
    if (status == TC_SCP_OK)
      *written = scratch - 2 * tc_ec_scp11_coordinate_bytes(selected);
    return ffi_result(status);
  }
  return ffi_result(TC_SCP11_shared_info_encode(&parsed.parameters, inputs[1], inputs[2],
                                                ffi_buffer(output), written));
#else
  (void)curve;
  (void)key_version;
  (void)command;
  (void)sin_or_group;
  (void)sdin;
  (void)output;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp11_x963_sha256(TC_FFI_bytes shared_secret, TC_FFI_bytes shared_info,
                                             TC_FFI_workspace key_data)
{
#if TC_SCP_ENABLE_11
  return ffi_result(
      TC_SCP11_x963_sha256(ffi_bytes(shared_secret), ffi_bytes(shared_info), ffi_buffer(key_data)));
#else
  (void)shared_secret;
  (void)shared_info;
  (void)key_data;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_SCP_ENABLE_11
static TC_SCP_result scp11_receipt_command(TC_EC_curve curve, uint8_t key_version,
                                           TC_FFI_bytes command, TC_FFI_bytes key,
                                           TC_SCP11_auth_command* parsed)
{
  const TC_SCP_result status =
      TC_SCP11_auth_command_parse(curve, key_version, ffi_bytes(command), parsed);
  if (status != TC_SCP_OK)
    return status;
  return key.length == parsed->parameters.key_length ? TC_SCP_OK : TC_SCP_ARGUMENT;
}
#endif

int32_t TC_FFI_CALL TC_FFI_scp11_receipt(uint32_t curve, uint8_t key_version, TC_FFI_bytes command,
                                         TC_FFI_bytes receipt_key, TC_FFI_bytes sd_public,
                                         TC_FFI_workspace output)
{
#if TC_SCP_ENABLE_11
  TC_SCP11_auth_command parsed;
  const TC_SCP_result status =
      scp11_receipt_command(scp11_curve(curve), key_version, command, receipt_key, &parsed);
  if (status != TC_SCP_OK)
    return ffi_result(status);
  if (!tc_internal_ranges_disjoint(output.data, output.capacity, command.data, command.length))
    return TC_FFI_ARGUMENT;
  return ffi_result(TC_SCP11_receipt(ffi_bytes(receipt_key), parsed.crt,
                                     parsed.oce_ephemeral_public, ffi_bytes(sd_public),
                                     ffi_buffer(output)));
#else
  (void)curve;
  (void)key_version;
  (void)command;
  (void)receipt_key;
  (void)sd_public;
  (void)output;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp11_receipt_verify(uint32_t curve, uint8_t key_version,
                                                TC_FFI_bytes command, TC_FFI_bytes receipt_key,
                                                TC_FFI_bytes response)
{
#if TC_SCP_ENABLE_11
  const TC_EC_curve selected = scp11_curve(curve);
  TC_SCP11_auth_command parsed;
  TC_SCP_result status =
      scp11_receipt_command(selected, key_version, command, receipt_key, &parsed);
  if (status != TC_SCP_OK)
    return ffi_result(status);
  TC_SCP11_auth_response fields;
  status = TC_SCP11_auth_response_parse(selected, ffi_bytes(response), &fields);
  if (status != TC_SCP_OK)
    return ffi_result(status);
  return ffi_result(TC_SCP11_receipt_verify(ffi_bytes(receipt_key), parsed.crt,
                                            parsed.oce_ephemeral_public, fields.sd_public,
                                            fields.receipt));
#else
  (void)curve;
  (void)key_version;
  (void)command;
  (void)receipt_key;
  (void)response;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp11_handshake_requirements(
    const TC_FFI_scp11_configuration* configuration, const TC_FFI_bytes* command,
    size_t* key_length, size_t* scratch_bytes, size_t* reply_bytes)
{
#if TC_SCP_ENABLE_11
  if (!configuration || !command || !key_length || !scratch_bytes || !reply_bytes)
    return TC_FFI_ARGUMENT;
  if (configuration->mode != TC_FFI_SCP03_S8 && configuration->mode != TC_FFI_SCP03_S16)
    return TC_FFI_ARGUMENT;
  const TC_bytes wire = ffi_bytes(*command);
  const TC_bytes identifier = ffi_bytes(configuration->sin_or_group);
  const TC_bytes domain = ffi_bytes(configuration->sdin);
  const TC_bytes inputs[] = {{(const uint8_t*)configuration, sizeof *configuration},
                             {(const uint8_t*)command, sizeof *command},
                             wire,
                             identifier,
                             domain};
  const TC_bytes outputs[] = {{(const uint8_t*)key_length, sizeof *key_length},
                              {(const uint8_t*)scratch_bytes, sizeof *scratch_bytes},
                              {(const uint8_t*)reply_bytes, sizeof *reply_bytes}};
  if (!tc_internal_writes_disjoint(outputs, 3, inputs, sizeof inputs / sizeof inputs[0]))
    return TC_FFI_ARGUMENT;

  const TC_EC_curve curve = scp11_curve(configuration->curve);
  TC_SCP11_auth_command parsed = {0};
  TC_SCP_result result =
      TC_SCP11_auth_command_parse(curve, configuration->key_version, wire, &parsed);
  if (result != TC_SCP_OK)
    return ffi_result(result);
  const size_t width = parsed.parameters.key_length;
  if (!TC_SCP11_session_size(width))
    return TC_FFI_UNSUPPORTED;
  size_t scratch;
  result = TC_SCP11_handshake_scratch_size(curve, parsed.parameters.variant,
                                           parsed.parameters.host_id.length, identifier.length,
                                           domain.length, &scratch);
  if (result != TC_SCP_OK)
    return ffi_result(result);
  *key_length = width;
  *scratch_bytes = scratch;
  *reply_bytes = TC_SCP11_auth_response_size(curve);
  return TC_FFI_OK;
#else
  (void)configuration;
  (void)command;
  (void)key_length;
  (void)scratch_bytes;
  (void)reply_bytes;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_SCP_ENABLE_11
static int32_t ffi_scp11_handshake_workspace(const TC_FFI_workspace* session,
                                             const TC_FFI_workspace* ec, TC_EC_curve curve,
                                             uint32_t mode)
{
  if (!tc_ec_scp11_coordinate_bytes(curve))
    return TC_FFI_UNSUPPORTED;
  if (mode != TC_FFI_SCP03_S8 && mode != TC_FFI_SCP03_S16)
    return TC_FFI_ARGUMENT;
  if (!ffi_workspace_valid(session, TC_SCP11_session_alignment()) ||
      !ffi_workspace_valid(ec, offsetof(aligned_ec_workspace, value)))
    return TC_FFI_ARGUMENT;
  return ec->capacity < sizeof(TC_EC_workspace) ? TC_FFI_LIMIT : TC_FFI_OK;
}

static TC_SCP_result ffi_scp11_keys_init(TC_SCP11_session_keys* keys, uint8_t bytes[5][32],
                                         size_t width)
{
  return TC_SCP11_session_keys_init(keys, (TC_buffer){bytes[0], width},
                                    (TC_buffer){bytes[1], width}, (TC_buffer){bytes[2], width},
                                    (TC_buffer){bytes[3], width}, (TC_buffer){bytes[4], width});
}

static void ffi_scp11_clear_scratch(const TC_FFI_workspace* ec, const TC_FFI_workspace* scratch)
{
  TC_secure_zero(ec->data, sizeof(TC_EC_workspace));
  TC_secure_zero(scratch->data, scratch->capacity);
}
#endif

int32_t TC_FFI_CALL TC_FFI_scp11_host_confirm(const TC_FFI_workspace* session,
                                              const TC_FFI_workspace* ec,
                                              const TC_FFI_scp11_configuration* configuration,
                                              const TC_FFI_scp11_host_request* request,
                                              const TC_FFI_workspace* scratch)
{
#if TC_SCP_ENABLE_11 && TC_SCP11_ENABLE_HOST
  if (!configuration || !request || !scratch)
    return TC_FFI_ARGUMENT;
  const TC_EC_curve curve = scp11_curve(configuration->curve);
  const int32_t checked = ffi_scp11_handshake_workspace(session, ec, curve, configuration->mode);
  if (checked != TC_FFI_OK)
    return checked;
  const TC_bytes sent = ffi_bytes(request->command);
  const TC_bytes received = ffi_bytes(request->response);
  const TC_bytes trusted = ffi_bytes(request->trusted_card);
  const TC_bytes host_static = ffi_bytes(request->static_private);
  const TC_bytes host_ephemeral = ffi_bytes(request->ephemeral_private);
  const TC_bytes identifier = ffi_bytes(configuration->sin_or_group);
  const TC_bytes domain = ffi_bytes(configuration->sdin);
  const TC_bytes inputs[] = {sent,
                             received,
                             trusted,
                             host_static,
                             host_ephemeral,
                             identifier,
                             domain,
                             {(const uint8_t*)session, sizeof *session},
                             {(const uint8_t*)ec, sizeof *ec},
                             {(const uint8_t*)configuration, sizeof *configuration},
                             {(const uint8_t*)request, sizeof *request},
                             {(const uint8_t*)scratch, sizeof *scratch}};
  const TC_bytes writes[] = {{session->data, session->capacity},
                             {ec->data, ec->capacity},
                             {scratch->data, scratch->capacity}};
  if (!tc_internal_writes_disjoint(writes, sizeof writes / sizeof writes[0], inputs,
                                   sizeof inputs / sizeof inputs[0]))
    return TC_FFI_ARGUMENT;

  TC_secure_zero(session->data, session->capacity);
  TC_SCP11_auth_command parsed = {0};
  TC_SCP_result result = TC_SCP_INVALID;
  if (request->status_word == 0x9000u)
    result = TC_SCP11_auth_command_parse(curve, configuration->key_version, sent, &parsed);
  if (result == TC_SCP_OK) {
    const size_t width = parsed.parameters.key_length;
    const size_t needed = TC_SCP11_session_size(width);
    if (needed == 0) {
      result = TC_SCP_UNSUPPORTED;
    } else if (session->capacity < needed) {
      result = TC_SCP_LIMIT;
    } else {
      uint8_t key_bytes[5][32];
      TC_SCP11_session_keys keys;
      TC_work_budget work = {configuration->work_units};
      result = ffi_scp11_keys_init(&keys, key_bytes, width);
      TC_bytes receipt = {NULL, 0};
      if (result == TC_SCP_OK)
        result = TC_SCP11_host_confirm(
            &(TC_SCP11_configuration){.curve = curve,
                                      .key_version = configuration->key_version,
                                      .sin_or_group = identifier,
                                      .sdin = domain},
            &(TC_SCP11_host_confirm_request){.command = sent,
                                             .response = received,
                                             .trusted_sd_public = trusted,
                                             .local_static_private = host_static,
                                             .local_ephemeral_private = host_ephemeral},
            &keys, ec->data, &work, ffi_buffer(*scratch), &receipt);
      if (result == TC_SCP_OK) {
        result = TC_SCP11_messaging_init_with_policy(
            ffi_buffer(*session), TC_SCP_ROLE_HOST, (TC_SCP03_mode)configuration->mode,
            &parsed.parameters, &keys, receipt, NULL, NULL);
      }
      TC_secure_zero(key_bytes, sizeof key_bytes);
    }
  }
  ffi_scp11_clear_scratch(ec, scratch);
  return ffi_result(result);
#else
  (void)session;
  (void)ec;
  (void)configuration;
  (void)request;
  (void)scratch;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_SCP_ENABLE_11 && TC_SCP11_ENABLE_CARD
static TC_SCP_result ffi_scp11_authorize(void* context, const TC_SCP_command* command)
{
  const TC_FFI_scp11_policy* policy = context;
  return policy->authorize(policy->context, command->cla, command->ins, command->p1, command->p2,
                           command->data.data, command->data.length) == TC_FFI_OK
             ? TC_SCP_OK
             : TC_SCP_INVALID;
}
#endif

int32_t TC_FFI_CALL TC_FFI_scp11_derive_keys(uint32_t curve, uint32_t variant, uint32_t role,
                                             TC_FFI_bytes static_private,
                                             TC_FFI_bytes ephemeral_private,
                                             TC_FFI_bytes peer_static, TC_FFI_bytes peer_ephemeral,
                                             TC_FFI_bytes shared_info, TC_FFI_workspace output,
                                             uint32_t* work)
{
#if TC_SCP_ENABLE_11
  if (!work || (role != TC_FFI_SCP_HOST && role != TC_FFI_SCP_CARD) ||
      (variant != TC_FFI_SCP11_A && variant != TC_FFI_SCP11_B && variant != TC_FFI_SCP11_C) ||
      (output.capacity != 80 && output.capacity != 120 && output.capacity != 160))
    return TC_FFI_ARGUMENT;
  const TC_bytes reads[] = {ffi_bytes(static_private), ffi_bytes(ephemeral_private),
                            ffi_bytes(peer_static), ffi_bytes(peer_ephemeral),
                            ffi_bytes(shared_info)};
  const TC_bytes writes[] = {{output.data, output.capacity}, {(const uint8_t*)work, sizeof *work}};
  if (!tc_internal_writes_disjoint(writes, 2, reads, 5))
    return TC_FFI_ARGUMENT;
  const size_t width = output.capacity / 5;
  uint8_t* data = output.data;
  TC_SCP11_session_keys keys;
  TC_SCP_result result = TC_SCP11_session_keys_init(
      &keys, (TC_buffer){data, width}, (TC_buffer){data + width, width},
      (TC_buffer){data + 2 * width, width}, (TC_buffer){data + 3 * width, width},
      (TC_buffer){data + 4 * width, width});
  if (result != TC_SCP_OK)
    return ffi_result(result);
  const TC_SCP11_key_agreement_request request = {(TC_SCP11_variant)variant,
                                                  (TC_SCP_role)role,
                                                  scp11_curve(curve),
                                                  reads[0],
                                                  reads[1],
                                                  reads[2],
                                                  reads[3],
                                                  reads[4]};
  TC_EC_workspace ec;
  uint8_t scratch[2 * TC_EC_MAX_BYTES];
  TC_work_budget budget = {*work};
  result = TC_SCP11_session_keys_derive(&request, &keys, &ec, &budget,
                                        (TC_buffer){scratch, sizeof scratch});
  *work = budget.remaining;
  TC_secure_zero(&ec, sizeof ec);
  TC_secure_zero(scratch, sizeof scratch);
  return ffi_result(result);
#else
  (void)curve;
  (void)variant;
  (void)role;
  (void)static_private;
  (void)ephemeral_private;
  (void)peer_static;
  (void)peer_ephemeral;
  (void)shared_info;
  (void)output;
  (void)work;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp11_messaging_init(const TC_FFI_workspace* session, uint32_t curve,
                                                uint8_t key_version, TC_FFI_bytes command,
                                                uint32_t role, uint32_t mode, TC_FFI_bytes material,
                                                TC_FFI_bytes receipt,
                                                const TC_FFI_scp11_policy* policy)
{
#if TC_SCP_ENABLE_11
  if (!ffi_workspace_valid(session, TC_SCP11_session_alignment()) ||
      (role != TC_FFI_SCP_HOST && role != TC_FFI_SCP_CARD) ||
      (mode != TC_FFI_SCP03_S8 && mode != TC_FFI_SCP03_S16) ||
      (policy && (!policy->authorize || role != TC_FFI_SCP_CARD)))
    return TC_FFI_ARGUMENT;
  const TC_bytes reads[] = {{(const uint8_t*)session, sizeof *session},
                            ffi_bytes(command),
                            ffi_bytes(material),
                            ffi_bytes(receipt),
                            {(const uint8_t*)policy, policy ? sizeof *policy : 0}};
  const TC_bytes write = {session->data, session->capacity};
  if (!tc_internal_writes_disjoint(&write, 1, reads, 5))
    return TC_FFI_ARGUMENT;
  TC_SCP11_auth_command parsed = {0};
  TC_SCP_result result =
      TC_SCP11_auth_command_parse(scp11_curve(curve), key_version, ffi_bytes(command), &parsed);
  if (result != TC_SCP_OK)
    return ffi_result(result);
  const size_t width = parsed.parameters.key_length;
  uint8_t bytes[5][32];
  if (width > sizeof bytes[0] || material.length != 5 * width)
    return TC_FFI_ARGUMENT;
  TC_SCP11_session_keys keys;
  result = ffi_scp11_keys_init(&keys, bytes, width);
  if (result != TC_SCP_OK)
    return ffi_result(result);
  for (size_t i = 0; i < 5; ++i)
    memcpy(bytes[i], material.data + i * width, width);
  TC_SCP11_command_policy callback = NULL;
#if TC_SCP11_ENABLE_CARD
  if (policy)
    callback = ffi_scp11_authorize;
#endif
  if (policy || parsed.parameters.variant == TC_SCP11_C)
    result = TC_SCP11_messaging_init_with_policy(ffi_buffer(*session), (TC_SCP_role)role,
                                                 (TC_SCP03_mode)mode, &parsed.parameters, &keys,
                                                 ffi_bytes(receipt), callback, (void*)policy);
  else
    result = TC_SCP11_messaging_init(ffi_buffer(*session), (TC_SCP_role)role, (TC_SCP03_mode)mode,
                                     &parsed.parameters, &keys, ffi_bytes(receipt));
  TC_SCP11_session_keys_clear(&keys);
  return ffi_result(result);
#else
  (void)session;
  (void)curve;
  (void)key_version;
  (void)command;
  (void)role;
  (void)mode;
  (void)material;
  (void)receipt;
  (void)policy;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp11_card_reply(const TC_FFI_workspace* session,
                                            const TC_FFI_workspace* ec,
                                            const TC_FFI_scp11_configuration* configuration,
                                            const TC_FFI_scp11_card_request* request,
                                            const TC_FFI_scp11_policy* policy,
                                            const TC_FFI_workspace* scratch,
                                            const TC_FFI_workspace* response, size_t* written)
{
#if TC_SCP_ENABLE_11 && TC_SCP11_ENABLE_CARD
  if (!configuration || !request || !scratch || !response || !written)
    return TC_FFI_ARGUMENT;
  const TC_EC_curve curve = scp11_curve(configuration->curve);
  const int32_t checked = ffi_scp11_handshake_workspace(session, ec, curve, configuration->mode);
  if (checked != TC_FFI_OK)
    return checked;
  const TC_bytes command_data = ffi_bytes(request->command);
  const TC_bytes trusted = ffi_bytes(request->trusted_host);
  const TC_bytes card_static = ffi_bytes(request->static_private);
  const TC_bytes card_ephemeral = ffi_bytes(request->ephemeral_private);
  const TC_bytes public_point = ffi_bytes(request->card_public);
  const TC_bytes identifier = ffi_bytes(configuration->sin_or_group);
  const TC_bytes domain = ffi_bytes(configuration->sdin);
  const TC_bytes inputs[] = {command_data,
                             trusted,
                             card_static,
                             card_ephemeral,
                             public_point,
                             identifier,
                             domain,
                             {(const uint8_t*)session, sizeof *session},
                             {(const uint8_t*)ec, sizeof *ec},
                             {(const uint8_t*)configuration, sizeof *configuration},
                             {(const uint8_t*)request, sizeof *request},
                             {(const uint8_t*)scratch, sizeof *scratch},
                             {(const uint8_t*)response, sizeof *response},
                             {(const uint8_t*)policy, policy ? sizeof *policy : 0}};
  const TC_bytes writes[] = {{session->data, session->capacity},
                             {ec->data, ec->capacity},
                             {scratch->data, scratch->capacity},
                             {response->data, response->capacity},
                             {(const uint8_t*)written, sizeof *written}};
  if (!tc_internal_writes_disjoint(writes, sizeof writes / sizeof writes[0], inputs,
                                   sizeof inputs / sizeof inputs[0]))
    return TC_FFI_ARGUMENT;

  TC_secure_zero(session->data, session->capacity);
  TC_SCP11_auth_command parsed = {0};
  TC_SCP_result result =
      TC_SCP11_auth_command_parse(curve, configuration->key_version, command_data, &parsed);
  if (result == TC_SCP_OK) {
    const size_t width = parsed.parameters.key_length;
    const size_t needed = TC_SCP11_session_size(width);
    if (needed == 0) {
      result = TC_SCP_UNSUPPORTED;
    } else if ((policy && !policy->authorize) ||
               (parsed.parameters.variant == TC_SCP11_C && !policy)) {
      result = TC_SCP_ARGUMENT;
    } else if (session->capacity < needed) {
      result = TC_SCP_LIMIT;
    } else {
      uint8_t key_bytes[5][32];
      TC_SCP11_session_keys keys;
      TC_SCP11_card_response reply = {.output = {response->data, response->capacity}};
      TC_work_budget work = {configuration->work_units};
      result = ffi_scp11_keys_init(&keys, key_bytes, width);
      if (result == TC_SCP_OK)
        result = TC_SCP11_card_reply(
            &(TC_SCP11_configuration){.curve = curve,
                                      .key_version = configuration->key_version,
                                      .sin_or_group = identifier,
                                      .sdin = domain},
            &(TC_SCP11_card_reply_request){.command = command_data,
                                           .peer_static_public = trusted,
                                           .local_static_private = card_static,
                                           .local_ephemeral_private = card_ephemeral,
                                           .local_public = public_point},
            &keys, ec->data, &work, ffi_buffer(*scratch), &reply);
      if (result == TC_SCP_OK) {
        result = TC_SCP11_messaging_init_with_policy(
            ffi_buffer(*session), TC_SCP_ROLE_CARD, (TC_SCP03_mode)configuration->mode,
            &parsed.parameters, &keys, reply.receipt, policy ? ffi_scp11_authorize : NULL,
            (void*)policy);
        if (result == TC_SCP_OK)
          *written = reply.encoded.length;
        else
          TC_secure_zero(response->data, reply.encoded.length);
      }
      TC_secure_zero(key_bytes, sizeof key_bytes);
    }
  }
  ffi_scp11_clear_scratch(ec, scratch);
  return ffi_result(result);
#else
  (void)session;
  (void)ec;
  (void)configuration;
  (void)request;
  (void)policy;
  (void)scratch;
  (void)response;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}
