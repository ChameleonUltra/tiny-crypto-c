/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "card_internal.h"
#include "x509_internal.h"
#include "piv_report_internal.h"
#include "piv_link_ffi.h"
#include <tiny_crypto/piv_card_check.h>
#include <string.h>

#if TC_PIV_NEEDS_CARD_CRL_TARGETS
#include "piv_link_internal.h"

typedef struct {
  TC_PIV_object objects[TC_FFI_PIV_INVENTORY_MAX];
  uint8_t certificates[65536];
  union {
#if TC_ENABLE_PIV_CARD_CHECK
    struct {
      TC_PIV_card_check_workspace workspace;
      TC_PIV_card_report report;
      TC_PIV_check_requirement requirements[TC_FFI_PIV_REQUIREMENTS_MAX];
      uint8_t content[4096];
    } check;
#endif
    struct {
      TC_PIV_crl_target_workspace workspace;
      TC_X509_crl_target targets[TC_FFI_PIV_TARGETS_MAX];
      TC_TLV_frame frames[TC_FFI_FRAME_COUNT];
      TC_bytes oids[FFI_CERTIFICATE_MAX_OIDS];
    } crl;
  } operation;
} inventory_storage;

typedef struct {
  char pad;
  inventory_storage value;
} aligned_inventory;

static int32_t inventory_inputs(uint32_t application, uint32_t profile, const uint16_t* responses,
                                const TC_FFI_bytes* data, size_t count, TC_FFI_workspace scratch,
                                TC_bytes writes[3], size_t* layout, size_t capacity)
{
  if (count > TC_FFI_PIV_INVENTORY_MAX || scratch.capacity < sizeof(inventory_storage))
    return TC_FFI_LIMIT;
  if (!count || !layout || profile > TC_FFI_CARD_CIV || application < TC_PIV_APPLICATION_PIV ||
      application > TC_PIV_APPLICATION_TWIC || capacity > SIZE_MAX / sizeof *layout ||
      !ffi_workspace_valid(&scratch, TC_FFI_piv_inventory_alignment()))
    return TC_FFI_ARGUMENT;
  writes[1] = (TC_bytes){scratch.data, scratch.capacity};
  writes[2] = (TC_bytes){(const uint8_t*)layout, capacity * sizeof *layout};
  const TC_bytes reads[] = {{(const uint8_t*)responses, count * 2 * sizeof *responses},
                            {(const uint8_t*)data, count * sizeof *data}};
  if (!tc_internal_writes_disjoint(writes, 3, reads, 2))
    return TC_FFI_ARGUMENT;
  for (size_t i = 0; i < count; ++i) {
    const TC_bytes bytes = ffi_bytes(data[i]);
    if (!tc_internal_writes_disjoint(writes, 3, &bytes, 1))
      return TC_FFI_ARGUMENT;
  }
  return TC_FFI_OK;
}

/* The catalog controls mandatory checks and access rules. Never take metadata
 * from the capture, or skip a catalog entry when the capture is incomplete. */
static TC_result inventory_read(TC_PIV_inventory* inventory, inventory_storage* storage,
                                uint32_t application, TC_PIV_card_profile profile,
                                const uint16_t* responses, const TC_FFI_bytes* data, size_t count)
{
  const TC_PIV_application_id app = (TC_PIV_application_id)application;
  const TC_PIV_card_profile catalog = app == TC_PIV_APPLICATION_PIV ? TC_PIV_CARD : profile;
  const size_t slots = TC_PIV_catalog_count(app, catalog);
  if (!slots)
    return TC_RESULT_UNSUPPORTED;
  if (slots > TC_FFI_PIV_INVENTORY_MAX)
    return TC_RESULT_LIMIT;
  inventory->link.application = app;
  inventory->link.profile = catalog;
  inventory->objects = storage->objects;
  inventory->capacity = inventory->count = slots;
  for (size_t i = 0; i < slots; ++i) {
    storage->objects[i] =
        (TC_PIV_object){.info = TC_PIV_catalog_at(app, catalog, i), .state = TC_PIV_OBJECT_SKIPPED};
  }
  for (size_t i = 0; i < count; ++i) {
    const TC_PIV_object* found = TC_PIV_inventory_find(inventory, responses[2 * i]);
    if (!found || found->state != TC_PIV_OBJECT_SKIPPED)
      return TC_RESULT_ARGUMENT;
    TC_PIV_object* object = &storage->objects[found - storage->objects];
    const uint16_t sw = responses[2 * i + 1];
    object->status = sw;
    const TC_PIV_status status = tc_piv_status_classify(sw, TC_PIV_COMMAND_GET_DATA, app, NULL);
    if (status == TC_PIV_SW_SUCCESS || status == TC_PIV_SW_END_OF_OBJECT) {
      TC_PIV_data_object parsed = {0};
      const TC_bytes tag = {object->info->tag, object->info->tag_length};
      const TC_result result = tc_piv_object_frame(app, ffi_bytes(data[i]), sw, tag, &parsed);
      if (result != TC_RESULT_OK)
        return result;
      if (parsed.form == TC_PIV_FORM_NONE && object->info->requirement != TC_PIV_OPTIONAL)
        return TC_RESULT_INVALID;
      object->encoded = parsed.encoded;
      object->value = parsed.value;
      object->state = parsed.value.length ? TC_PIV_OBJECT_PRESENT : TC_PIV_OBJECT_EMPTY;
    } else if (data[i].length) {
      return TC_RESULT_INVALID;
    } else if (status == TC_PIV_SW_NOT_FOUND) {
      object->state = TC_PIV_OBJECT_ABSENT;
    } else if (status == TC_PIV_SW_SECURITY_STATUS || status == TC_PIV_SW_NOT_SUPPORTED) {
      object->state = TC_PIV_OBJECT_DENIED;
    } else {
      return TC_RESULT_INVALID;
    }
  }
  return TC_RESULT_OK;
}
#endif

size_t TC_FFI_CALL TC_FFI_piv_inventory_size(void)
{
#if TC_PIV_NEEDS_CARD_CRL_TARGETS
  return sizeof(inventory_storage);
#else
  return 0;
#endif
}

size_t TC_FFI_CALL TC_FFI_piv_inventory_alignment(void)
{
#if TC_PIV_NEEDS_CARD_CRL_TARGETS
  return offsetof(aligned_inventory, value);
#else
  return 0;
#endif
}

#if TC_ENABLE_PIV_CARD_CHECK
static TC_result check_inventory(inventory_storage* storage, const TC_PIV_inventory* inventory,
                                 const TC_PIV_link* link, TC_PIV_card_profile selected,
                                 uint32_t piv_legacy, const TC_validation_context* context,
                                 size_t* work)
{
  const TC_PIV_card_check_request request = {
      .inventory = inventory,
      .link = link,
      .profile = selected,
      .card = context,
      .content = context,
      .piv_card_chuid = piv_legacy ? TC_CHUID_PROFILE_PIV_SP800_73_4 : TC_CHUID_PROFILE_PIV};
  TC_PIV_card_check_workspace* workspace = &storage->operation.check.workspace;
  workspace->certificates = (TC_buffer){storage->certificates, sizeof storage->certificates};
  workspace->lds_content =
      (TC_buffer){storage->operation.check.content, sizeof storage->operation.check.content};
  return TC_PIV_card_check(&request, workspace, work, &storage->operation.check.report);
}

static int requirements_valid(const uint16_t* requirements, size_t required)
{
  for (size_t i = 0; i < required; ++i)
    if (requirements[i * 3] > TC_PIV_CHECK_COPY_MATCH || requirements[i * 3 + 1] > UINT8_MAX)
      return 0;
  return 1;
}

static TC_result write_report(inventory_storage* storage, size_t remaining, const uint16_t* rules,
                              size_t count, size_t* layout, size_t capacity)
{
  TC_PIV_card_report* report = &storage->operation.check.report;
  TC_PIV_check_requirement* requirements = storage->operation.check.requirements;
  for (size_t i = 0; i < count; ++i)
    requirements[i] = (TC_PIV_check_requirement){(uint8_t)rules[i * 3], (uint8_t)rules[i * 3 + 1],
                                                 rules[i * 3 + 2]};
  if (capacity < 3 + count + report->count * TC_FFI_PIV_CHECK_FIELDS)
    return TC_RESULT_LIMIT;
  layout[0] = (size_t)TC_PIV_card_report_accepts(report, requirements, count);
  layout[1] = remaining;
  layout[2] = report->count;
  for (size_t i = 0; i < count; ++i) {
    const TC_PIV_check* found = TC_PIV_card_report_find(report, &requirements[i]);
    layout[3 + i] = found ? (size_t)(found - report->checks) : SIZE_MAX;
  }
  for (size_t i = 0; i < report->count; ++i) {
    const TC_PIV_check* check = &report->checks[i];
    const size_t row[] = {check->kind,       check->key_reference,
                          check->container,  check->outcome,
                          check->reason,     (size_t)ffi_result(check->status),
                          check->card_status};
    memcpy(layout + 3 + count + i * TC_FFI_PIV_CHECK_FIELDS, row, sizeof row);
  }
  return TC_RESULT_OK;
}
#endif

int32_t TC_FFI_CALL TC_FFI_piv_card_check(uint32_t application, uint32_t profile,
                                          uint32_t contactless, uint32_t piv_legacy,
                                          const uint16_t* responses, const TC_FFI_bytes* data,
                                          size_t count, const uint16_t* requirements,
                                          size_t required, const TC_FFI_trust* trust, size_t work,
                                          const TC_FFI_workspace* validation,
                                          TC_FFI_workspace scratch, size_t* layout, size_t capacity)
{
#if TC_ENABLE_PIV_CARD_CHECK
  if (!validation || contactless > 1 || piv_legacy > 1)
    return TC_FFI_ARGUMENT;
  if (required > TC_FFI_PIV_REQUIREMENTS_MAX)
    return TC_FFI_LIMIT;
  TC_bytes writes[3] = {{validation->data, validation->capacity}};
  int32_t status = inventory_inputs(application, profile, responses, data, count, scratch, writes,
                                    layout, capacity);
  if (status != TC_FFI_OK)
    return status;
  const TC_bytes rules = {(const uint8_t*)requirements, required * 3 * sizeof *requirements};
  if (!tc_internal_writes_disjoint(writes, 3, &rules, 1))
    return TC_FFI_ARGUMENT;
  if (!requirements_valid(requirements, required))
    return TC_FFI_ARGUMENT;
  const TC_validation_context* context = NULL;
  const TC_FFI_bytes descriptors = {(const uint8_t*)data, count * sizeof *data};
  status = ffi_piv_report_context(descriptors, trust, validation, writes, NULL, &work, &context);
  if (status != TC_FFI_OK)
    return status;
  inventory_storage* storage = scratch.data;
  TC_PIV_inventory inventory = {0};
  const TC_PIV_card_profile selected = ffi_card_profile(profile);
  TC_result result =
      inventory_read(&inventory, storage, application, selected, responses, data, count);
  if (result == TC_RESULT_OK) {
    inventory.link.interface = contactless ? TC_PIV_CONTACTLESS : TC_PIV_CONTACT;
    result = check_inventory(storage, &inventory, NULL, selected, piv_legacy, context, &work);
    if (result == TC_PIV_OK)
      result = write_report(storage, work, requirements, required, layout, capacity);
  }
  TC_secure_zero(validation->data, TC_FFI_validation_size());
  TC_PIV_inventory_clear(&inventory);
  TC_secure_zero(storage, sizeof *storage);
  return ffi_result(result);
#else
  (void)application;
  (void)profile;
  (void)contactless;
  (void)piv_legacy;
  (void)responses;
  (void)data;
  (void)count;
  (void)requirements;
  (void)required;
  (void)trust;
  (void)work;
  (void)validation;
  (void)scratch;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_card_crl_targets(uint32_t application, uint32_t profile,
                                                uint32_t include_retired, const uint16_t* responses,
                                                const TC_FFI_bytes* data, size_t count,
                                                TC_FFI_limits limits, size_t work,
                                                TC_FFI_workspace scratch, TC_FFI_workspace output,
                                                size_t* layout, size_t capacity)
{
#if TC_PIV_NEEDS_CARD_CRL_TARGETS
  if (include_retired > 1)
    return TC_FFI_ARGUMENT;
  TC_bytes writes[3] = {{output.data, output.capacity}};
  const int32_t status = inventory_inputs(application, profile, responses, data, count, scratch,
                                          writes, layout, capacity);
  if (status != TC_FFI_OK)
    return status;
  inventory_storage* storage = scratch.data;
  TC_PIV_inventory inventory = {0};
  TC_result result = inventory_read(&inventory, storage, application, ffi_card_profile(profile),
                                    responses, data, count);
  TC_X509_crl_target* targets = storage->operation.crl.targets;
  size_t found = 0;
  if (result == TC_PIV_OK) {
    const TC_TLV_limits bounds = ffi_limits(limits);
    TC_PIV_crl_target_workspace* workspace = &storage->operation.crl.workspace;
    workspace->certificates = (TC_buffer){storage->certificates, sizeof storage->certificates};
    workspace->parsing = (TC_X509_workspace){{storage->operation.crl.frames, TC_FFI_FRAME_COUNT},
                                             storage->operation.crl.oids,
                                             FFI_CERTIFICATE_MAX_OIDS};
    workspace->include_retired = (uint8_t)include_retired;
    result = TC_PIV_card_crl_targets(&inventory, &bounds, workspace, &work, targets,
                                     TC_FFI_PIV_TARGETS_MAX, &found);
  }
  if (result == TC_PIV_OK && capacity < 2 + 4 * found)
    result = TC_PIV_LIMIT;
  size_t remaining = output.capacity;
  for (size_t i = 0; result == TC_PIV_OK && i < found; ++i) {
    if (targets[i].issuer.length > remaining ||
        targets[i].serial.length > remaining - targets[i].issuer.length)
      result = TC_PIV_LIMIT;
    else
      remaining -= targets[i].issuer.length + targets[i].serial.length;
  }
  if (result == TC_PIV_OK) {
    layout[0] = found;
    layout[1] = work;
    size_t offset = 0;
    for (size_t i = 0; i < found; ++i) {
      const TC_bytes fields[] = {targets[i].serial, targets[i].issuer};
      for (size_t j = 0; j < 2; ++j) {
        const size_t index = 2 + 4 * i + 2 * j;
        layout[index] = offset;
        layout[index + 1] = fields[j].length;
        memcpy((uint8_t*)output.data + offset, fields[j].data, fields[j].length);
        offset += fields[j].length;
      }
    }
  }
  TC_PIV_inventory_clear(&inventory);
  TC_secure_zero(storage, sizeof *storage);
  return ffi_result(result);
#else
  (void)application;
  (void)profile;
  (void)include_retired;
  (void)responses;
  (void)data;
  (void)count;
  (void)limits;
  (void)work;
  (void)scratch;
  (void)output;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_inventory_read(const TC_FFI_workspace* job, uint32_t flags,
                                              size_t max_object_bytes, size_t work,
                                              TC_FFI_workspace pool, size_t* layout,
                                              size_t capacity)
{
#if TC_PIV_NEEDS_INVENTORY && TC_ENABLE_PIV_COMMAND && TC_PIV_COMMAND_NEEDS_LINK
  TC_PIV_link* link = ffi_piv_link(job);
  if (!link || !layout || !pool.capacity || capacity > SIZE_MAX / sizeof *layout ||
      (flags & ~(uint32_t)TC_PIV_INVENTORY_PAIRING_CODE))
    return TC_FFI_ARGUMENT;
  const TC_bytes writes[] = {{pool.data, pool.capacity},
                             {(const uint8_t*)layout, capacity * sizeof *layout}};
  if (!tc_internal_writes_disjoint(writes, 2, NULL, 0) ||
      !ffi_workspace_disjoint(job, pool.data, pool.capacity) ||
      !ffi_workspace_disjoint(job, layout, capacity * sizeof *layout))
    return TC_FFI_ARGUMENT;
  if (capacity < 3 + TC_FFI_PIV_INVENTORY_MAX * TC_FFI_PIV_OBJECT_FIELDS)
    return TC_FFI_LIMIT;
  TC_PIV_object objects[TC_FFI_PIV_INVENTORY_MAX];
  TC_PIV_inventory inventory = {.objects = objects, .capacity = TC_FFI_PIV_INVENTORY_MAX};
  const TC_PIV_inventory_plan plan = {(unsigned)flags, max_object_bytes};
  const TC_result result = TC_PIV_inventory_read(link, &plan, ffi_buffer(pool), &work, &inventory);
  if (result == TC_PIV_OK) {
    layout[0] = inventory.count;
    layout[1] = work;
    layout[2] = inventory.pool_used;
    for (size_t i = 0; i < inventory.count; ++i) {
      const TC_PIV_object* object = &objects[i];
      size_t* row = layout + 3 + TC_FFI_PIV_OBJECT_FIELDS * i;
      row[0] = object->info->container;
      row[1] = object->state;
      row[2] = object->status;
      row[3] = object->secured;
      const TC_bytes fields[] = {object->encoded, object->value};
      ffi_fields(pool.data, fields, 2, row + 4);
    }
    /* Ownership of the captured bytes passes to the caller until its views expire. */
    inventory.pool = NULL;
    inventory.pool_used = 0;
  }
  TC_PIV_inventory_clear(&inventory);
  return ffi_result(result);
#else
  (void)job;
  (void)flags;
  (void)max_object_bytes;
  (void)work;
  (void)pool;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_ENABLE_PIV_CARD_CHECK && TC_ENABLE_PIV_KEY_PROOF && TC_PIV_COMMAND_NEEDS_LINK
#include "piv_proof_internal.h"
#endif

int32_t TC_FFI_CALL TC_FFI_piv_inventory_prove(
    const TC_FFI_workspace* job, const uint32_t* policy, uint32_t keys,
    const TC_FFI_entropy* entropy, uint32_t proof_work, uint32_t piv_legacy,
    const uint16_t* requirements, size_t required, const TC_FFI_trust* trust, size_t work,
    const TC_FFI_workspace* validation, TC_FFI_workspace scratch, size_t* layout, size_t capacity)
{
#if TC_ENABLE_PIV_CARD_CHECK && TC_ENABLE_PIV_KEY_PROOF && TC_PIV_COMMAND_NEEDS_LINK
  const uint32_t known = TC_PIV_CARD_PROVE_DIGITAL_SIGNATURE |
                         TC_PIV_CARD_PROVE_PIV_AUTHENTICATION |
                         TC_PIV_CARD_PROVE_CARD_AUTHENTICATION;
  TC_PIV_link* link = ffi_piv_link(job);
  if (!link || !policy || !trust || !validation || !entropy || !entropy->fill || !layout ||
      capacity > SIZE_MAX / sizeof *layout || piv_legacy > 1 || !keys || (keys & ~known) ||
      !ffi_workspace_valid(&scratch, TC_FFI_piv_inventory_alignment()))
    return TC_FFI_ARGUMENT;
  if (required > TC_FFI_PIV_REQUIREMENTS_MAX || scratch.capacity <= sizeof(inventory_storage) ||
      capacity < 3 + required + TC_FFI_PIV_REQUIREMENTS_MAX * TC_FFI_PIV_CHECK_FIELDS)
    return TC_FFI_LIMIT;
  TC_bytes writes[3] = {{validation->data, validation->capacity},
                        {scratch.data, scratch.capacity},
                        {(const uint8_t*)layout, capacity * sizeof *layout}};
  const TC_bytes reads[] = {{(const uint8_t*)policy, 9 * sizeof *policy},
                            {(const uint8_t*)entropy, sizeof *entropy},
                            {(const uint8_t*)requirements, required * 3 * sizeof *requirements}};
  if (!tc_internal_writes_disjoint(writes, 3, reads, 3))
    return TC_FFI_ARGUMENT;
  for (size_t i = 0; i < 3; ++i)
    if (!ffi_workspace_disjoint(job, writes[i].data, writes[i].length) ||
        !ffi_workspace_disjoint(job, reads[i].data, reads[i].length))
      return TC_FFI_ARGUMENT;
  if (!requirements_valid(requirements, required))
    return TC_FFI_ARGUMENT;
  TC_PIV_key_policy selected;
  if (!ffi_piv_key_policy(policy, &selected) || policy[0] != trust->year ||
      policy[1] != trust->month || policy[2] != trust->day || policy[3] != trust->hour ||
      policy[4] != trust->minute || policy[5] != trust->second ||
      (link->application == TC_PIV_APPLICATION_TWIC &&
       keys != TC_PIV_CARD_PROVE_CARD_AUTHENTICATION))
    return TC_FFI_ARGUMENT;
  const TC_validation_context* context = NULL;
  const TC_FFI_bytes fields = {reads[0].data, reads[0].length};
  const int32_t status =
      ffi_piv_report_context(fields, trust, validation, writes, job, &work, &context);
  if (status != TC_FFI_OK)
    return status;
  inventory_storage* storage = scratch.data;
  const TC_buffer pool = {(uint8_t*)(storage + 1), scratch.capacity - sizeof *storage};
  TC_PIV_inventory inventory = {.objects = storage->objects, .capacity = TC_FFI_PIV_INVENTORY_MAX};
  TC_result result = TC_PIV_inventory_read(link, NULL, pool, &work, &inventory);
  if (result == TC_PIV_OK)
    result =
        check_inventory(storage, &inventory, link, selected.profile, piv_legacy, context, &work);
  if (result == TC_PIV_OK) {
    TC_FFI_entropy source = *entropy;
    const TC_PIV_card_proof_request request = {
        (unsigned)keys, selected, {ffi_entropy_fill, &source}, &context->options->signatures};
    TC_work_budget budget = {proof_work};
    TC_PIV_key_proof_workspace proof;
    TC_PIV_card_report* report = &storage->operation.check.report;
    result = TC_PIV_card_prove_keys(link, &request, &proof, &budget, report);
    if (result == TC_PIV_OK)
      result = write_report(storage, work, requirements, required, layout, capacity);
    if (result == TC_PIV_OK) {
      const TC_PIV_check_requirement all_keys = {TC_PIV_CHECK_KEY_PROOF, 0, 0};
      layout[0] &= (size_t)TC_PIV_card_report_accepts(report, &all_keys, 1);
    }
  }
  TC_PIV_inventory_clear(&inventory);
  TC_secure_zero(storage, sizeof *storage);
  TC_secure_zero(validation->data, TC_FFI_validation_size());
  return ffi_result(result);
#else
  (void)job;
  (void)policy;
  (void)keys;
  (void)entropy;
  (void)proof_work;
  (void)piv_legacy;
  (void)requirements;
  (void)required;
  (void)trust;
  (void)work;
  (void)validation;
  (void)scratch;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}
