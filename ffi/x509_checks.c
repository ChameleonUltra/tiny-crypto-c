/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "x509_internal.h"

#define CHECK_VALIDITY (TC_X509_EXPOSE_CERTIFICATE_READ && TC_X509_TIME_SELECTED(VALID_AT))
#define CHECK_GENERAL                                                                              \
  (TC_X509_NAME_SELECTED(GENERAL_CONTENTS_READ) && TC_X509_NAME_SELECTED(SUBTREE_READ) &&          \
   TC_X509_NAME_SELECTED(GENERAL_WITHIN))
#define CHECK_LISTS                                                                                \
  (TC_X509_NAME_SELECTED(GENERAL_CONTENTS_READ) && TC_X509_EXT_SELECTED(NAME_CONSTRAINTS) &&       \
   TC_X509_NAME_SELECTED(CONSTRAINTS_CHECK))
#define CHECK_CERTIFICATE                                                                          \
  (TC_X509_EXPOSE_CERTIFICATE_NAMES_CHECK && TC_X509_EXT_SELECTED(NAME_CONSTRAINTS))
#define CHECK_NAMES                                                                                \
  (TC_X509_NAME_SELECTED(EQUAL) || TC_X509_NAME_SELECTED(WITHIN) || CHECK_GENERAL ||               \
   CHECK_LISTS || CHECK_CERTIFICATE)

int32_t TC_FFI_CALL TC_FFI_x509_time_compare(const uint32_t* left, const uint32_t* right,
                                             size_t field_count, int32_t* order)
{
#if TC_X509_TIME_SELECTED(COMPARE)
  const TC_bytes inputs[] = {ffi_time_fields(left), ffi_time_fields(right)};
  const TC_bytes output = {(const uint8_t*)order, sizeof *order};
  if (field_count != TC_FFI_X509_TIME_FIELDS || !tc_internal_writes_disjoint(&output, 1, inputs, 2))
    return TC_FFI_ARGUMENT;
  TC_X509_time a, b;
  if (!ffi_decode_time(left, &a) || !ffi_decode_time(right, &b))
    return TC_FFI_INVALID;
  int comparison;
  const TC_result status = TC_X509_time_compare(&a, &b, &comparison);
  if (status == TC_RESULT_OK)
    *order = comparison;
  return ffi_result(status);
#else
  (void)left;
  (void)right;
  (void)field_count;
  (void)order;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_x509_time_to_unix(const uint32_t* fields, size_t field_count,
                                             int64_t* seconds)
{
#if TC_X509_TIME_SELECTED(UNIX)
  const TC_bytes input = ffi_time_fields(fields);
  const TC_bytes output = {(const uint8_t*)seconds, sizeof *seconds};
  if (field_count != TC_FFI_X509_TIME_FIELDS || !tc_internal_writes_disjoint(&output, 1, &input, 1))
    return TC_FFI_ARGUMENT;
  TC_X509_time value;
  if (!ffi_decode_time(fields, &value))
    return TC_FFI_INVALID;
  return ffi_result(TC_X509_time_to_unix(&value, seconds));
#else
  (void)fields;
  (void)field_count;
  (void)seconds;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_x509_valid_at(TC_FFI_bytes certificate, const uint32_t* fields,
                                         size_t field_count, TC_FFI_limits limits, size_t* work,
                                         uint32_t* valid)
{
#if CHECK_VALIDITY
  const TC_bytes inputs[] = {ffi_bytes(certificate), ffi_time_fields(fields)};
  const TC_bytes outputs[] = {{(const uint8_t*)work, sizeof *work},
                              {(const uint8_t*)valid, sizeof *valid}};
  if (field_count != TC_FFI_X509_TIME_FIELDS || !tc_internal_writes_disjoint(outputs, 2, inputs, 2))
    return TC_FFI_ARGUMENT;
  TC_X509_time at;
  if (!ffi_decode_time(fields, &at))
    return TC_FFI_INVALID;
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_X509_certificate view;
  TC_result status = ffi_read_certificate(inputs[0], &bounds, work, &view);
  if (status != TC_RESULT_OK)
    return ffi_result(status);
  int inside;
  status = TC_X509_valid_at(&view, &at, &inside);
  if (status == TC_RESULT_OK)
    *valid = (uint32_t)inside;
  return ffi_result(status);
#else
  (void)certificate;
  (void)fields;
  (void)field_count;
  (void)limits;
  (void)work;
  (void)valid;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if CHECK_GENERAL || CHECK_LISTS
/* The list readers validate nested DER. Require one complete tagged value. */
static TC_result single_name(TC_bytes encoded, const TC_TLV_limits* limits, TC_TLV_frames frames,
                             size_t* work, TC_X509_general_name* name)
{
  TC_X509_general_names_reader reader;
  TC_result result = tc_pki_work_charge(work, encoded.length);
  if (result == TC_RESULT_OK)
    result = TC_X509_general_names_contents_init(&reader, encoded, limits, frames);
  if (result == TC_RESULT_OK)
    result = TC_X509_general_name_next(&reader, name);
  if (result == TC_RESULT_END || (result == TC_RESULT_OK && name->encoded.length != encoded.length))
    return TC_RESULT_INVALID;
  return result;
}
#endif

#if CHECK_GENERAL
static TC_result check_subtree(TC_bytes subject, TC_bytes rule, const TC_TLV_limits* limits,
                               const TC_X509_constraint_workspace* scratch, size_t* work,
                               int* matched)
{
  TC_X509_general_name name;
  TC_result result = single_name(subject, limits, scratch->frames, work, &name);
  if (result != TC_RESULT_OK)
    return result;
  result = tc_pki_work_charge(work, rule.length);
  TC_X509_general_subtrees_reader reader;
  TC_X509_general_subtree tree, extra;
  if (result == TC_RESULT_OK)
    result = TC_X509_general_subtrees_init(&reader, rule, limits, scratch->frames);
  if (result == TC_RESULT_OK)
    result = TC_X509_general_subtree_next(&reader, &tree);
  if (result != TC_RESULT_OK)
    return result == TC_RESULT_END ? TC_RESULT_INVALID : result;
  result = TC_X509_general_subtree_next(&reader, &extra);
  if (result != TC_RESULT_END)
    return result == TC_RESULT_OK ? TC_RESULT_INVALID : result;
  return TC_X509_general_name_within(&name, &tree, limits, scratch->names, work, matched);
}
#endif

#if CHECK_LISTS || CHECK_CERTIFICATE
static TC_result check_constraints(uint32_t operation, TC_bytes subject, TC_bytes rule,
                                   const TC_TLV_limits* limits,
                                   const TC_X509_constraint_workspace* scratch, size_t* work,
                                   int* matched)
{
  TC_X509_name_constraints constraints;
  TC_result result = tc_pki_work_charge(work, rule.length);
  if (result == TC_RESULT_OK)
    result = TC_X509_name_constraints_read(rule, limits, &constraints);
  if (result != TC_RESULT_OK)
    return result;
#if CHECK_LISTS
  if (operation == TC_FFI_X509_MATCH_CONSTRAINTS) {
    TC_X509_general_name name;
    result = single_name(subject, limits, scratch->frames, work, &name);
    if (result != TC_RESULT_OK)
      return result;
    return TC_X509_name_constraints_check(&name, &constraints, limits, scratch, work, matched);
  }
#endif
#if CHECK_CERTIFICATE
  if (operation == TC_FFI_X509_MATCH_CERTIFICATE) {
    TC_X509_certificate view;
    result = ffi_read_certificate(subject, limits, work, &view);
    if (result != TC_RESULT_OK)
      return result;
    return TC_X509_certificate_names_check(&view, &constraints, limits, scratch, work, matched);
  }
#endif
  return TC_RESULT_UNSUPPORTED;
}
#endif

#if CHECK_NAMES
static TC_result compare_names(uint32_t operation, TC_bytes subject, TC_bytes rule,
                               const TC_TLV_limits* limits, const TC_X509_name_workspace* names,
                               size_t* work, int* matched)
{
#if CHECK_GENERAL || CHECK_LISTS || CHECK_CERTIFICATE
  TC_TLV_frame frames[TC_FFI_FRAME_COUNT];
  const TC_X509_constraint_workspace scratch = {{frames, TC_FFI_FRAME_COUNT}, names};
#endif
  switch (operation) {
#if TC_X509_NAME_SELECTED(EQUAL)
  case TC_FFI_X509_MATCH_EQUAL:
    return TC_X509_name_equal(subject, rule, limits, names, work, matched);
#endif
#if TC_X509_NAME_SELECTED(WITHIN)
  case TC_FFI_X509_MATCH_WITHIN:
    return TC_X509_name_within(subject, rule, limits, names, work, matched);
#endif
#if CHECK_GENERAL
  case TC_FFI_X509_MATCH_GENERAL_WITHIN:
    return check_subtree(subject, rule, limits, &scratch, work, matched);
#endif
#if CHECK_LISTS
  case TC_FFI_X509_MATCH_CONSTRAINTS:
#endif
#if CHECK_CERTIFICATE
  case TC_FFI_X509_MATCH_CERTIFICATE:
#endif
#if CHECK_LISTS || CHECK_CERTIFICATE
    return check_constraints(operation, subject, rule, limits, &scratch, work, matched);
#endif
  default:
    return TC_RESULT_UNSUPPORTED;
  }
}
#endif

int32_t TC_FFI_CALL TC_FFI_x509_name_match(uint32_t operation, TC_FFI_bytes subject,
                                           TC_FFI_bytes rule, TC_FFI_limits limits, size_t* work,
                                           const TC_FFI_workspace* workspace,
                                           size_t scalar_capacity, uint32_t* matched)
{
  if (operation < TC_FFI_X509_MATCH_EQUAL || operation > TC_FFI_X509_MATCH_CERTIFICATE)
    return TC_FFI_ARGUMENT;
#if CHECK_NAMES
  if (!ffi_workspace_valid(workspace, sizeof(uint32_t)))
    return TC_FFI_ARGUMENT;
  const TC_bytes inputs[] = {
      ffi_bytes(subject), ffi_bytes(rule), {(const uint8_t*)workspace, sizeof *workspace}};
  const TC_bytes outputs[] = {{(const uint8_t*)work, sizeof *work},
                              {(const uint8_t*)matched, sizeof *matched},
                              {workspace->data, workspace->capacity}};
  if (!tc_internal_writes_disjoint(outputs, 3, inputs, 3))
    return TC_FFI_ARGUMENT;
  if (scalar_capacity > workspace->capacity / (2 * sizeof(uint32_t)))
    return TC_FFI_LIMIT;
  uint32_t* scalars = workspace->data;
  const TC_X509_name_workspace names = {scalars, scalars + scalar_capacity, scalar_capacity,
                                        (uint8_t*)(scalars + 2 * scalar_capacity),
                                        workspace->capacity -
                                            2 * scalar_capacity * sizeof *scalars};
  const TC_TLV_limits bounds = ffi_limits(limits);
  int yes;
  const TC_result result =
      compare_names(operation, inputs[0], inputs[1], &bounds, &names, work, &yes);
  if (result == TC_RESULT_OK)
    *matched = (uint32_t)yes;
  return ffi_result(result);
#else
  (void)subject;
  (void)rule;
  (void)limits;
  (void)work;
  (void)workspace;
  (void)scalar_capacity;
  (void)matched;
  return TC_FFI_UNSUPPORTED;
#endif
}
