/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "x509_internal.h"
#include "card_internal.h"
#include "pki_budget_internal.h"
#include "cms_policy_internal.h"
#include "piv_card_check_internal.h"
#include <tiny_crypto/credential.h>
#include <tiny_crypto/piv_cvc.h>
#include <tiny_crypto/validation.h>
#include <tiny_crypto/x509_crypto.h>
#include <tiny_crypto/x509_store.h>

#define HOST_VALIDATION                                                                            \
  (TC_ENABLE_CMS_VALIDATION && TC_X509_EXPOSE_CERTIFICATE_READ && TC_X509_TIME_SELECTED(CHECK) &&  \
   TC_X509_EXPOSE_ARRAY_SOURCE && (TC_ENABLE_X509_PATH || TC_ENABLE_X509_ANCHOR_CONVERSION) &&     \
   TC_X509_NEEDS_CRL_INDEX && TC_X509_NATIVE_SELECTED(MESSAGE))
#define HOST_CVC_CHAIN                                                                             \
  (TC_PIV_CVC_NEEDS_VERIFY && TC_X509_EXPOSE_CERTIFICATE_READ && TC_X509_NATIVE_SELECTED(MESSAGE))
#define HOST_SIGNATURE                                                                             \
  (TC_X509_EXPOSE_CERTIFICATE_READ && TC_X509_SIG_SELECTED(CERTIFICATE) &&                         \
   TC_X509_NATIVE_SELECTED(MESSAGE))
#define HOST_KEY_ALGORITHM                                                                         \
  (TC_ENABLE_X509_PUBLIC_KEY && TC_X509_PUBLIC_KEY_TYPES &&                                        \
   (TC_DER_OPERATIONS & TC_DER_OP_ALGORITHM_IDENTIFIER))
#define HOST_MESSAGE                                                                               \
  (HOST_KEY_ALGORITHM && TC_X509_SIG_SELECTED(MESSAGE) && TC_X509_NATIVE_SELECTED(MESSAGE))
#define HOST_DIGEST                                                                                \
  (HOST_KEY_ALGORITHM && TC_X509_SIG_SELECTED(DIGEST) && TC_X509_NATIVE_SELECTED(DIGEST))
#if HOST_SIGNATURE || HOST_CVC_CHAIN || HOST_VALIDATION || HOST_MESSAGE || HOST_DIGEST
#include "signature_internal.h"
#endif

#if HOST_MESSAGE || HOST_DIGEST
#include "pki_signature_internal.h"
static TC_result signature_inputs(TC_FFI_bytes algorithm, TC_FFI_bytes signature, TC_FFI_bytes spki,
                                  size_t* work, TC_DER_algorithm* identifier,
                                  TC_X509_public_key* key)
{
  const TC_bytes inputs[] = {ffi_bytes(algorithm), ffi_bytes(signature), ffi_bytes(spki)};
  const TC_bytes output = {(const uint8_t*)work, sizeof *work};
  if (!tc_internal_writes_disjoint(&output, 1, inputs, 3))
    return TC_RESULT_ARGUMENT;
  if (!signature.length)
    return TC_RESULT_INVALID;
  if (tc_pki_work_charge(work, algorithm.length) != TC_TLV_OK ||
      tc_pki_work_charge(work, spki.length) != TC_TLV_OK)
    return TC_RESULT_LIMIT;
  TC_result result = TC_DER_algorithm_identifier(inputs[0], identifier);
  return result == TC_RESULT_OK ? TC_X509_subject_public_key(inputs[2], key) : result;
}
#endif

int32_t TC_FFI_CALL TC_FFI_x509_verify_message(const TC_FFI_bytes* parts, size_t count,
                                               TC_FFI_bytes algorithm, TC_FFI_bytes signature,
                                               TC_FFI_bytes spki, size_t* work)
{
#if HOST_MESSAGE
  if (count > TC_FFI_VALIDATION_MAX_PARTS)
    return TC_FFI_LIMIT;
  if (!work || !tc_internal_span_valid(parts, count * sizeof *parts) ||
      !tc_internal_ranges_disjoint(parts, count * sizeof *parts, work, sizeof *work))
    return TC_FFI_ARGUMENT;
  TC_bytes message[TC_FFI_VALIDATION_MAX_PARTS];
  for (size_t i = 0; i < count; ++i)
    message[i] = ffi_bytes(parts[i]);
  if (!tc_internal_parts_valid(message, count, work, sizeof *work))
    return TC_FFI_ARGUMENT;
  TC_DER_algorithm identifier;
  TC_X509_public_key key;
  TC_result result = signature_inputs(algorithm, signature, spki, work, &identifier, &key);
  if (result != TC_RESULT_OK)
    return ffi_result(result);
  signature_scratch scratch;
  const TC_X509_signature_provider provider = signature_provider(&scratch);
  return ffi_result(TC_X509_signature_verify_message(message, count, &identifier,
                                                     ffi_bytes(signature), &key, &provider, work));
#else
  (void)parts;
  (void)count;
  (void)algorithm;
  (void)signature;
  (void)spki;
  (void)work;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_x509_verify_digest(TC_FFI_bytes digest, TC_FFI_bytes algorithm,
                                              TC_FFI_bytes signature, TC_FFI_bytes spki,
                                              size_t* work)
{
#if HOST_DIGEST
  if (!work || !tc_internal_span_valid(digest.data, digest.length) ||
      !tc_internal_ranges_disjoint(digest.data, digest.length, work, sizeof *work))
    return TC_FFI_ARGUMENT;
  TC_DER_algorithm identifier;
  TC_X509_public_key key;
  TC_result result = signature_inputs(algorithm, signature, spki, work, &identifier, &key);
  if (result != TC_RESULT_OK)
    return ffi_result(result);
  TC_signature_algorithm selected;
  result = tc_pki_signature_resolve(&identifier, &key, &selected);
  if (result != TC_RESULT_OK)
    return ffi_result(result);
  signature_scratch scratch;
  const TC_X509_signature_provider provider = signature_provider(&scratch);
  return ffi_result(TC_X509_signature_verify_digest(ffi_bytes(digest), &selected,
                                                    ffi_bytes(signature), &key, &provider, work));
#else
  (void)digest;
  (void)algorithm;
  (void)signature;
  (void)spki;
  (void)work;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_x509_issuer_check(TC_FFI_bytes certificate, TC_FFI_bytes issuer_name,
                                             TC_FFI_bytes spki, TC_FFI_limits limits, size_t* work)
{
#if HOST_SIGNATURE && TC_X509_EXPOSE_ISSUER_CHECK && TC_ENABLE_X509_PUBLIC_KEY &&                  \
    TC_X509_PUBLIC_KEY_TYPES
  const TC_bytes inputs[] = {ffi_bytes(certificate), ffi_bytes(issuer_name), ffi_bytes(spki)};
  const TC_bytes output = {(const uint8_t*)work, sizeof *work};
  if (!tc_internal_writes_disjoint(&output, 1, inputs, 3))
    return TC_FFI_ARGUMENT;
  if (limits.max_depth > TC_FFI_FRAME_COUNT)
    return TC_FFI_LIMIT;
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_X509_certificate view;
  TC_result status = ffi_read_certificate(inputs[0], &bounds, work, &view);
  if (status != TC_RESULT_OK)
    return ffi_result(status);
  if (tc_pki_work_charge(work, spki.length) != TC_TLV_OK)
    return TC_FFI_LIMIT;
  TC_X509_public_key key;
  status = TC_X509_subject_public_key(inputs[2], &key);
  if (status != TC_RESULT_OK)
    return ffi_result(status);
  signature_scratch scratch;
  const TC_X509_signature_provider provider = signature_provider(&scratch);
  uint32_t left[1024], right[1024];
  uint8_t attributes[128];
  const TC_X509_name_workspace names = {left, right, 1024, attributes, sizeof attributes};
  return ffi_result(TC_X509_issuer_check(&view, inputs[1], &key, &provider, &bounds, &names, work));
#else
  (void)certificate;
  (void)issuer_name;
  (void)spki;
  (void)limits;
  (void)work;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_x509_verify_signature(TC_FFI_bytes certificate, TC_FFI_bytes issuer,
                                                 TC_FFI_limits limits, size_t* work)
{
#if HOST_SIGNATURE
  const TC_bytes der[] = {ffi_bytes(certificate), ffi_bytes(issuer)};
  const TC_bytes output = {(const uint8_t*)work, sizeof *work};
  if (!tc_internal_writes_disjoint(&output, 1, der, 2))
    return TC_FFI_ARGUMENT;
  if (limits.max_depth > TC_FFI_FRAME_COUNT)
    return TC_FFI_LIMIT;
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_X509_certificate views[2];
  for (size_t i = 0; i < 2; ++i) {
    TC_result status = ffi_read_certificate(der[i], &bounds, work, &views[i]);
    if (status != TC_RESULT_OK)
      return ffi_result(status);
  }
  signature_scratch scratch;
  const TC_X509_signature_provider provider = signature_provider(&scratch);
  return ffi_result(TC_X509_signature_verify(&views[0], &views[1].public_key, &provider, work));
#else
  (void)certificate;
  (void)issuer;
  (void)limits;
  (void)work;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_cms_signer_verify(TC_FFI_bytes encoded, TC_FFI_bytes content_type,
                                             TC_FFI_bytes spki, TC_FFI_bytes input, uint32_t kind,
                                             uint32_t compatibility, uint32_t oids, uint32_t other,
                                             TC_FFI_limits limits, size_t* work)
{
#if TC_CMS_EXPOSE_SIGNERS && HOST_DIGEST &&                                                        \
    (TC_CMS_NEEDS_VERIFY_DIGEST || TC_CMS_NEEDS_VERIFY_CONTENT)
  const TC_bytes reads[] = {ffi_bytes(encoded), ffi_bytes(content_type), ffi_bytes(spki),
                            ffi_bytes(input)};
  const TC_bytes write = {(const uint8_t*)work, sizeof *work};
  const uint32_t allowed = TC_FFI_COMPAT_CMS_BER_ENVELOPE | TC_FFI_COMPAT_CMS_BER_ATTRIBUTES |
                           TC_FFI_COMPAT_CMS_ABSENT_RSA_PARAMETERS;
  TC_CMS_verification_policy policy = {0};
  const uint32_t encoding = compatibility & TC_FFI_COMPAT_CMS_BER_ATTRIBUTES
                                ? TC_FFI_CMS_ATTRIBUTES_BER_DEFINITE_ORDER
                                : TC_FFI_CMS_ATTRIBUTES_DER;
  if (!work || !content_type.length || kind > TC_FFI_CMS_INPUT_DIGEST ||
      (compatibility & ~allowed) || !ffi_cms_attributes(encoding, oids, other, &policy) ||
      !tc_internal_writes_disjoint(&write, 1, reads, 4))
    return TC_FFI_ARGUMENT;
  if ((kind == TC_FFI_CMS_INPUT_DIGEST && !TC_CMS_NEEDS_VERIFY_DIGEST) ||
      (kind != TC_FFI_CMS_INPUT_DIGEST && !TC_CMS_NEEDS_VERIFY_CONTENT))
    return TC_FFI_UNSUPPORTED;
  policy.envelope =
      compatibility & TC_FFI_COMPAT_CMS_BER_ENVELOPE ? TC_CMS_ENVELOPE_BER : TC_CMS_ENVELOPE_DER;
  policy.rsa_parameters = compatibility & TC_FFI_COMPAT_CMS_ABSENT_RSA_PARAMETERS
                              ? TC_CMS_RSA_PARAMETERS_ALLOW_ABSENT
                              : TC_CMS_RSA_PARAMETERS_NULL;
  const TC_TLV_limits bounds = ffi_limits(limits);
  if (spki.length > bounds.max_input || tc_pki_work_charge(work, spki.length) != TC_TLV_OK)
    return TC_FFI_LIMIT;
  TC_X509_public_key key;
  TC_result status = TC_X509_subject_public_key(reads[2], &key);
  if (status != TC_RESULT_OK)
    return ffi_result(status);
  TC_TLV_frame frames[TC_FFI_FRAME_COUNT];
  /* DER SEQUENCE header plus two positive INTEGERs with optional sign octets. */
  enum { MAX_ECDSA_BYTES = 2 * TC_EC_MAX_BYTES + 9 };
  uint8_t signature[TC_RSA_MAX_MODULUS_BYTES > MAX_ECDSA_BYTES ? TC_RSA_MAX_MODULUS_BYTES
                                                               : MAX_ECDSA_BYTES];
  const TC_CMS_signature_workspace workspace = {
      {frames, TC_FFI_FRAME_COUNT}, signature, sizeof signature};
  TC_CMS_signer_info signer;
  status = TC_CMS_signer_info_read(reads[0], &policy, &bounds, workspace.frames, work, &signer);
  if (status != TC_RESULT_OK)
    return ffi_result(status);
  signature_scratch scratch;
  const TC_X509_signature_provider provider = signature_provider(&scratch);
  const TC_CMS_signer_verify_request request = {&signer, reads[1],  policy,
                                                &key,    &provider, &bounds};
#if TC_CMS_NEEDS_VERIFY_DIGEST
  if (kind == TC_FFI_CMS_INPUT_DIGEST)
    return ffi_result(TC_CMS_signer_verify_digest(&request, reads[3], &workspace, work));
#endif
#if TC_CMS_NEEDS_VERIFY_CONTENT
  const TC_CMS_content_encoding content =
      kind == TC_FFI_CMS_INPUT_RAW ? TC_CMS_CONTENT_RAW : TC_CMS_CONTENT_BER_OCTETS;
  return ffi_result(TC_CMS_signer_verify_content(&request, reads[3], content, &workspace, work));
#else
  return TC_FFI_UNSUPPORTED;
#endif
#else
  (void)encoded;
  (void)content_type;
  (void)spki;
  (void)input;
  (void)kind;
  (void)compatibility;
  (void)oids;
  (void)other;
  (void)limits;
  (void)work;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if HOST_VALIDATION
#include "validation_internal.h"
/* Host parser and path budgets in docs/ffi.md. */
enum {
  VALIDATION_MAX_INPUT = 4 * 1024 * 1024,
  VALIDATION_MAX_CANDIDATE_BYTES = 16 * 1024 * 1024,
  VALIDATION_MAX_ELEMENTS = 65536,
  VALIDATION_WRITES = 3
};
typedef struct {
  TC_X509_store_anchor anchors[TC_FFI_VALIDATION_MAX_ANCHORS];
  TC_bytes candidates[TC_FFI_VALIDATION_MAX_CANDIDATES], crls[TC_FFI_VALIDATION_MAX_CRLS],
      parts[TC_FFI_VALIDATION_MAX_PARTS];
  TC_X509_crl_record records[TC_FFI_VALIDATION_MAX_CRLS];
  TC_X509_store_array array;
  TC_X509_store_source source;
  TC_X509_crl_index index;
  TC_TLV_frame frames[TC_FFI_FRAME_COUNT];
  TC_bytes oids[FFI_CERTIFICATE_MAX_OIDS];
  signature_scratch signatures;
  TC_validation_workspace workspace;
  TC_validation_options options;
  TC_validation_context context;
  /* The workspace arena follows the state at the same alignment. */
  TC_validation_storage alignment;
} validation_state;
typedef struct {
  char pad;
  validation_state value;
} aligned_validation;

/* The arena can require stricter alignment than the state preceding it. */
static size_t arena_offset(void)
{
  const size_t alignment = TC_validation_workspace_alignment();
  const size_t tail = sizeof(validation_state) % alignment;
  return sizeof(validation_state) + (tail ? alignment - tail : 0);
}

static int inputs_valid(const TC_bytes* writes, const TC_FFI_bytes* spans, size_t count,
                        int allow_empty)
{
  const TC_bytes descriptors = {(const uint8_t*)spans, count * sizeof *spans};
  if (!tc_internal_writes_disjoint(writes, VALIDATION_WRITES, &descriptors, 1))
    return 0;
  for (size_t i = 0; i < count; i++) {
    const TC_bytes bytes = {spans[i].data, spans[i].length};
    if ((!allow_empty && !bytes.length) ||
        !tc_internal_writes_disjoint(writes, VALIDATION_WRITES, &bytes, 1))
      return 0;
  }
  return 1;
}

static TC_result prepare(validation_state* state, size_t capacity, const TC_FFI_trust* trust,
                         TC_CMS_verification_policy policy, size_t* work)
{
  TC_validation_capacity sizes;
  TC_result status = TC_validation_capacity_init(TC_VALIDATION_DESKTOP, &sizes);
  if (status != TC_RESULT_OK)
    return status;
  status = TC_validation_workspace_init(
      &sizes, (TC_buffer){(uint8_t*)state + arena_offset(), capacity - arena_offset()},
      &state->workspace);
  if (status != TC_RESULT_OK)
    return status;
  TC_X509_workspace parser = {
      {state->frames, TC_FFI_FRAME_COUNT}, state->oids, FFI_CERTIFICATE_MAX_OIDS};
  TC_validation_options* options = &state->options;
  *options = (TC_validation_options){0};
  options->verification = policy;
  status = TC_validation_options_set_compatibility(options, trust->compatibility);
  if (status != TC_RESULT_OK)
    return status;
  options->at =
      (TC_X509_time){trust->year,          (uint8_t)trust->month,  (uint8_t)trust->day,
                     (uint8_t)trust->hour, (uint8_t)trust->minute, (uint8_t)trust->second};
  if (TC_X509_time_check(&options->at) != TC_TLV_OK)
    return TC_RESULT_ARGUMENT;
  options->parsing = (TC_TLV_limits){VALIDATION_MAX_INPUT, VALIDATION_MAX_INPUT,
                                     VALIDATION_MAX_ELEMENTS, TC_FFI_FRAME_COUNT};
  options->max_input = VALIDATION_MAX_INPUT;
  options->max_certificates = sizes.path;
  options->max_candidates = TC_FFI_VALIDATION_MAX_CANDIDATES;
  options->max_candidate_bytes = VALIDATION_MAX_CANDIDATE_BYTES;
  options->certificate.purpose = trust->purpose.length ? ffi_bytes(trust->purpose) : (TC_bytes){0};
  options->certificate.key_usage = (uint16_t)trust->key_usage;
  if (trust->key_usage)
    options->certificate.flags |= TC_X509_PATH_REQUIRE_KEY_USAGE;
  if (trust->purpose.length)
    options->certificate.flags |= TC_X509_PATH_REQUIRE_EXTENDED_KEY_USAGE;
  options->revocation = trust->revocation == TC_FFI_REVOCATION_REQUIRED
                            ? TC_VALIDATION_REVOCATION_REQUIRED
                            : TC_VALIDATION_REVOCATION_WHEN_AVAILABLE;
  options->signatures = signature_provider(&state->signatures);
  for (size_t i = 0; i < trust->anchor_count; i++) {
    TC_X509_certificate view;
    const TC_bytes der = {trust->anchors[i].data, trust->anchors[i].length};
    if (der.length > *work)
      return TC_RESULT_LIMIT;
    *work -= der.length;
    status = TC_X509_read(der, &options->parsing, &parser, &view);
    if (status != TC_RESULT_OK)
      return status;
    status = TC_X509_store_anchor_from_certificate(&view, &options->parsing, &parser,
                                                   &state->anchors[i]);
    if (status != TC_RESULT_OK)
      return status;
  }
  for (size_t i = 0; i < trust->candidate_count; i++)
    state->candidates[i] = (TC_bytes){trust->candidates[i].data, trust->candidates[i].length};
  state->array = (TC_X509_store_array){state->candidates, trust->candidate_count, state->anchors,
                                       trust->anchor_count};
  status = TC_X509_store_array_source(&state->array, &state->source);
  if (status != TC_RESULT_OK)
    return status;
  for (size_t i = 0; i < trust->crl_count; i++)
    state->crls[i] = (TC_bytes){trust->crls[i].data, trust->crls[i].length};
  status = TC_X509_crl_index_init(state->crls, trust->crl_count, &options->parsing, &parser, work,
                                  state->records, TC_FFI_VALIDATION_MAX_CRLS, &state->index);
  if (status != TC_RESULT_OK)
    return status;
  const TC_validation_trust sources = {&state->source, &state->index};
  return TC_validation_context_init(&sources, options, &state->workspace.credential,
                                    &state->context);
}
#endif

size_t TC_FFI_CALL TC_FFI_validation_size(void)
{
#if HOST_VALIDATION
  TC_validation_capacity capacity;
  size_t bytes;
  if (TC_validation_capacity_init(TC_VALIDATION_DESKTOP, &capacity) == TC_RESULT_OK &&
      TC_validation_workspace_size(&capacity, &bytes) == TC_RESULT_OK &&
      bytes <= SIZE_MAX - arena_offset())
    return arena_offset() + bytes;
#endif
  return 0;
}

size_t TC_FFI_CALL TC_FFI_validation_alignment(void)
{
#if HOST_VALIDATION
  const size_t state = offsetof(aligned_validation, value);
  const size_t arena = TC_validation_workspace_alignment();
  return state > arena ? state : arena;
#else
  return 0;
#endif
}

#if HOST_VALIDATION && TC_PIV_NEEDS_CARD_CERTIFICATE_VALIDATION
static TC_result validate_card(const TC_PIV_card_certificate_request* request,
                               const TC_FFI_card_certificate_request* card,
                               const TC_validation_context* context, size_t* work,
                               size_t* identifiers, TC_FFI_validation_report* report)
{
  TC_PIV_card_certificate_report verified;
  TC_result result;
  if (card->ocsp.length) {
#if TC_X509_NEEDS_OCSP_VERIFY
    const TC_PIV_card_certificate_ocsp evidence = {ffi_bytes(card->ocsp), card->max_responses,
                                                   card->max_certificates};
    result =
        TC_PIV_card_certificate_validate_with_ocsp(request, context, &evidence, work, &verified);
#else
    return TC_RESULT_UNSUPPORTED;
#endif
  } else {
    result = TC_PIV_card_certificate_validate(request, context, work, &verified);
  }
  if (result == TC_RESULT_OK) {
    const TC_PIV_card_identifiers* ids = &verified.identifiers;
    const TC_bytes fields[] = {ids->fascn, ids->fascn_oid, ids->uuid_urn, ids->cardholder_uuid_urn};
    ffi_fields(request->encoded.data, fields, 4, identifiers);
    *report = (TC_FFI_validation_report){verified.certificate.anchor_index, *work,
                                         verified.certificate.revocation_checked};
  }
  return result;
}
#endif

#if HOST_VALIDATION
/* The workspace is the first writable span. Check it and both caller
 * outputs before populating any scratch or charging the caller's budget. */
static int32_t validation_inputs(TC_FFI_bytes encoded, const TC_FFI_trust* trust, int allow_cms,
                                 const TC_FFI_workspace* workspace,
                                 TC_bytes writes[VALIDATION_WRITES], size_t* required)
{
  if (!trust || !trust->anchor_count || !writes[1].data || !encoded.length ||
      !ffi_workspace_valid(workspace, TC_FFI_validation_alignment()) ||
      trust->key_usage > TC_KEY_USAGE_ALL ||
      !ffi_time_fits(trust->year, trust->month, trust->day, trust->hour, trust->minute,
                     trust->second) ||
      trust->revocation > TC_FFI_REVOCATION_WHEN_AVAILABLE ||
      !tc_validation_compatibility_valid(trust->compatibility) ||
      (!allow_cms && (trust->compatibility & ~(uint32_t)TC_FFI_COMPAT_CRL_THIS_UPDATE)))
    return TC_FFI_ARGUMENT;
  const size_t size = TC_FFI_validation_size();
  if (!size || workspace->capacity < size || trust->anchor_count > TC_FFI_VALIDATION_MAX_ANCHORS ||
      trust->candidate_count > TC_FFI_VALIDATION_MAX_CANDIDATES ||
      trust->crl_count > TC_FFI_VALIDATION_MAX_CRLS)
    return TC_FFI_LIMIT;
  writes[0] = (TC_bytes){workspace->data, workspace->capacity};
  const TC_bytes inputs[] = {{(const uint8_t*)workspace, sizeof *workspace},
                             {(const uint8_t*)trust, sizeof *trust},
                             {encoded.data, encoded.length},
                             {trust->purpose.data, trust->purpose.length}};
  if (!tc_internal_writes_disjoint(writes, VALIDATION_WRITES, inputs, 4) ||
      !inputs_valid(writes, trust->anchors, trust->anchor_count, 0) ||
      !inputs_valid(writes, trust->candidates, trust->candidate_count, 0) ||
      !inputs_valid(writes, trust->crls, trust->crl_count, 0))
    return TC_FFI_ARGUMENT;
  *required = size;
  return TC_FFI_OK;
}
#endif

typedef struct {
  TC_FFI_bytes digest, certificates;
  TC_FFI_bytes* members;
  size_t capacity;
} cms_path_output;

#if HOST_VALIDATION
static TC_result check_cms(validation_state* state, const TC_CMS_validation_request* request,
                           const cms_path_output* path, size_t* work,
                           TC_FFI_validation_report* report)
{
  TC_CMS_path_options options;
  TC_X509_path_options crl;
  TC_CMS_revocation_policy revocation;
  if (!tc_validation_policies(&state->context, &options, &crl, &revocation))
    return TC_RESULT_ARGUMENT;
  TC_result status;
  if (!path) {
    uint8_t checked = 1;
    if (state->options.revocation == TC_VALIDATION_REVOCATION_REQUIRED)
      status = TC_CMS_credential_validate(request, &state->source, &options, &revocation,
                                          state->context.workspace, work);
    else
      status = TC_CMS_validate(request, &state->context, work, &checked);
    if (status == TC_RESULT_OK)
      *report = (TC_FFI_validation_report){SIZE_MAX, *work, checked};
    return status;
  }

  TC_X509_search_report found;
  if (path->digest.length) {
#if TC_CMS_EXPOSE_SIGNERS
    TC_CMS_signer_info signer;
    status =
        TC_CMS_signer_info_read(request->encoded, &options.verification, &state->options.parsing,
                                (TC_TLV_frames){state->frames, TC_FFI_FRAME_COUNT}, work, &signer);
    if (status != TC_RESULT_OK)
      return status;
    const TC_CMS_signer_path_request selected = {
        &signer, request->expected_type, ffi_bytes(path->digest), ffi_bytes(path->certificates),
        request->signer_certificate};
    status = TC_CMS_signer_path_build(&selected, &state->source, &options, &state->workspace.path,
                                      work, &found);
#else
    return TC_RESULT_UNSUPPORTED;
#endif
  } else {
    status = TC_CMS_signed_data_path_build(request, &state->source, &options,
                                           &state->workspace.path, work, &found);
  }
  if (status != TC_RESULT_OK)
    return status;
  if (found.count > path->capacity)
    return TC_RESULT_LIMIT;
  for (size_t i = 0; i < path->capacity; ++i)
    path->members[i] = i < found.count ? (TC_FFI_bytes){found.path[i].data, found.path[i].length}
                                       : (TC_FFI_bytes){0};
  *report = (TC_FFI_validation_report){found.anchor_index, *work, 0};
  return TC_RESULT_OK;
}
#endif

static int32_t validate(TC_FFI_bytes encoded, const TC_FFI_cms_request* cms,
                        const TC_FFI_card_certificate_request* card, size_t* identifiers,
                        const TC_FFI_trust* trust, size_t work, const TC_FFI_workspace* workspace,
                        TC_FFI_validation_report* report, const cms_path_output* path)
{
#if HOST_VALIDATION
  size_t size;
  TC_bytes writes[] = {{0},
                       {(const uint8_t*)report, sizeof *report},
                       {(const uint8_t*)identifiers, card ? 8 * sizeof *identifiers : 0}};
  if (path)
    writes[2] = (TC_bytes){(const uint8_t*)path->members, path->capacity * sizeof *path->members};
  int32_t checked = validation_inputs(encoded, trust, cms != NULL, workspace, writes, &size);
  if (checked != TC_FFI_OK)
    return checked;
#if TC_PIV_NEEDS_CARD_CERTIFICATE_VALIDATION
  TC_PIV_card_certificate_request card_request;
  if (card) {
    card_request = (TC_PIV_card_certificate_request){
        ffi_bytes(encoded), ffi_card_profile(card->profile), (uint8_t)card->key_reference,
        (uint8_t)card->twic_reader_policy, ffi_bytes(card->card_guid)};
    const TC_bytes inputs_card[] = {
        {(const uint8_t*)card, sizeof *card}, ffi_bytes(card->card_guid), ffi_bytes(card->ocsp)};
    if (!tc_piv_card_certificate_request_valid(&card_request) ||
        !tc_internal_writes_disjoint(writes, VALIDATION_WRITES, inputs_card, 3) ||
        (card->key_reference == TC_FFI_CARD_KEY_PIV_AUTHENTICATION && trust->purpose.length))
      return TC_FFI_ARGUMENT;
  }
#endif
  TC_CMS_verification_policy policy = {0};
  if (cms) {
    if (path) {
      const TC_bytes fields[] = {ffi_bytes(path->digest), ffi_bytes(path->certificates)};
      if (!tc_internal_writes_disjoint(writes, VALIDATION_WRITES, fields, 2) ||
          (path->digest.length ? cms->detached_count || cms->signer_index
                               : path->certificates.length != 0))
        return TC_FFI_ARGUMENT;
    }
    if (cms->detached_count > TC_FFI_VALIDATION_MAX_PARTS)
      return TC_FFI_LIMIT;
    const TC_bytes message[] = {
        {(const uint8_t*)cms, sizeof *cms}, ffi_bytes(cms->expected_type), ffi_bytes(cms->signer)};
    if (!cms->expected_type.length ||
        !ffi_cms_attributes(TC_FFI_CMS_ATTRIBUTES_DER, cms->attribute_oids, cms->other_attributes,
                            &policy) ||
        !tc_internal_writes_disjoint(writes, VALIDATION_WRITES, message, 3) ||
        !inputs_valid(writes, cms->detached, cms->detached_count, 1))
      return TC_FFI_ARGUMENT;
  }
  validation_state* state = workspace->data;
  TC_result result = prepare(state, size, trust, policy, &work);
  if (result == TC_RESULT_OK && card) {
#if TC_PIV_NEEDS_CARD_CERTIFICATE_VALIDATION
    result = validate_card(&card_request, card, &state->context, &work, identifiers, report);
#else
    result = TC_RESULT_UNSUPPORTED;
#endif
  } else if (result == TC_RESULT_OK && cms) {
    for (size_t i = 0; i < cms->detached_count; i++)
      state->parts[i] = ffi_bytes(cms->detached[i]);
    const TC_CMS_validation_request request = {ffi_bytes(encoded),
                                               cms->signer_index,
                                               ffi_bytes(cms->expected_type),
                                               state->parts,
                                               cms->detached_count,
                                               cms->signer.length ? ffi_bytes(cms->signer)
                                                                  : (TC_bytes){0}};
    result = check_cms(state, &request, path, &work, report);
  } else if (result == TC_RESULT_OK) {
    TC_X509_validation_report verified;
    result = TC_X509_validate(ffi_bytes(encoded), &state->context, &work, &verified);
    if (result == TC_RESULT_OK)
      *report =
          (TC_FFI_validation_report){verified.anchor_index, work, verified.revocation_checked};
  }
  TC_secure_zero(state, size);
  return ffi_result(result);
#else
  (void)encoded;
  (void)cms;
  (void)path;
  (void)card;
  (void)identifiers;
  (void)trust;
  (void)work;
  (void)workspace;
  (void)report;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_x509_validate(TC_FFI_bytes encoded, const TC_FFI_trust* trust,
                                         size_t work, const TC_FFI_workspace* workspace,
                                         TC_FFI_validation_report* report)
{
  return validate(encoded, NULL, NULL, NULL, trust, work, workspace, report, NULL);
}
int32_t TC_FFI_CALL TC_FFI_cms_validate(TC_FFI_bytes encoded, const TC_FFI_cms_request* request,
                                        const TC_FFI_trust* trust, size_t work,
                                        const TC_FFI_workspace* workspace,
                                        TC_FFI_validation_report* report)
{
  if (!HOST_VALIDATION || !TC_X509_NATIVE_SELECTED(DIGEST))
    return TC_FFI_UNSUPPORTED;
  if (!request)
    return TC_FFI_ARGUMENT;
  return validate(encoded, request, NULL, NULL, trust, work, workspace, report, NULL);
}

int32_t TC_FFI_CALL TC_FFI_cms_path_build(TC_FFI_bytes encoded, const TC_FFI_cms_request* request,
                                          TC_FFI_bytes digest, TC_FFI_bytes certificates,
                                          const TC_FFI_trust* trust, size_t work,
                                          const TC_FFI_workspace* workspace,
                                          TC_FFI_validation_report* report, TC_FFI_bytes* path,
                                          size_t capacity)
{
  if (!HOST_VALIDATION || !TC_X509_NATIVE_SELECTED(DIGEST))
    return TC_FFI_UNSUPPORTED;
  if (!request || !path || !capacity || capacity > TC_FFI_VALIDATION_MAX_CANDIDATES)
    return TC_FFI_ARGUMENT;
  const cms_path_output output = {digest, certificates, path, capacity};
  return validate(encoded, request, NULL, NULL, trust, work, workspace, report, &output);
}

int32_t TC_FFI_CALL TC_FFI_piv_card_certificate_validate(
    TC_FFI_bytes encoded, const TC_FFI_card_certificate_request* request, size_t* identifiers,
    size_t entries, const TC_FFI_trust* trust, size_t work, const TC_FFI_workspace* workspace,
    TC_FFI_validation_report* report)
{
  if (!HOST_VALIDATION || !TC_PIV_NEEDS_CARD_CERTIFICATE_VALIDATION)
    return TC_FFI_UNSUPPORTED;
  if (!request || !identifiers || request->profile > TC_FFI_CARD_CIV ||
      request->twic_reader_policy > 1 ||
      (request->key_reference != TC_FFI_CARD_KEY_PIV_AUTHENTICATION &&
       request->key_reference != TC_FFI_CARD_KEY_CARD_AUTHENTICATION) ||
      (request->key_reference == TC_FFI_CARD_KEY_CARD_AUTHENTICATION &&
       request->card_guid.length) ||
      (request->ocsp.length ? !request->max_responses
                            : (request->max_responses || request->max_certificates)))
    return TC_FFI_ARGUMENT;
  if (entries < 8)
    return TC_FFI_LIMIT;
  if ((!TC_X509_NEEDS_OCSP_VERIFY && request->ocsp.length) ||
      (!TC_PIV_NEEDS_TWIC_IDENTIFIERS &&
       (request->twic_reader_policy || request->profile == TC_FFI_CARD_TWIC_LEGACY ||
        request->profile == TC_FFI_CARD_TWIC_NEXGEN)))
    return TC_FFI_UNSUPPORTED;
  return validate(encoded, NULL, request, identifiers, trust, work, workspace, report, NULL);
}

#if TC_ENABLE_PIV_CARD_CHECK
#include "piv_report_internal.h"
int32_t ffi_piv_report_context(TC_FFI_bytes input, const TC_FFI_trust* trust,
                               const TC_FFI_workspace* validation, TC_bytes writes[3],
                               const TC_FFI_workspace* job, size_t* work,
                               const TC_validation_context** context)
{
#if HOST_VALIDATION && TC_X509_NATIVE_SELECTED(DIGEST)
  size_t size;
  const int32_t status = validation_inputs(input, trust, 1, validation, writes, &size);
  if (status != TC_FFI_OK)
    return status;
  if (trust->purpose.length || trust->key_usage)
    return TC_FFI_ARGUMENT;
  if (job) {
    TC_bytes link_writes[3] = {{0}, {job->data, job->capacity}, {0}};
    const int32_t separate = validation_inputs(input, trust, 1, validation, link_writes, &size);
    if (separate != TC_FFI_OK)
      return separate;
  }
  validation_state* state = validation->data;
  const TC_result result = prepare(state, size, trust, (TC_CMS_verification_policy){0}, work);
  if (result == TC_RESULT_OK)
    *context = &state->context;
  else
    TC_secure_zero(state, size);
  return ffi_result(result);
#else
  (void)input;
  (void)trust;
  (void)validation;
  (void)writes;
  (void)job;
  (void)work;
  (void)context;
  return TC_FFI_UNSUPPORTED;
#endif
}
#endif

int32_t TC_FFI_CALL TC_FFI_piv_card_chuid_profile(uint32_t application, uint32_t profile,
                                                  uint32_t piv_legacy, uint32_t* selected)
{
#if TC_PIV_NEEDS_CARD_CHUID_PROFILE
  if (!selected || profile > TC_FFI_CARD_CIV || piv_legacy > 1 ||
      application < TC_PIV_APPLICATION_PIV || application > TC_PIV_APPLICATION_TWIC)
    return TC_FFI_ARGUMENT;
  TC_PIV_CHUID_profile schema;
  const TC_result status = TC_PIV_card_chuid_profile(
      (TC_PIV_application_id)application, ffi_card_profile(profile),
      piv_legacy ? TC_CHUID_PROFILE_PIV_SP800_73_4 : TC_CHUID_PROFILE_PIV, &schema);
  if (status == TC_RESULT_OK)
    *selected = schema == TC_CHUID_PROFILE_PIV           ? TC_FFI_CHUID_PIV
                : schema == TC_CHUID_PROFILE_TWIC_SIGNED ? TC_FFI_CHUID_TWIC_SIGNED
                                                         : TC_FFI_CHUID_PIV_SP800_73_4;
  return ffi_result(status);
#else
  (void)application;
  (void)profile;
  (void)piv_legacy;
  (void)selected;
  return TC_FFI_UNSUPPORTED;
#endif
}

#define HOST_CREDENTIAL                                                                            \
  (HOST_VALIDATION && TC_ENABLE_CREDENTIAL && TC_PIV_NEEDS_CARD_CERTIFICATE_VALIDATION &&          \
   TC_X509_NATIVE_SELECTED(DIGEST))
#if HOST_CREDENTIAL
typedef struct {
  TC_PIV_card_certificate_report card;
  TC_PIV_CHUID_report chuid;
  uint8_t checked;
} credential_evidence;

static TC_result validate_security(const credential_evidence* evidence,
                                   const TC_validation_context* context, TC_bytes encoded,
                                   const uint16_t* containers, const TC_FFI_bytes* objects,
                                   size_t count, uint32_t single_digest, uint32_t unsigned_chuid,
                                   size_t* work, uint8_t* checked)
{
  uint8_t content[4096];
  const TC_PIV_security_validation_workspace scratch = {content, sizeof content};
  const TC_PIV_CHUID_report* chuid = &evidence->chuid;
  const TC_X509_time* expiration = &evidence->card.certificate.certificate.not_after;
  TC_bytes parts[TC_LDS_MAX_GROUPS];
  TC_PIV_security_data data[TC_LDS_MAX_GROUPS];
  for (size_t i = 0; i < count; ++i) {
    parts[i] = ffi_bytes(objects[i]);
    data[i] = (TC_PIV_security_data){containers[i], &parts[i], 1};
  }
  if (!count || single_digest) {
    const TC_PIV_security_signature_request request = {encoded, TC_PIV_SECURITY_CONTAINER,
                                                       chuid->profile, chuid, expiration};
    TC_PIV_security_map map;
    TC_result status = TC_PIV_security_authenticate(&request, context, &scratch, work, &map);
    if (status != TC_RESULT_OK)
      return status;
    *checked &= map.revocation_checked;
    return single_digest ? TC_PIV_security_digest_check(&map, data, work) : TC_RESULT_OK;
  }
  const TC_PIV_security_validation_request request = {
      encoded, TC_PIV_SECURITY_CONTAINER, chuid->profile, chuid, expiration, data, count};
  TC_PIV_security_report report;
  TC_result status = TC_PIV_security_validate(&request, context, &scratch, work, &report);
  if (status != TC_RESULT_OK)
    return status;
  *checked &= report.revocation_checked;
  if (unsigned_chuid) {
#if TC_ENABLE_TWIC
    for (size_t i = 0; i < count; ++i) {
      if (containers[i] == TC_TWIC_UNSIGNED_CHUID_CONTAINER) {
        const TC_TWIC_unsigned_CHUID_validation_request unsigned_request = {
            parts[i], TC_PIV_CHUID_CONTENTS, chuid->profile, &evidence->card.identifiers, &report};
        return TC_TWIC_unsigned_CHUID_validate(&unsigned_request, context, work);
      }
    }
    return TC_RESULT_INVALID;
#else
    return TC_RESULT_UNSUPPORTED;
#endif
  }
  return TC_RESULT_OK;
}
#endif

int32_t TC_FFI_CALL TC_FFI_piv_credential_validate(
    TC_FFI_bytes card, uint32_t profile, TC_FFI_bytes chuid, uint32_t schema,
    uint32_t twic_reader_policy, TC_FFI_bytes biometric, uint32_t format, uint32_t signature_kind,
    uint32_t require_current, TC_FFI_bytes security, const uint16_t* containers,
    const TC_FFI_bytes* objects, size_t count, uint32_t single_digest, uint32_t unsigned_chuid,
    const TC_FFI_trust* trust, size_t work, const TC_FFI_workspace* workspace,
    TC_FFI_validation_report* report)
{
#if HOST_CREDENTIAL
  if (count > TC_LDS_MAX_GROUPS)
    return TC_FFI_LIMIT;
  if (profile > TC_FFI_CARD_CIV || schema > TC_FFI_CHUID_PIV_SP800_73_4 ||
      schema == TC_FFI_CHUID_TWIC_UNSIGNED || !chuid.length || twic_reader_policy > 1 ||
      (twic_reader_policy && profile != TC_FFI_CARD_PIV) || require_current > 1 ||
      format > TC_PIV_CBEFF_FACE_IMAGE || (biometric.length != 0) != (format != 0) ||
      (signature_kind != TC_PIV_CMS_BIOMETRIC &&
       signature_kind != TC_PIV_CMS_BIOMETRIC_FIPS201_1) ||
      single_digest > 1 || unsigned_chuid > 1 || (count && !security.length) ||
      (single_digest && count != 1) || (unsigned_chuid && (single_digest || !count)))
    return TC_FFI_ARGUMENT;
  if (!TC_ENABLE_TWIC && (unsigned_chuid || twic_reader_policy ||
                          profile == TC_FFI_CARD_TWIC_LEGACY || profile == TC_FFI_CARD_TWIC_NEXGEN))
    return TC_FFI_UNSUPPORTED;
  TC_bytes writes[] = {{0}, {(const uint8_t*)report, sizeof *report}, {0}};
  size_t size;
  const int32_t validity = validation_inputs(card, trust, 1, workspace, writes, &size);
  if (validity != TC_FFI_OK)
    return validity;
  const TC_bytes inputs[] = {ffi_bytes(chuid),
                             ffi_bytes(biometric),
                             ffi_bytes(security),
                             {(const uint8_t*)containers, count * sizeof *containers}};
  if (!tc_internal_writes_disjoint(writes, VALIDATION_WRITES, inputs, 4) ||
      !inputs_valid(writes, objects, count, 0) || trust->purpose.length || trust->key_usage)
    return TC_FFI_ARGUMENT;
  validation_state* state = workspace->data;
  TC_result result = prepare(state, size, trust, (TC_CMS_verification_policy){0}, &work);
  const TC_PIV_card_profile selected = ffi_card_profile(profile);
  const TC_PIV_card_certificate_request certificate = {ffi_bytes(card),
                                                       selected,
                                                       TC_FFI_CARD_KEY_CARD_AUTHENTICATION,
                                                       (uint8_t)twic_reader_policy,
                                                       {0}};
  credential_evidence evidence = {0};
  if (result == TC_RESULT_OK)
    result = TC_PIV_card_certificate_validate(&certificate, &state->context, &work, &evidence.card);
  if (result == TC_RESULT_OK) {
    const TC_PIV_CHUID_profile type = schema == TC_FFI_CHUID_PIV ? TC_CHUID_PROFILE_PIV
                                      : schema == TC_FFI_CHUID_TWIC_SIGNED
                                          ? TC_CHUID_PROFILE_TWIC_SIGNED
                                          : TC_CHUID_PROFILE_PIV_SP800_73_4;
    const TC_PIV_CHUID_validation_request request = {
        inputs[0],
        TC_PIV_CHUID_CONTAINER,
        selected,
        type,
        (int)twic_reader_policy,
        &evidence.card.identifiers,
        &evidence.card.certificate.certificate.not_after};
    result = TC_PIV_CHUID_validate(&request, &state->context, &work, &evidence.chuid);
  }
  if (result == TC_RESULT_OK)
    evidence.checked =
        evidence.card.certificate.revocation_checked && evidence.chuid.revocation_checked;
  if (result == TC_RESULT_OK && biometric.length) {
    const TC_PIV_biometric_validation_request request = {
        inputs[1],
        selected,
        &evidence.chuid,
        &evidence.card.certificate.certificate.not_after,
        (TC_PIV_CMS_kind)signature_kind,
        (TC_PIV_CBEFF_format)format,
        (int)require_current};
    TC_PIV_biometric_report verified;
    result = TC_PIV_biometric_validate(&request, &state->context, &work, &verified);
    if (result == TC_RESULT_OK)
      evidence.checked &= verified.revocation_checked;
  }
  if (result == TC_RESULT_OK && security.length)
    result = validate_security(&evidence, &state->context, inputs[2], containers, objects, count,
                               single_digest, unsigned_chuid, &work, &evidence.checked);
  if (result == TC_RESULT_OK)
    *report =
        (TC_FFI_validation_report){evidence.card.certificate.anchor_index, work, evidence.checked};
  TC_secure_zero(state, size);
  return ffi_result(result);
#else
  (void)card;
  (void)profile;
  (void)chuid;
  (void)schema;
  (void)twic_reader_policy;
  (void)biometric;
  (void)format;
  (void)signature_kind;
  (void)require_current;
  (void)security;
  (void)containers;
  (void)objects;
  (void)count;
  (void)single_digest;
  (void)unsigned_chuid;
  (void)trust;
  (void)work;
  (void)workspace;
  (void)report;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if HOST_VALIDATION && TC_ENABLE_CREDENTIAL
static int32_t signer_inputs(TC_FFI_bytes signer, uint32_t profile, const TC_FFI_trust* trust,
                             const TC_FFI_workspace* workspace, TC_bytes writes[VALIDATION_WRITES],
                             size_t* size)
{
  if (profile > TC_FFI_CARD_CIV)
    return TC_FFI_ARGUMENT;
  if (!TC_PIV_HAS_TWIC_SIGNER_OIDS &&
      (profile == TC_FFI_CARD_TWIC_LEGACY || profile == TC_FFI_CARD_TWIC_NEXGEN))
    return TC_FFI_UNSUPPORTED;
  return validation_inputs(signer, trust, 0, workspace, writes, size);
}
#endif

int32_t TC_FFI_CALL TC_FFI_piv_content_signer_validate(TC_FFI_bytes signer, uint32_t profile,
                                                       const TC_FFI_trust* trust, size_t work,
                                                       const TC_FFI_workspace* workspace,
                                                       TC_FFI_validation_report* report)
{
#if HOST_VALIDATION && TC_ENABLE_CREDENTIAL
  TC_bytes writes[] = {{0}, {(const uint8_t*)report, sizeof *report}, {0}};
  size_t size;
  int32_t checked = signer_inputs(signer, profile, trust, workspace, writes, &size);
  if (checked != TC_FFI_OK)
    return checked;
  validation_state* state = workspace->data;
  TC_result result = prepare(state, size, trust, (TC_CMS_verification_policy){0}, &work);
  if (result == TC_RESULT_OK) {
    TC_X509_validation_report verified;
    result = TC_PIV_content_signer_validate(ffi_bytes(signer), ffi_card_profile(profile),
                                            &state->context, &work, &verified);
    if (result == TC_RESULT_OK)
      *report =
          (TC_FFI_validation_report){verified.anchor_index, work, verified.revocation_checked};
  }
  TC_secure_zero(state, size);
  return ffi_result(result);
#else
  (void)signer;
  (void)profile;
  (void)trust;
  (void)work;
  (void)workspace;
  (void)report;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_ENABLE_PIV_CVC || HOST_CVC_CHAIN
enum { CVC_ENTRIES = 22 };

static TC_bytes cvc_output(size_t* layout)
{
  return (TC_bytes){(const uint8_t*)layout, CVC_ENTRIES * sizeof *layout};
}

static void cvc_fields(TC_FFI_bytes card, const TC_PIV_CVC* view, size_t* layout)
{
  const TC_bytes fields[] = {view->signed_data,
                             view->issuer,
                             view->subject,
                             view->curve_oid,
                             view->public_key,
                             view->signature_algorithm.oid,
                             view->signature_algorithm.parameters,
                             view->signature,
                             view->ecdsa.r,
                             view->ecdsa.s};
  ffi_fields(card.data, fields, 10, layout);
  layout[20] = view->key_bits;
  layout[21] = view->role;
}
#endif

int32_t TC_FFI_CALL TC_FFI_piv_cvc_read(TC_FFI_bytes card, size_t* layout, size_t capacity)
{
#if TC_ENABLE_PIV_CVC
  if (capacity < CVC_ENTRIES)
    return TC_FFI_LIMIT;
  const TC_bytes input = ffi_bytes(card);
  const TC_bytes output = cvc_output(layout);
  if (!tc_internal_writes_disjoint(&output, 1, &input, 1))
    return TC_FFI_ARGUMENT;
  TC_PIV_CVC view;
  TC_result result = TC_PIV_CVC_read(input, &view);
  if (result == TC_RESULT_OK)
    cvc_fields(card, &view, layout);
  return ffi_result(result);
#else
  (void)card;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if HOST_CVC_CHAIN || (HOST_VALIDATION && TC_ENABLE_CREDENTIAL && TC_ENABLE_PIV_CVC)
static int32_t cvc_inputs(TC_FFI_bytes card, TC_FFI_bytes intermediate, TC_FFI_bytes expected_uuid,
                          TC_FFI_bytes signer, uint32_t curve, size_t capacity,
                          const TC_bytes* writes, size_t count)
{
  const TC_bytes inputs[] = {ffi_bytes(card), ffi_bytes(intermediate), ffi_bytes(expected_uuid),
                             ffi_bytes(signer)};
  if (capacity < CVC_ENTRIES)
    return TC_FFI_LIMIT;
  if (!card.length || !signer.length || (expected_uuid.length && expected_uuid.length != 16) ||
      !tc_internal_writes_disjoint(writes, count, inputs, 4))
    return TC_FFI_ARGUMENT;
  if ((curve != TC_FFI_P256 && curve != TC_FFI_P384) ||
      (curve == TC_FFI_P256 && !TC_PIV_CVC_VERIFY_HAS_P256) ||
      (curve == TC_FFI_P384 && !TC_PIV_CVC_VERIFY_HAS_P384) ||
      (intermediate.length && !TC_PIV_CVC_NEEDS_INTERMEDIATE))
    return TC_FFI_UNSUPPORTED;
  return TC_FFI_OK;
}
#endif

int32_t TC_FFI_CALL TC_FFI_piv_cvc_chain_verify(TC_FFI_bytes card, TC_FFI_bytes intermediate,
                                                TC_FFI_bytes expected_uuid, TC_FFI_bytes signer,
                                                uint32_t curve, TC_FFI_limits limits, size_t* work,
                                                size_t* layout, size_t capacity)
{
#if HOST_CVC_CHAIN
  const TC_bytes writes[] = {{(const uint8_t*)work, sizeof *work}, cvc_output(layout)};
  int32_t checked =
      cvc_inputs(card, intermediate, expected_uuid, signer, curve, capacity, writes, 2);
  if (checked != TC_FFI_OK)
    return checked;
  if (limits.max_depth > TC_FFI_FRAME_COUNT)
    return TC_FFI_LIMIT;
  const TC_TLV_limits bounds = ffi_limits(limits);
  TC_X509_certificate cert;
  TC_result result = ffi_read_certificate(ffi_bytes(signer), &bounds, work, &cert);
  if (result != TC_RESULT_OK)
    return ffi_result(result);
  const TC_PIV_CVC_chain_request request = {ffi_bytes(card), ffi_bytes(intermediate),
                                            ffi_bytes(expected_uuid),
                                            curve == TC_FFI_P256 ? TC_EC_P256 : TC_EC_P384, &cert};
  signature_scratch scratch;
  const TC_X509_signature_provider provider = signature_provider(&scratch);
  TC_EC_workspace point;
  TC_PIV_CVC view;
  result = TC_PIV_CVC_chain_verify(&request, &bounds, &provider, &point, work, &view);
  if (result == TC_RESULT_OK)
    cvc_fields(card, &view, layout);
  return ffi_result(result);
#else
  (void)card;
  (void)intermediate;
  (void)expected_uuid;
  (void)signer;
  (void)curve;
  (void)limits;
  (void)work;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_cvc_validate(TC_FFI_bytes card, TC_FFI_bytes intermediate,
                                            TC_FFI_bytes expected_uuid, TC_FFI_bytes signer,
                                            uint32_t curve, uint32_t profile,
                                            const TC_FFI_trust* trust, size_t* work,
                                            const TC_FFI_workspace* workspace, size_t* layout,
                                            size_t capacity)
{
#if HOST_VALIDATION && TC_ENABLE_CREDENTIAL && TC_ENABLE_PIV_CVC
  TC_bytes writes[] = {{0}, {(const uint8_t*)work, sizeof *work}, cvc_output(layout)};
  size_t size;
  int32_t checked = signer_inputs(signer, profile, trust, workspace, writes, &size);
  if (checked != TC_FFI_OK)
    return checked;
  checked = cvc_inputs(card, intermediate, expected_uuid, signer, curve, capacity, writes,
                       VALIDATION_WRITES);
  if (checked != TC_FFI_OK)
    return checked;
  validation_state* state = workspace->data;
  TC_result result = prepare(state, size, trust, (TC_CMS_verification_policy){0}, work);
  if (result == TC_RESULT_OK) {
    const TC_PIV_CVC_validation_request request = {ffi_bytes(card),
                                                   ffi_bytes(intermediate),
                                                   ffi_bytes(expected_uuid),
                                                   ffi_bytes(signer),
                                                   curve == TC_FFI_P256 ? TC_EC_P256 : TC_EC_P384,
                                                   ffi_card_profile(profile)};
    TC_EC_workspace point;
    TC_PIV_CVC view;
    result = TC_PIV_CVC_validate(&request, &state->context, &point, work, &view);
    if (result == TC_RESULT_OK)
      cvc_fields(card, &view, layout);
  }
  TC_secure_zero(state, size);
  return ffi_result(result);
#else
  (void)card;
  (void)intermediate;
  (void)expected_uuid;
  (void)signer;
  (void)curve;
  (void)profile;
  (void)trust;
  (void)work;
  (void)workspace;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if HOST_VALIDATION && TC_X509_NEEDS_CRL_RESOLVE
static TC_result resolve_chain(validation_state* state, const TC_FFI_bytes* chain, size_t count,
                               size_t anchor, const TC_FFI_bytes* responses, size_t response_count,
                               size_t max_responses, size_t max_certificates, uint32_t delta,
                               uint32_t skew, uint32_t max_age, size_t* work, size_t* row)
{
  const TC_CMS_credential_workspace* storage = state->context.workspace;
  if (count > storage->path_capacity)
    return TC_RESULT_LIMIT;
  state->options.crl_signer = state->options.certificate;
  TC_CMS_path_options holder;
  TC_X509_path_options signer;
  TC_CMS_revocation_policy policy;
  if (!tc_validation_policies(&state->context, &holder, &signer, &policy))
    return TC_RESULT_ARGUMENT;
  signer.clock_skew_seconds = skew;
  for (size_t i = 0; i < count; ++i)
    storage->held_path[i] = ffi_bytes(chain[i]);
  for (size_t i = 0; i < response_count; ++i)
    state->parts[i] = ffi_bytes(responses[i]);
  const TC_X509_revocation_options options = {
      policy.index,
      &state->source,
      &signer,
      anchor,
      policy.max_candidate_bytes,
      (TC_X509_crl_delta_policy)delta,
      policy.order_policy,
      {signer.at, skew, max_age},
      {response_count ? state->parts : NULL, response_count, max_responses, max_certificates}};
  const TC_X509_revocation_workspace scratch = tc_cms_revocation_workspace(storage);
  TC_X509_revocation_report report = {0};
  TC_result result =
      TC_X509_path_check_revocation(storage->held_path, count, &options, &scratch, work, &report);
  if (result != TC_RESULT_OK)
    return result;
  if (report.status != TC_X509_REVOCATION_GOOD && report.status != TC_X509_REVOCATION_REVOKED)
    return TC_RESULT_UNSUPPORTED;
  const TC_X509_crl_match* match = &report.evidence.revocation;
  row[0] = (size_t)report.status;
  row[1] = report.certificate_index;
  row[2] = report.evidence.reasons;
  row[3] = match->reason;
  row[4] = (size_t)match->has_invalidity_date;
  ffi_write_time(row + 5, &match->revoked_at);
  ffi_write_time(row + 11, &match->invalidity_date);
  row[17] = *work;
  row[18] = (size_t)match->found;
  return TC_RESULT_OK;
}
#endif

int32_t TC_FFI_CALL TC_FFI_x509_path_check_revocation(
    const TC_FFI_bytes* chain, size_t count, size_t anchor, const TC_FFI_trust* trust,
    const TC_FFI_bytes* responses, size_t response_count, size_t max_responses,
    size_t max_certificates, uint32_t delta, uint32_t skew, uint32_t max_age, size_t work,
    const TC_FFI_workspace* workspace, size_t* row, size_t capacity)
{
#if HOST_VALIDATION && TC_X509_NEEDS_CRL_RESOLVE
  if (!count || !trust || anchor >= trust->anchor_count ||
      trust->revocation != TC_FFI_REVOCATION_REQUIRED ||
      (response_count && (response_count != count || !max_responses)) ||
      delta > TC_X509_CRL_DELTA_REQUIRED || capacity > SIZE_MAX / sizeof *row)
    return TC_FFI_ARGUMENT;
  if (count > TC_FFI_VALIDATION_MAX_PARTS || capacity < 19)
    return TC_FFI_LIMIT;
  if (response_count && !TC_X509_NEEDS_OCSP_VERIFY)
    return TC_FFI_UNSUPPORTED;
  const TC_FFI_bytes input = {(const uint8_t*)chain, count * sizeof *chain};
  TC_bytes writes[] = {{0}, {(const uint8_t*)row, capacity * sizeof *row}, {0}};
  size_t size;
  int32_t status = validation_inputs(input, trust, 0, workspace, writes, &size);
  if (status != TC_FFI_OK)
    return status;
  if (!inputs_valid(writes, chain, count, 0) || !inputs_valid(writes, responses, response_count, 1))
    return TC_FFI_ARGUMENT;
  validation_state* state = workspace->data;
  TC_result result = prepare(state, size, trust, (TC_CMS_verification_policy){0}, &work);
  if (result == TC_RESULT_OK)
    result = resolve_chain(state, chain, count, anchor, responses, response_count, max_responses,
                           max_certificates, delta, skew, max_age, &work, row);
  TC_secure_zero(state, size);
  return ffi_result(result);
#else
  (void)chain;
  (void)count;
  (void)anchor;
  (void)trust;
  (void)responses;
  (void)response_count;
  (void)max_responses;
  (void)max_certificates;
  (void)delta;
  (void)skew;
  (void)max_age;
  (void)work;
  (void)workspace;
  (void)row;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}
