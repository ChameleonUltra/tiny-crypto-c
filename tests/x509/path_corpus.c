/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/x509_crypto.h>
#include <tiny_crypto/x509_revocation.h>
#include "../../src/pki_distribution_internal.h"
#include "../../src/x509_revocation_internal.h"
#include "munit.h"
#include "test_util.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
  /* The candidate pool can be wider than a single constructed path. */
  MAX_PATH_CERTIFICATES = 16,
  MAX_CANDIDATES = 100,
  MAX_ANCHORS = 16,
  MAX_CRLS = 16,
  OID_CAPACITY = 32,
  MAX_INITIAL_POLICIES = 8,
  WORK_BUDGET = 4000000
};

typedef struct {
  /* Revocation searches also consider the encoded trust anchors. */
  TC_bytes candidates[MAX_CANDIDATES + MAX_ANCHORS];
  TC_X509_store_anchor anchors[MAX_ANCHORS];
  size_t candidate_count, anchor_count, candidate_calls, anchor_calls;
} corpus_source;

static TC_TLV_result read_candidate(void* context, size_t index, size_t* work, TC_bytes* out)
{
  corpus_source* source = context;
  if (index >= source->candidate_count)
    return TC_TLV_END;
  if (!*work)
    return TC_TLV_LIMIT;
  --*work;
  ++source->candidate_calls;
  *out = source->candidates[index];
  return TC_TLV_OK;
}

static TC_TLV_result read_anchor(void* context, size_t index, size_t* work,
                                 TC_X509_store_anchor* out)
{
  corpus_source* source = context;
  if (index >= source->anchor_count)
    return TC_TLV_END;
  if (!*work)
    return TC_TLV_LIMIT;
  --*work;
  ++source->anchor_calls;
  *out = source->anchors[index];
  return TC_TLV_OK;
}

static TC_bytes load_file(const char* name)
{
  FILE* file = fopen(name, "rb");
  long length;
  uint8_t* data;
  munit_assert_not_null(file);
  munit_assert_int(fseek(file, 0, SEEK_END), ==, 0);
  length = ftell(file);
  munit_assert_long(length, >, 0);
  munit_assert_int(fseek(file, 0, SEEK_SET), ==, 0);
  data = malloc((size_t)length);
  munit_assert_not_null(data);
  munit_assert_size(fread(data, 1, (size_t)length, file), ==, (size_t)length);
  munit_assert_int(fclose(file), ==, 0);
  return (TC_bytes){data, (size_t)length};
}

static const char* numbered_value(const char* prefix, size_t index)
{
  char name[64];
  const int length = snprintf(name, sizeof name, "%s_%zu", prefix, index);
  munit_assert_int(length, >, 0);
  munit_assert_size((size_t)length, <, sizeof name);
  return getenv(name);
}

/* Check the contiguous prefix against the runner's independent count before
 * loading any files. A shorter case can have the same verdict. */
static int input_count(const char* prefix, size_t capacity, size_t* count)
{
  size_t present = 0;
  while (numbered_value(prefix, present)) {
    if (present == capacity) {
      fprintf(stderr, "%s exceeds capacity %zu\n", prefix, capacity);
      return 0;
    }
    ++present;
  }
  char name[64], actual[32];
  const int length = snprintf(name, sizeof name, "%s_COUNT", prefix);
  munit_assert_int(length, >, 0);
  munit_assert_size((size_t)length, <, sizeof name);
  const char* expected = getenv(name);
  munit_assert_not_null(expected);
  snprintf(actual, sizeof actual, "%zu", present);
  if (strcmp(expected, actual) != 0) {
    fprintf(stderr, "%s expected %s entries, found %s\n", prefix, expected, actual);
    return 0;
  }
  *count = present;
  return 1;
}

static void load_numbered(const char* prefix, TC_bytes* out, size_t count)
{
  for (size_t i = 0; i < count; ++i)
    out[i] = load_file(numbered_value(prefix, i));
}

static void free_bytes(TC_bytes* values, size_t count)
{
  for (size_t i = 0; i < count; ++i)
    free((void*)values[i].data);
}

/* Read the trust anchor certificates into out. An application leaves an
 * anchor it cannot read out of its store, so only readable anchors are kept.
 * A case without a readable anchor ends with the last reader status, the
 * same way a path failure would. */
static TC_X509_path_status read_anchors(const TC_bytes* encoded, size_t count,
                                        const TC_TLV_limits* limits, TC_X509_workspace* parser,
                                        TC_X509_store_anchor* out, size_t* readable)
{
  TC_TLV_result result = TC_TLV_INVALID;
  *readable = 0;
  for (size_t i = 0; i < count; ++i) {
    TC_X509_certificate parsed;
    result = TC_X509_read(encoded[i], limits, parser, &parsed);
    if (result == TC_TLV_OK)
      result = TC_X509_store_anchor_from_certificate(&parsed, limits, parser, &out[*readable]);
    if (result == TC_TLV_OK)
      ++*readable;
  }
  return *readable ? TC_X509_PATH_VALID : result;
}

/* Decode an optional hexadecimal environment value into storage. */
static TC_bytes hex_variable(const char* name, uint8_t* storage, size_t capacity)
{
  const char* text = getenv(name);
  size_t length = 0;
  if (!text)
    return (TC_bytes){NULL, 0};
  munit_assert_size(strlen(text) % 2, ==, 0);
  munit_assert_size(strlen(text) / 2, <=, capacity);
  for (; text[2 * length]; ++length) {
    unsigned value;
    munit_assert_int(sscanf(text + 2 * length, "%2x", &value), ==, 1);
    storage[length] = (uint8_t)value;
  }
  return (TC_bytes){storage, length};
}

static TC_X509_path_options path_options(const TC_X509_signature_provider* signatures,
                                         uint8_t* purpose, uint8_t policy[][OID_CAPACITY],
                                         TC_bytes* policies)
{
  TC_X509_path_options options;
  memset(&options, 0, sizeof options);
  options.at = (TC_X509_time){2024, 1, 1, 0, 0, 0};
  const char* configured = getenv("TC_X509_AT");
  if (configured) {
    unsigned year, month, day, hour, minute, second;
    int consumed = 0, order;
    munit_assert_int(sscanf(configured, "%4u%2u%2u%2u%2u%2u%n", &year, &month, &day, &hour, &minute,
                            &second, &consumed),
                     ==, 6);
    munit_assert_int(consumed, ==, 14);
    munit_assert_char(configured[consumed], ==, '\0');
    options.at = (TC_X509_time){year,          (uint8_t)month,  (uint8_t)day,
                                (uint8_t)hour, (uint8_t)minute, (uint8_t)second};
    munit_assert_int(TC_X509_time_compare(&options.at, &options.at, &order), ==, TC_TLV_OK);
  }
  options.parsing = (TC_TLV_limits){65536, 65536, 4096, 32};
  options.max_certificates = MAX_PATH_CERTIFICATES;
  /* Optional path length bound, counting the target and each intermediate. */
  const char* maximum = getenv("TC_X509_MAX_CERTIFICATES");
  if (maximum) {
    options.max_certificates = strtoul(maximum, NULL, 10);
    munit_assert_size(options.max_certificates, >, 0);
    munit_assert_size(options.max_certificates, <=, MAX_PATH_CERTIFICATES);
  }
  /* Optional extendedKeyUsage purpose as hexadecimal OID contents. */
  options.purpose = hex_variable("TC_X509_PURPOSE", purpose, OID_CAPACITY);
  /* User-initial-policy-set as consecutive hexadecimal OID contents. */
  munit_assert_true(
      input_count("TC_X509_POLICY", MAX_INITIAL_POLICIES, &options.initial_policy_count));
  for (size_t i = 0; i < options.initial_policy_count; ++i) {
    char name[32];
    snprintf(name, sizeof name, "TC_X509_POLICY_%u", (unsigned)i);
    policies[i] = hex_variable(name, policy[i], OID_CAPACITY);
    munit_assert_size(policies[i].length, >, 0);
  }
  if (options.initial_policy_count)
    options.initial_policies = policies;
  /* Optional required TC_KEY_USAGE_* bits in decimal. */
  const char* key_usage = getenv("TC_X509_KEY_USAGE");
  if (key_usage)
    options.key_usage = (uint16_t)strtoul(key_usage, NULL, 10);
  /* Optional TC_X509_PATH_* flags in decimal. */
  const char* flags = getenv("TC_X509_FLAGS");
  if (flags)
    options.flags = (unsigned)strtoul(flags, NULL, 10);
  options.max_input = 512 * 1024;
  options.max_work = WORK_BUDGET;
  options.signatures = *signatures;
  return options;
}

static void assert_crl_issuer(TC_bytes target, const TC_X509_crl_index* index,
                              const TC_TLV_limits* limits, const TC_X509_workspace* parser,
                              const char* expected)
{
  const int missing = strcmp(expected, "missing") == 0;
  const size_t expected_index = missing ? 0 : (size_t)strtoul(expected, NULL, 10);
  size_t work = WORK_BUDGET;
  const tc_pki_tree_workspace tree = {parser->frames.data, parser->frames.capacity, &work};
  tc_x509_crl_certificate_fields fields = {.limits = limits, .tree = &tree};
  TC_X509_certificate certificate;
  TC_TLV_reader points;
  TC_TLV_result result;
  tc_pki_distribution_point point;
  int named = 0, matched = 0;
  munit_assert_int(TC_X509_read(target, limits, parser, &certificate), ==, TC_TLV_OK);
  munit_assert_int(tc_x509_crl_points_init(&fields, &certificate, parser->extension_oids,
                                           parser->extension_capacity, &points),
                   ==, TC_TLV_OK);
  munit_assert_size(fields.points.length, >, 0);
  if (!missing)
    munit_assert_size(expected_index, <, index->count);
  while ((result = tc_pki_distribution_point_next(&points, &tree, &point)) == TC_TLV_OK) {
    if (!point.issuer.length)
      continue;
    TC_bytes issuer;
    munit_assert_int(tc_pki_distribution_issuer_name(point.issuer, limits, &tree, &issuer), ==,
                     TC_TLV_OK);
    named = 1;
    for (size_t i = 0; i < index->count; ++i) {
      if (!tc_pki_equal(issuer, index->records[i].crl.issuer))
        continue;
      munit_assert_false(missing);
      if (i == expected_index)
        matched = 1;
    }
  }
  munit_assert_int(result, ==, TC_TLV_END);
  munit_assert_true(named);
  if (missing)
    return;
  munit_assert_true(matched);
  const TC_X509_crl_extensions* extensions = &index->records[expected_index].extensions;
  const int indirect =
      (extensions->present & TC_X509_CRL_EXT_DISTRIBUTION) && extensions->distribution.indirect;
  munit_assert_int(indirect, ==, getenv("TC_X509_EXPECT_DIRECT_CRL") == NULL);
}

TC_TEST(corpus_case)
{
  const char* target_path = getenv("TC_X509_TARGET");
  const char* expected_path = getenv("TC_X509_EXPECT_PATH");
  TC_bytes target;
  TC_bytes anchor_bytes[MAX_ANCHORS], crls[MAX_CRLS];
  corpus_source records = {0}, revocation_records = {0};
  TC_X509_store_source source = {&records, 0, 0, read_candidate, read_anchor};
  TC_X509_store_source revocation_source = {&revocation_records, 0, 0, read_candidate, read_anchor};
  TC_TLV_frame parse_frames[32], path_frames[32];
  TC_bytes parse_oids[32], path_oids[32];
  TC_X509_workspace parser = {{parse_frames, 32}, parse_oids, 32};
  uint32_t left[256], right[256];
  uint8_t matched[32], states[MAX_CRLS];
  TC_X509_policy_node nodes[64];
  TC_X509_policy_edge edges[128];
  TC_X509_policy_expected expected[64];
  TC_X509_policy_mapping mappings[32];
  TC_bytes policies[64], path[MAX_PATH_CERTIFICATES], held[MAX_PATH_CERTIFICATES];
  TC_X509_search_frame search_frames[MAX_PATH_CERTIFICATES];
  TC_X509_certificate certificate_cache[MAX_PATH_CERTIFICATES];
  TC_X509_extension_summary summaries[MAX_PATH_CERTIFICATES];
  TC_X509_path_workspace validation =
      TC_X509_PATH_WORKSPACE_INIT(path_frames, path_oids, left, right, matched, nodes, edges,
                                  expected, mappings, policies, certificate_cache, summaries);
  TC_X509_search_workspace search = {path, search_frames, MAX_PATH_CERTIFICATES};
  TC_X509_revocation_node dependencies[MAX_PATH_CERTIFICATES];
  TC_X509_revocation_scope scopes[MAX_CRLS];
  TC_bytes signer_path[MAX_PATH_CERTIFICATES], signer_policies[64];
  TC_X509_crl_record crl_records[MAX_CRLS];
  TC_X509_crl_index crl_index;
  TC_ECDSA_workspace ec;
  TC_RSA_word rsa_words[TC_RSA_VERIFY_WORKSPACE_WORDS(4096)];
  TC_RSA_workspace rsa = {rsa_words, sizeof rsa_words / sizeof *rsa_words};
  TC_X509_native_workspace native = {&ec, &rsa, TC_X509_NATIVE_DEFAULT_SIGNATURE_WORK};
  TC_X509_signature_provider signatures = TC_X509_native_provider(&native);
  uint8_t purpose[OID_CAPACITY], policy[MAX_INITIAL_POLICIES][OID_CAPACITY];
  TC_bytes initial_policies[MAX_INITIAL_POLICIES];
  TC_X509_path_options options = path_options(&signatures, purpose, policy, initial_policies);
  TC_X509_search_report result = {0};
  size_t crl_count, anchor_count, work;

  munit_assert_not_null(target_path);
  munit_assert_not_null(expected_path);
  if (!input_count("TC_X509_CANDIDATE", MAX_CANDIDATES, &records.candidate_count) ||
      !input_count("TC_X509_ANCHOR", MAX_ANCHORS, &anchor_count) ||
      !input_count("TC_X509_CRL", MAX_CRLS, &crl_count))
    return MUNIT_FAIL;
  munit_assert_size(anchor_count, >, 0);
  target = load_file(target_path);
  load_numbered("TC_X509_CANDIDATE", records.candidates, records.candidate_count);
  load_numbered("TC_X509_ANCHOR", anchor_bytes, anchor_count);
  load_numbered("TC_X509_CRL", crls, crl_count);
  TC_X509_path_status path_status = read_anchors(anchor_bytes, anchor_count, &options.parsing,
                                                 &parser, records.anchors, &records.anchor_count);
  source.anchor_count = records.anchor_count;
  source.candidate_count = records.candidate_count;
  if (path_status == TC_X509_PATH_VALID)
    path_status = TC_X509_path_build(target, &source, &options, &validation, &search, &result);
  if (strcmp(expected_path, "valid") == 0) {
    munit_assert_int(path_status, ==, TC_X509_PATH_VALID);
  } else if (strcmp(expected_path, "limit") == 0) {
    munit_assert_int(path_status, ==, TC_X509_PATH_LIMIT);
  } else if (strcmp(expected_path, "unsupported") == 0) {
    munit_assert_int(path_status, ==, TC_X509_PATH_UNSUPPORTED);
  } else {
    munit_assert_string_equal(expected_path, "invalid");
    munit_assert_int(path_status, ==, TC_X509_PATH_INVALID);
  }
  if (path_status == TC_X509_PATH_VALID)
    munit_assert_size(records.anchor_calls, >, 0);
  munit_assert_size(records.candidate_calls, <=, WORK_BUDGET);
  munit_assert_size(records.anchor_calls, <=, WORK_BUDGET);

  /* Validation needs one extension summary per path certificate. */
  if (path_status == TC_X509_PATH_VALID) {
    TC_X509_path_workspace short_cache = validation;
    TC_X509_search_report limited;
    short_cache.summary_capacity = result.count - 1;
    munit_assert_int(TC_X509_path_build(target, &source, &options, &short_cache, &search, &limited),
                     ==, TC_X509_PATH_LIMIT);
    short_cache.summaries = NULL;
    short_cache.summary_capacity = 0;
    munit_assert_int(TC_X509_path_build(target, &source, &options, &short_cache, &search, &limited),
                     ==, TC_X509_PATH_LIMIT);
  }

  if (path_status == TC_X509_PATH_VALID && getenv("TC_X509_EXPECT_REVOCATION")) {
    const char* expected_revocation = getenv("TC_X509_EXPECT_REVOCATION");
    munit_assert_size(result.count, <=, MAX_PATH_CERTIFICATES);
    /* CRL signer discovery needs encoded certificates so it can enforce the
     * signer's certificate constraints. Trust anchors carry only name/key trust. */
    for (size_t i = 0; i < records.candidate_count; ++i)
      revocation_records.candidates[revocation_records.candidate_count++] = records.candidates[i];
    for (size_t i = 0; i < anchor_count; ++i)
      revocation_records.candidates[revocation_records.candidate_count++] = anchor_bytes[i];
    for (size_t i = 0; i < records.anchor_count; ++i)
      revocation_records.anchors[i] = records.anchors[i];
    revocation_records.anchor_count = revocation_source.anchor_count = records.anchor_count;
    revocation_source.candidate_count = revocation_records.candidate_count;
    memcpy(held, result.path, result.count * sizeof *held);
    work = WORK_BUDGET;
    TC_TLV_result index_status = TC_X509_crl_index_init(crls, crl_count, &options.parsing, &parser,
                                                        &work, crl_records, MAX_CRLS, &crl_index);
    if (strcmp(expected_revocation, "crl_invalid") == 0) {
      munit_assert_int(index_status, ==, TC_TLV_INVALID);
      free((void*)target.data);
      free_bytes(records.candidates, records.candidate_count);
      free_bytes(anchor_bytes, anchor_count);
      free_bytes(crls, crl_count);
      return MUNIT_OK;
    }
    munit_assert_int(index_status, ==, TC_TLV_OK);
    const char* expected_issuer = getenv("TC_X509_EXPECT_CRL_ISSUER");
    if (expected_issuer)
      assert_crl_issuer(target, &crl_index, &options.parsing, &parser, expected_issuer);
    const char* delta = getenv("TC_X509_DELTA");
    TC_X509_revocation_options revocation = {&crl_index,
                                             &revocation_source,
                                             &options,
                                             result.anchor_index,
                                             512 * 1024,
                                             delta ? TC_X509_CRL_DELTA_IF_AVAILABLE
                                                   : TC_X509_CRL_COMPLETE_ONLY,
                                             TC_X509_CRL_ORDER_NUMBER,
                                             {options.at, options.clock_skew_seconds, 0},
                                             {NULL, 0, 0, 0}};
    TC_X509_revocation_workspace workspace = {
        &validation,           &search, states,   sizeof states, dependencies,
        MAX_PATH_CERTIFICATES, scopes,  MAX_CRLS, signer_path,   MAX_PATH_CERTIFICATES,
        signer_policies,       64};
    TC_X509_revocation_report evidence, saved_evidence;
    TC_TLV_result expected_checked;
    if (strcmp(expected_revocation, "unsupported") == 0)
      expected_checked = TC_TLV_UNSUPPORTED;
    else if (strcmp(expected_revocation, "invalid") == 0)
      expected_checked = TC_TLV_INVALID;
    else {
      munit_assert_true(strcmp(expected_revocation, "revoked") == 0 ||
                        strcmp(expected_revocation, "unrevoked") == 0);
      expected_checked = TC_TLV_OK;
    }
    memset(states, 0, sizeof states);
    memset(dependencies, 0, sizeof dependencies);
    memset(&saved_evidence, 0xa5, sizeof saved_evidence);
    evidence = saved_evidence;
    work = WORK_BUDGET;
    TC_TLV_result checked = TC_X509_path_check_revocation(held, result.count, &revocation,
                                                          &workspace, &work, &evidence);
    munit_assert_int(checked, ==, expected_checked);
    if (checked == TC_TLV_OK) {
      munit_assert_int(evidence.status, ==,
                       strcmp(expected_revocation, "revoked") == 0 ? TC_X509_REVOCATION_REVOKED
                                                                   : TC_X509_REVOCATION_GOOD);
    } else
      munit_assert_memory_equal(sizeof evidence, &evidence, &saved_evidence);
    const size_t required = WORK_BUDGET - work;
    munit_assert_size(required, >, 0);
    memset(states, 0, sizeof states);
    memset(dependencies, 0, sizeof dependencies);
    evidence = saved_evidence;
    work = required;
    munit_assert_int(TC_X509_path_check_revocation(held, result.count, &revocation, &workspace,
                                                   &work, &evidence),
                     ==, expected_checked);
    munit_assert_size(work, ==, 0);
    if (expected_checked != TC_TLV_OK)
      munit_assert_memory_equal(sizeof evidence, &evidence, &saved_evidence);
    memset(states, 0, sizeof states);
    memset(dependencies, 0, sizeof dependencies);
    evidence = saved_evidence;
    work = required - 1;
    munit_assert_int(TC_X509_path_check_revocation(held, result.count, &revocation, &workspace,
                                                   &work, &evidence),
                     ==, TC_TLV_LIMIT);
    munit_assert_memory_equal(sizeof evidence, &evidence, &saved_evidence);
    munit_assert_size(revocation_records.candidate_calls, <=, WORK_BUDGET);
    munit_assert_size(revocation_records.anchor_calls, <=, WORK_BUDGET);
  }
  free((void*)target.data);
  free_bytes(records.candidates, records.candidate_count);
  free_bytes(anchor_bytes, anchor_count);
  free_bytes(crls, crl_count);
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {{"/case", corpus_case, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  MunitSuite suite = {"/x509/path-corpus", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
