/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/piv_card_check.h>
#include "../credential/validation_fixture.h"
#include "binary_stdio.h"
#include "test_util.h"

static validation_fixture trust;
static uint8_t pool[TC_PIV_INVENTORY_POOL_BYTES];
static uint8_t certificates[16384], lds[4096], issuer[FIXTURE_FILE_BYTES], crl[FIXTURE_FILE_BYTES];
static uint8_t signer_bytes[FIXTURE_FILE_BYTES], root_bytes[FIXTURE_FILE_BYTES],
    root_crl[FIXTURE_FILE_BYTES];
static TC_PIV_card_check_workspace workspace;
static TC_PIV_card_report report;

static unsigned number(void)
{
  int high = getchar(), low = getchar();
  munit_assert_int(high, >=, 0);
  munit_assert_int(low, >=, 0);
  return (unsigned)high * 256u + (unsigned)low;
}

static TC_bytes read_span(uint8_t* buffer, size_t capacity)
{
  size_t n = number();
  munit_assert_size(n, <=, capacity);
  munit_assert_size(fread(buffer, 1, n, stdin), ==, n);
  return (TC_bytes){buffer, n};
}

/* Encode only the exact combinations used by this corpus. A new reason,
 * including exhaustion of the work budget, must surface as a test failure. */
static const char* outcome(TC_PIV_check_kind kind, uint16_t container)
{
  const TC_PIV_check_requirement requirement = {.kind = (uint8_t)kind, .container = container};
  const TC_PIV_check* row = TC_PIV_card_report_find(&report, &requirement);
  munit_assert_not_null(row);
  munit_assert_int(TC_PIV_card_report_accepts(&report, &requirement, 1), ==,
                   row->outcome == TC_PIV_CHECK_PASSED);
  if (row->outcome == TC_PIV_CHECK_PASSED) {
    munit_assert_int(row->status, ==, TC_CREDENTIAL_VALID);
    munit_assert_int(row->reason, ==, TC_PIV_REASON_NONE);
    return "pass";
  }
  if (row->outcome == TC_PIV_CHECK_FAILED) {
    munit_assert_int(row->reason, ==, TC_PIV_REASON_NONE);
    if (row->status == TC_CREDENTIAL_REVOKED)
      return "revoked";
    munit_assert_int(row->status, ==, TC_CREDENTIAL_INVALID);
    return "invalid";
  }
  munit_assert_int(row->outcome, ==, TC_PIV_CHECK_NOT_CHECKABLE);
  if (row->reason == TC_PIV_REASON_UNSUPPORTED) {
    munit_assert_int(row->status, ==, TC_CREDENTIAL_UNSUPPORTED);
    return "unsupported";
  }
  munit_assert_int(row->status, ==, TC_CREDENTIAL_UNAVAILABLE);
  if (row->reason == TC_PIV_REASON_DEPENDENCY)
    return "dependency";
  if (row->reason == TC_PIV_REASON_EMPTY)
    return "empty";
  munit_assert_int(row->reason, ==, TC_PIV_REASON_NOT_REQUESTED);
  return "skipped";
}

static void check_report(const TC_PIV_inventory* inventory)
{
  const uint16_t slots[] = {0x0101, 0x0100, 0x0102, 0x0500};
  const uint16_t mandatory[] = {0xdb00, 0x3000, 0x0101, 0x6010, 0x9000, 0x6030, 0x0500};
  for (size_t i = 0; i < sizeof mandatory / sizeof *mandatory; ++i) {
    const TC_PIV_object* object = TC_PIV_inventory_find(inventory, mandatory[i]);
    munit_assert_not_null(object);
    munit_assert_string_equal(outcome(TC_PIV_CHECK_MANDATORY_OBJECT, mandatory[i]),
                              object->state == TC_PIV_OBJECT_SKIPPED ? "skipped" : "pass");
  }
  puts("");
  for (size_t i = 0; i < sizeof slots / sizeof *slots; ++i) {
    printf("slot %04x %s %s\n", (unsigned)slots[i],
           outcome(TC_PIV_CHECK_CERTIFICATE_PATH, slots[i]),
           outcome(TC_PIV_CHECK_REVOCATION, slots[i]));
  }
  printf("identifiers %s\n", outcome(TC_PIV_CHECK_CERTIFICATE_IDENTIFIERS, 0x0500));
  printf("chuid %s\n", outcome(TC_PIV_CHECK_CHUID, 0x3000));
  printf("discovery %s\n", outcome(TC_PIV_CHECK_DISCOVERY_CONSISTENCY, 0x6050));
  const char* dependent = report.has_chuid ? "pass" : "dependency";
  munit_assert_string_equal(outcome(TC_PIV_CHECK_REVOCATION, 0x3000), dependent);
  munit_assert_string_equal(outcome(TC_PIV_CHECK_CERTIFICATE_IDENTIFIERS, 0x0101), dependent);
}

/* The companion certificate can be validated even when the card identifiers
 * block the signed CHUID check. This tests the certificate policy in isolation. */
static void check_signer(TC_bytes signer, TC_PIV_card_profile profile,
                         const TC_validation_context* context)
{
  TC_X509_validation_report result;
  size_t work = FIXTURE_WORK;
  const TC_credential_status status =
      TC_PIV_content_signer_validate(signer, profile, context, &work, &result);
  if (status == TC_CREDENTIAL_VALID) {
    munit_assert_true(result.revocation_checked);
    puts("signer pass");
  } else if (status == TC_CREDENTIAL_UNSUPPORTED) {
    puts("signer unsupported");
  } else {
    munit_assert_int(status, ==, TC_CREDENTIAL_INVALID);
    puts("signer invalid");
  }
}

static uint32_t read_compatibility(void)
{
  const unsigned by_time = number();
  munit_assert_uint(by_time, <=, 1);
  const unsigned allow_absent = number();
  munit_assert_uint(allow_absent, <=, 1);
  uint32_t compatibility = TC_COMPAT_STRICT;
  if (by_time)
    compatibility |= TC_COMPAT_CRL_THIS_UPDATE;
  if (allow_absent)
    compatibility |= TC_COMPAT_CMS_ABSENT_RSA_PARAMETERS;
  return compatibility;
}

static void read_trust(void)
{
  TC_bytes candidates[2], lists[2];
  candidates[0] = read_span(issuer, sizeof issuer);
  lists[0] = read_span(crl, sizeof crl);
  const unsigned rooted = number();
  munit_assert_uint(rooted, <=, 1);
  if (rooted) {
    candidates[1] = read_span(root_bytes, sizeof root_bytes);
    lists[1] = read_span(root_crl, sizeof root_crl);
  }
  validation_fixture_init(&trust, candidates[rooted], candidates, 1 + rooted, lists, 1 + rooted,
                          (TC_X509_time){2020, 5, 1, 0, 0, 0}, TC_VALIDATION_REVOCATION_REQUIRED);
}

/* Each golden certificate asserts exactly one policy. Check its signed OID
 * separately from the issuer-domain policy requested by the caller. */
static void check_leaf_policy(const TC_X509_certificate* certificate, TC_bytes expected)
{
  static const uint8_t certificate_policies[] = {0x55, 0x1d, 0x20};
  TC_TLV_reader reader;
  TC_X509_extension extension;
  TC_TLV_result status;
  unsigned found = 0;
  munit_assert_int(TC_X509_extensions_init(&reader, certificate->extensions, &trust.limits), ==,
                   TC_TLV_OK);
  while ((status = TC_X509_extension_next(&reader, &extension)) == TC_TLV_OK) {
    if (extension.oid.length != sizeof certificate_policies ||
        memcmp(extension.oid.data, certificate_policies, sizeof certificate_policies))
      continue;
    TC_X509_policy_reader policies;
    TC_X509_policy policy;
    TC_bytes seen[1];
    munit_assert_int(TC_X509_policies_init(&policies, extension.value, &trust.limits, seen, 1), ==,
                     TC_TLV_OK);
    munit_assert_int(TC_X509_policy_next(&policies, &policy), ==, TC_TLV_OK);
    munit_assert_size(policy.oid.length, ==, expected.length);
    munit_assert_memory_equal(expected.length, policy.oid.data, expected.data);
    munit_assert_int(TC_X509_policy_next(&policies, &policy), ==, TC_TLV_END);
    ++found;
  }
  munit_assert_int(status, ==, TC_TLV_END);
  munit_assert_uint(found, ==, 1);
}

/* Check explicit policies on the entire signed path. A CRL signer's path
 * has its own constraints independent of the requested card role. */
static void check_policy(uint32_t compatibility)
{
  uint8_t oid[32], leaf_oid[32];
  const TC_bytes target = read_span(signer_bytes, sizeof signer_bytes);
  const TC_bytes initial = read_span(oid, sizeof oid);
  const TC_bytes leaf = read_span(leaf_oid, sizeof leaf_oid);
  const unsigned inhibit = number();
  const unsigned valid = number();
  munit_assert_uint(inhibit, <=, 1);
  munit_assert_uint(valid, <=, 1);

  TC_validation_options options = trust.options;
  options.certificate.initial_policies = &initial;
  options.certificate.initial_policy_count = 1;
  options.certificate.flags = TC_X509_PATH_REQUIRE_EXPLICIT_POLICY;
  if (inhibit)
    options.certificate.flags |= TC_X509_PATH_INHIBIT_MAPPING;
  munit_assert_int(TC_validation_options_set_compatibility(&options, compatibility), ==,
                   TC_RESULT_OK);
  TC_validation_context context = trust.context;
  context.options = &options;
  TC_X509_validation_report result;
  size_t work = FIXTURE_WORK;
  const TC_credential_status status = TC_X509_validate(target, &context, &work, &result);
  munit_assert_int(status, ==, valid ? TC_CREDENTIAL_VALID : TC_CREDENTIAL_INVALID);
  if (valid) {
    munit_assert_true(result.revocation_checked);
    check_leaf_policy(&result.certificate, leaf);
  }
}

TC_TEST(policy)
{
  const uint32_t compatibility = read_compatibility();
  read_trust();
  const unsigned count = number();
  munit_assert_uint(count, >, 0);
  for (unsigned i = 0; i < count; ++i)
    check_policy(compatibility);
  munit_assert_int(getchar(), ==, EOF);
  return MUNIT_OK;
}

TC_TEST(icam)
{
  /* A missing retained object provides no card status or proof of absence. */
  TC_PIV_object objects[TC_PIV_CATALOG_PIV_OBJECTS];
  TC_PIV_inventory inventory = {0};
  inventory.objects = objects;
  inventory.pool = pool;
  inventory.capacity = TC_PIV_CATALOG_PIV_OBJECTS;
  inventory.link.application = TC_PIV_APPLICATION_PIV;
  inventory.link.interface = TC_PIV_CONTACT;
  const uint32_t compatibility = read_compatibility();
  inventory.link.profile = number() ? TC_PIVI_CARD : TC_PIV_CARD;
  inventory.count = TC_PIV_catalog_count(inventory.link.application, inventory.link.profile);
  munit_assert_size(inventory.count, ==, inventory.capacity);
  read_trust();
  const TC_bytes signer = read_span(signer_bytes, sizeof signer_bytes);
  for (size_t i = 0; i < inventory.count; ++i) {
    objects[i] = (TC_PIV_object){
        .info = TC_PIV_catalog_at(inventory.link.application, inventory.link.profile, i),
        .state = TC_PIV_OBJECT_SKIPPED};
  }
  unsigned container;
  while ((container = number()) != 0) {
    size_t i = 0;
    while (i < inventory.count && objects[i].info->container != container)
      ++i;
    munit_assert_size(i, <, inventory.count);
    TC_PIV_object* object = &objects[i];
    munit_assert_int(object->state, ==, TC_PIV_OBJECT_SKIPPED);
    size_t header = number();
    object->encoded = read_span(pool + inventory.pool_used, sizeof pool - inventory.pool_used);
    inventory.pool_used += object->encoded.length;
    munit_assert_size(header, <=, object->encoded.length);
    object->value = (TC_bytes){object->encoded.data + header, object->encoded.length - header};
    object->state = object->value.length ? TC_PIV_OBJECT_PRESENT : TC_PIV_OBJECT_EMPTY;
    object->status = 0x9000;
  }
  munit_assert_int(getchar(), ==, EOF);
  TC_validation_options options = trust.options;
  TC_validation_context context = trust.context;
  munit_assert_int(TC_validation_options_set_compatibility(&options, compatibility), ==,
                   TC_RESULT_OK);
  context.options = &options;
  const TC_PIV_card_check_request request = {.inventory = &inventory,
                                             .profile = inventory.link.profile,
                                             .card = &context,
                                             .content = &context,
                                             .piv_card_chuid = TC_CHUID_PROFILE_PIV_SP800_73_4};
  workspace.certificates = (TC_buffer){certificates, sizeof certificates};
  workspace.lds_content = (TC_buffer){lds, sizeof lds};
  size_t work = 400000000;
  munit_assert_int(TC_PIV_card_check(&request, &workspace, &work, &report), ==, TC_PIV_OK);
  check_report(&inventory);
  check_signer(signer, inventory.link.profile, &context);
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  static MunitTest tests[] = {{"/icam", icam, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                              {"/policy", policy, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                              {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  static const MunitSuite suite = {"/piv", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  if (!tc_test_binary_stdio())
    return 2;
  return munit_suite_main(&suite, NULL, argc, argv);
}
