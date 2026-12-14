/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ffi.h>
#include <tiny_crypto/config.h>
#include <tiny_crypto/validation.h>
#include "test_util.h"
#include <stdlib.h>
#include <string.h>

TC_TEST(boundaries)
{
  const uint8_t empty_sequence[] = {0x30, 0};
  const TC_FFI_bytes input = {empty_sequence, sizeof empty_sequence};
  const TC_FFI_limits bounds = {4096, 4096, 512, 16};
  size_t remaining = 0;
#if TC_ENABLE_X509_PUBLIC_KEY && TC_X509_PUBLIC_KEY_TYPES
  size_t key_fields[15] = {73};
  munit_assert_int(TC_FFI_x509_subject_public_key(input, key_fields, 14), ==, TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_x509_subject_public_key(input, key_fields, 15), ==, TC_FFI_INVALID);
  munit_assert_size(key_fields[0], ==, 73);
#if TC_DER_OPERATIONS & TC_DER_OP_ALGORITHM_IDENTIFIER
#if TC_X509_NATIVE_SELECTED(MESSAGE) && TC_X509_SIG_SELECTED(MESSAGE)
  const TC_FFI_bytes overlap_part = {(const uint8_t*)&remaining, sizeof remaining};
  munit_assert_int(TC_FFI_x509_verify_message(&overlap_part, 1, input, input, input, &remaining),
                   ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_x509_verify_message(NULL, 1, input, input, input, &remaining), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_x509_verify_message(&input, SIZE_MAX, input, input, input, &remaining),
                   ==, TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_x509_verify_message(&input, 1, input, input, input, &remaining), ==,
                   TC_FFI_LIMIT);
#endif
#if TC_X509_NATIVE_SELECTED(DIGEST) && TC_X509_SIG_SELECTED(DIGEST)
  const TC_FFI_bytes overlap_digest = {(const uint8_t*)&remaining, sizeof remaining};
  munit_assert_int(TC_FFI_x509_verify_digest(overlap_digest, input, input, input, &remaining), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_x509_verify_digest(input, input, input, input, NULL), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_x509_verify_digest(input, input, input, input, &remaining), ==,
                   TC_FFI_LIMIT);
#endif
#endif
#endif
#if TC_X509_NATIVE_SELECTED(MESSAGE) && TC_X509_SIG_SELECTED(CERTIFICATE) &&                       \
    TC_X509_EXPOSE_CERTIFICATE_READ
  munit_assert_int(TC_FFI_x509_verify_signature(input, input, bounds, NULL), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_x509_verify_signature(input, input, bounds, &remaining), ==,
                   TC_FFI_LIMIT);
  remaining = 128;
  munit_assert_int(TC_FFI_x509_verify_signature(input, input, bounds, &remaining), ==,
                   TC_FFI_INVALID);
  munit_assert_size(remaining, <, 128);
#else
  munit_assert_int(TC_FFI_x509_verify_signature(input, input, bounds, &remaining), ==,
                   TC_FFI_UNSUPPORTED);
#endif
  munit_assert_uint(TC_FFI_COMPAT_STRICT, ==, TC_COMPAT_STRICT);
  munit_assert_uint(TC_FFI_COMPAT_CRL_THIS_UPDATE, ==, TC_COMPAT_CRL_THIS_UPDATE);
  munit_assert_uint(TC_FFI_COMPAT_CMS_BER_ENVELOPE, ==, TC_COMPAT_CMS_BER_ENVELOPE);
  munit_assert_uint(TC_FFI_COMPAT_CMS_BER_ATTRIBUTES, ==, TC_COMPAT_CMS_BER_ATTRIBUTES);
  munit_assert_uint(TC_FFI_COMPAT_CMS_ABSENT_RSA_PARAMETERS, ==,
                    TC_COMPAT_CMS_ABSENT_RSA_PARAMETERS);
#if !TC_PIV_NEEDS_CARD_CERTIFICATE_VALIDATION
  munit_assert_int(
      TC_FFI_piv_card_certificate_validate((TC_FFI_bytes){0}, NULL, NULL, 0, NULL, 0, NULL, NULL),
      ==, TC_FFI_UNSUPPORTED);
#endif
#if !TC_X509_NATIVE_SELECTED(MESSAGE)
  munit_assert_size(TC_FFI_validation_size(), ==, 0);
  munit_assert_size(TC_FFI_validation_alignment(), ==, 0);
  munit_assert_int(TC_FFI_x509_validate((TC_FFI_bytes){0}, NULL, 0, NULL, NULL), ==,
                   TC_FFI_UNSUPPORTED);
  return MUNIT_OK;
#elif !TC_X509_NATIVE_SELECTED(DIGEST)
  munit_assert_size(TC_FFI_validation_size(), >, 0);
  munit_assert_int(TC_FFI_cms_validate((TC_FFI_bytes){0}, NULL, NULL, 0, NULL, NULL), ==,
                   TC_FFI_UNSUPPORTED);
  return MUNIT_OK;
#else
  const size_t size = TC_FFI_validation_size();
  const size_t alignment = TC_FFI_validation_alignment();
  munit_assert_size(size, >, 0);
  munit_assert_size(alignment, >, 1);
  munit_assert_size(alignment % TC_validation_workspace_alignment(), ==, 0);
  uint8_t* scratch = malloc(size + 1);
  munit_assert_not_null(scratch);
  memset(scratch, 0xa5, size + 1);
  TC_FFI_workspace workspace = {scratch, size - 1};
  const uint8_t der[] = {0x30, 0};
  const TC_FFI_bytes encoded = {der, sizeof der};
  TC_FFI_trust trust = {.anchors = &encoded, .anchor_count = 1, .year = 2026, .month = 1, .day = 1};
  TC_FFI_validation_report report;
  memset(&report, 0xa5, sizeof report);
  munit_assert_int(TC_FFI_x509_validate(encoded, &trust, 100, &workspace, &report), ==,
                   TC_FFI_LIMIT);
  workspace = (TC_FFI_workspace){scratch + 1, size};
  munit_assert_int(TC_FFI_x509_validate(encoded, &trust, 100, &workspace, &report), ==,
                   TC_FFI_ARGUMENT);
  workspace.data = scratch;
  trust.revocation = 2;
  munit_assert_int(TC_FFI_x509_validate(encoded, &trust, 100, &workspace, &report), ==,
                   TC_FFI_ARGUMENT);
  trust.revocation = 0;
  trust.key_usage = 0x200;
  munit_assert_int(TC_FFI_x509_validate(encoded, &trust, 100, &workspace, &report), ==,
                   TC_FFI_ARGUMENT);
  trust.key_usage = 0;
  trust.crl_count = SIZE_MAX;
  munit_assert_int(TC_FFI_x509_validate(encoded, &trust, 100, &workspace, &report), ==,
                   TC_FFI_LIMIT);
  trust.crl_count = 1;
  munit_assert_int(TC_FFI_x509_validate(encoded, &trust, 100, &workspace, &report), ==,
                   TC_FFI_ARGUMENT);
  const TC_FFI_bytes overlap = {scratch, 1};
  trust.crls = &overlap;
  munit_assert_int(TC_FFI_x509_validate(encoded, &trust, 100, &workspace, &report), ==,
                   TC_FFI_ARGUMENT);
  trust.crl_count = 0;
  munit_assert_int(
      TC_FFI_x509_validate(encoded, &trust, 100, &workspace, (TC_FFI_validation_report*)scratch),
      ==, TC_FFI_ARGUMENT);
  TC_FFI_cms_request cms = {.expected_type = encoded, .detached = &overlap, .detached_count = 1};
  munit_assert_int(TC_FFI_cms_validate(encoded, &cms, &trust, 100, &workspace, &report), ==,
                   TC_FFI_ARGUMENT);
  cms.detached_count = 0;
  trust.compatibility = TC_FFI_COMPAT_CMS_BER_ENVELOPE;
  munit_assert_int(TC_FFI_x509_validate(encoded, &trust, 100, &workspace, &report), ==,
                   TC_FFI_ARGUMENT);
  trust.compatibility = UINT32_MAX;
  munit_assert_int(TC_FFI_cms_validate(encoded, &cms, &trust, 100, &workspace, &report), ==,
                   TC_FFI_ARGUMENT);
  trust.compatibility = TC_FFI_COMPAT_STRICT;
  cms.attribute_oids = UINT32_MAX;
  munit_assert_int(TC_FFI_cms_validate(encoded, &cms, &trust, 100, &workspace, &report), ==,
                   TC_FFI_ARGUMENT);
#if TC_PIV_NEEDS_CARD_CERTIFICATE_VALIDATION
  TC_FFI_card_certificate_request card = {.profile = TC_FFI_CARD_PIV,
                                          .key_reference = TC_FFI_CARD_KEY_CARD_AUTHENTICATION};
  size_t row[8];
  memset(row, 0xa5, sizeof row);
  munit_assert_int(TC_FFI_piv_card_certificate_validate(encoded, &card, row, 7, &trust, 100,
                                                        &workspace, &report),
                   ==, TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_piv_card_certificate_validate(encoded, &card, (size_t*)scratch, 8, &trust,
                                                        100, &workspace, &report),
                   ==, TC_FFI_ARGUMENT);
  card.key_reference += 256;
  munit_assert_int(TC_FFI_piv_card_certificate_validate(encoded, &card, row, 8, &trust, 100,
                                                        &workspace, &report),
                   ==, TC_FFI_ARGUMENT);
  card.key_reference = TC_FFI_CARD_KEY_PIV_AUTHENTICATION;
  card.card_guid = (TC_FFI_bytes){(const uint8_t*)row, 16};
  munit_assert_int(TC_FFI_piv_card_certificate_validate(encoded, &card, row, 8, &trust, 100,
                                                        &workspace, &report),
                   ==, TC_FFI_ARGUMENT);
  /* Caller errors take precedence over a depleted trust budget. */
  const uint8_t guid[16] = {0};
  const TC_FFI_card_certificate_request invalid[] = {
      {.profile = TC_FFI_CARD_PIV,
       .key_reference = TC_FFI_CARD_KEY_PIV_AUTHENTICATION,
       .card_guid = {guid, sizeof guid - 1}},
#if TC_PIV_NEEDS_TWIC_IDENTIFIERS
      {.profile = TC_FFI_CARD_PIV,
       .key_reference = TC_FFI_CARD_KEY_CARD_AUTHENTICATION,
       .twic_reader_policy = 1},
      {.profile = TC_FFI_CARD_TWIC_NEXGEN,
       .key_reference = TC_FFI_CARD_KEY_PIV_AUTHENTICATION,
       .card_guid = {guid, sizeof guid}},
      {.profile = TC_FFI_CARD_CIV,
       .key_reference = TC_FFI_CARD_KEY_PIV_AUTHENTICATION,
       .card_guid = {guid, sizeof guid},
       .twic_reader_policy = 1},
#endif
  };
  for (size_t i = 0; i < sizeof invalid / sizeof *invalid; i++)
    munit_assert_int(TC_FFI_piv_card_certificate_validate(encoded, &invalid[i], row, 8, &trust, 0,
                                                          &workspace, &report),
                     ==, TC_FFI_ARGUMENT);
  munit_assert_true(tc_test_all_value(&report, sizeof report, 0xa5));
  munit_assert_true(tc_test_all_value(row, sizeof row, 0xa5));
#endif
  munit_assert_true(tc_test_all_value(scratch, size + 1, 0xa5));
  munit_assert_int(TC_FFI_x509_validate(encoded, &trust, 0, &workspace, &report), ==, TC_FFI_LIMIT);
  munit_assert_true(tc_test_all_zero(scratch, size));
  munit_assert_uint8(scratch[size], ==, 0xa5);
  munit_assert_true(tc_test_all_value(&report, sizeof report, 0xa5));
  free(scratch);
  return MUNIT_OK;
#endif
}
static MunitTest tests[] = {{"/boundaries", boundaries, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                            {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/ffi/validation", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
int main(int argc, char** argv)
{
  return munit_suite_main(&suite, NULL, argc, argv);
}
