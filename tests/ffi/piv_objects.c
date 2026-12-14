/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ffi.h>
#include <tiny_crypto/piv_catalog.h>
#include <tiny_crypto/piv_oid.h>
#include <tiny_crypto/piv_certificate.h>
#include "test_util.h"
#include <string.h>

TC_TEST(pairing)
{
  static const uint8_t object[] = {0x53, 12,  0x99, 8,   '0', '0',  '0',
                                   '0',  '0', '0',  '0', '0', 0xfe, 0};
  const TC_FFI_bytes encoded = {object, sizeof object};
  const TC_FFI_bytes contents = {object + 2, sizeof object - 2};
  size_t offset = SIZE_MAX;
  const TC_FFI_bytes overlap = {(const uint8_t*)&offset, sizeof offset};
  munit_assert_int(TC_FFI_piv_pairing_code_read(encoded, 1, &offset, 1), ==, TC_FFI_OK);
  munit_assert_size(offset, ==, 4);
  munit_assert_int(TC_FFI_piv_pairing_code_read(contents, 0, &offset, 1), ==, TC_FFI_OK);
  munit_assert_size(offset, ==, 2);
  munit_assert_int(TC_FFI_piv_pairing_code_read(contents, 1, &offset, 1), ==, TC_FFI_INVALID);
  munit_assert_int(TC_FFI_piv_pairing_code_read(encoded, 2, &offset, 1), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_piv_pairing_code_read(encoded, 1, &offset, 0), ==, TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_piv_pairing_code_read(overlap, 1, &offset, 1), ==, TC_FFI_ARGUMENT);
  munit_assert_size(offset, ==, 2);
  return MUNIT_OK;
}

TC_TEST(oid_roles)
{
  static const uint8_t civ[] = {0x2b, 6, 1, 4, 1, 0x81, 0xbb, 0x53, 1, 1, 2, 4};
  static const uint8_t twic[] = {0x2b, 6, 1, 4, 1, 0x81, 0xe3, 0x52, 6, 6};
  uint8_t output[TC_FFI_PIV_CIV_POLICY_BYTES + 1] = {0};
  size_t role = SIZE_MAX;
  munit_assert_size(TC_FFI_PIV_CIV_POLICY_BYTES, ==, sizeof civ);
  munit_assert_int(TC_FFI_piv_civ_content_signing_policy(NULL, sizeof civ), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_piv_civ_content_signing_policy(output, sizeof civ - 1), ==, TC_FFI_LIMIT);
  munit_assert_uint8(output[0], ==, 0);
  munit_assert_int(TC_FFI_piv_civ_content_signing_policy(output, sizeof output), ==, TC_FFI_OK);
  munit_assert_memory_equal(sizeof civ, output, civ);
  munit_assert_uint8(output[sizeof civ], ==, 0);
  const TC_FFI_bytes policy = {output, sizeof civ};
  const TC_FFI_bytes fascn = {twic, sizeof twic};
  munit_assert_int(TC_FFI_piv_oid_identify(policy, TC_PIV_OIDS_CIV, &role), ==, TC_FFI_OK);
  munit_assert_size(role, ==, TC_PIV_OID_POLICY_CONTENT_SIGNING);
  munit_assert_int(TC_FFI_piv_oid_identify(policy, TC_PIV_OIDS_PIVI, &role), ==, TC_FFI_OK);
  munit_assert_size(role, ==, TC_PIV_OID_UNKNOWN);
  munit_assert_int(TC_FFI_piv_oid_identify(fascn, TC_PIV_OIDS_ONLY, &role), ==, TC_FFI_OK);
  munit_assert_size(role, ==, TC_PIV_OID_UNKNOWN);
  munit_assert_int(TC_FFI_piv_oid_identify(fascn, TC_PIV_OIDS_TWIC_COMPATIBLE, &role), ==,
                   TC_FFI_OK);
  munit_assert_size(role, ==, TC_PIV_OID_FASCN);
  const TC_FFI_bytes alias = {(const uint8_t*)&role, sizeof role};
  const TC_FFI_bytes invalid = {NULL, 1};
  munit_assert_int(TC_FFI_piv_oid_identify(alias, TC_PIV_OIDS_ONLY, &role), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_piv_oid_identify(invalid, TC_PIV_OIDS_ONLY, &role), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_piv_oid_identify(policy, UINT32_MAX, &role), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_piv_oid_identify(policy, TC_PIV_OIDS_ONLY, NULL), ==, TC_FFI_ARGUMENT);
  munit_assert_size(role, ==, TC_PIV_OID_FASCN);
  return MUNIT_OK;
}

TC_TEST(certificate_container)
{
  static const uint8_t slot[] = {0x53, 15, 0x70, 5,    0x30, 3,    2,    1, 5,
                                 0x71, 1,  0,    0x72, 1,    0x42, 0xfe, 0};
  static const uint8_t signer[] = {0x53, 16, 0x70, 5,    0x30, 3, 2,    1,    5,
                                   0x71, 1,  0,    0x7f, 0x21, 1, 0x42, 0xfe, 0};
  static const uint8_t twic[] = {0x53, 30,   0x70, 25,   0x1f, 0x8b, 8,    0,    0, 0, 0,
                                 0,    2,    0xff, 0x33, 0x60, 0x66, 0x62, 0x64, 5, 0, 0xd5,
                                 0xf1, 0x43, 0x1f, 5,    0,    0,    0,    0x71, 1, 1};
  const TC_FFI_bytes plain = {slot, sizeof slot}, sm = {signer, sizeof signer},
                     compressed = {twic, sizeof twic};
  const size_t n = TC_FFI_PIV_CERTIFICATE_ENTRIES;
  size_t row[TC_FFI_PIV_CERTIFICATE_ENTRIES], work = 100000;
  uint8_t der[5] = {0xa5};
  const TC_FFI_workspace output = {der, sizeof der};
  const size_t expected[] = {4, 5, SIZE_MAX, 0, 14, 1, TC_PIV_CERTIFICATE_PLAIN};
  const size_t with_cvc[] = {4, 5, 12, 4, SIZE_MAX, 0, TC_PIV_CERTIFICATE_PLAIN};
  const size_t zipped[] = {4, 25, SIZE_MAX, 0, SIZE_MAX, 0, TC_PIV_CERTIFICATE_GZIP};
  const size_t decoded[] = {0, 5, SIZE_MAX, 0, SIZE_MAX, 0, TC_PIV_CERTIFICATE_GZIP};
  munit_assert_int(TC_FFI_piv_certificate_read(sm, TC_PIV_CERTIFICATE_SM_SIGNER, 5, row, n), ==,
                   TC_FFI_OK);
  munit_assert_memory_equal(sizeof row, row, with_cvc);
  munit_assert_int(TC_FFI_piv_certificate_read(plain, TC_PIV_CERTIFICATE_SLOT, 5, row, n), ==,
                   TC_FFI_OK);
  munit_assert_memory_equal(sizeof row, row, expected);
  munit_assert_int(TC_FFI_piv_certificate_read(plain, TC_PIV_CERTIFICATE_SLOT, 4, row, n), ==,
                   TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_piv_certificate_read(plain, TC_PIV_CERTIFICATE_SLOT, 5, row, n - 1), ==,
                   TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_piv_certificate_read(plain, UINT32_MAX, 5, row, n), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_piv_certificate_read(plain, TC_PIV_CERTIFICATE_TWIC, 5, row, n), ==,
                   TC_FFI_INVALID);
  munit_assert_memory_equal(sizeof row, row, expected);
  munit_assert_int(
      TC_FFI_piv_certificate_decode(plain, TC_PIV_CERTIFICATE_SLOT, 5, &work, output, row, n), ==,
      TC_FFI_OK);
  munit_assert_memory_equal(sizeof row, row, expected);
  munit_assert_uint8(der[0], ==, 0xa5);
  munit_assert_size(work, ==, 100000);
  munit_assert_int(TC_FFI_piv_certificate_read(compressed, TC_PIV_CERTIFICATE_TWIC, 25, row, n), ==,
                   TC_FFI_OK);
  munit_assert_memory_equal(sizeof row, row, zipped);
  const TC_FFI_workspace overlap = {row, sizeof row};
  munit_assert_int(TC_FFI_piv_certificate_decode(compressed, TC_PIV_CERTIFICATE_TWIC, 25, &work,
                                                 overlap, row, n),
                   ==, TC_FFI_ARGUMENT);
  munit_assert_int(
      TC_FFI_piv_certificate_decode(compressed, TC_PIV_CERTIFICATE_TWIC, 25, row, output, row, n),
      ==, TC_FFI_ARGUMENT);
  munit_assert_size(work, ==, 100000);
  munit_assert_memory_equal(sizeof row, row, zipped);
  munit_assert_int(
      TC_FFI_piv_certificate_decode(compressed, TC_PIV_CERTIFICATE_TWIC, 25, &work, output, row, n),
      ==, TC_FFI_OK);
  munit_assert_memory_equal(sizeof row, row, decoded);
  munit_assert_memory_equal(sizeof der, der, slot + 4);
  munit_assert_size(work, <, 100000);
  work = 0;
  munit_assert_int(
      TC_FFI_piv_certificate_decode(compressed, TC_PIV_CERTIFICATE_TWIC, 25, &work, output, row, n),
      ==, TC_FFI_LIMIT);
  munit_assert_memory_equal(sizeof row, row, decoded);
  munit_assert_true(tc_test_all_value(der, sizeof der, 0));
  return MUNIT_OK;
}

TC_TEST(catalog)
{
  const size_t counts[] = {36, 5, 12, 36, 36};
  const uint8_t personal[] = {0xdf, 0xc0, 1};
  const TC_FFI_bytes tag = {personal, sizeof personal};
  enum { n = TC_FFI_PIV_CATALOG_ENTRIES };
  size_t row[n], match[n];
  for (uint32_t profile = 0; profile <= TC_FFI_CARD_CIV; ++profile) {
    uint32_t app = counts[profile] == 36 ? TC_PIV_APPLICATION_PIV : TC_PIV_APPLICATION_TWIC;
    munit_assert_size(TC_FFI_piv_catalog_count(app, profile), ==, counts[profile]);
    for (size_t i = 0; i < counts[profile]; ++i) {
      munit_assert_int(TC_FFI_piv_catalog_at(app, profile, i, row, n), ==, TC_FFI_OK);
      munit_assert_size(row[0], >=, 1);
      munit_assert_size(row[0], <=, 3);
      const uint8_t bytes[] = {(uint8_t)row[1], (uint8_t)row[2], (uint8_t)row[3]};
      const TC_FFI_bytes query = {bytes, row[0]};
      munit_assert_int(TC_FFI_piv_catalog_find(app, profile, query, match, n), ==, TC_FFI_OK);
      munit_assert_memory_equal(sizeof row, row, match);
    }
    munit_assert_int(TC_FFI_piv_catalog_at(app, profile, counts[profile], row, n), ==, TC_FFI_END);
  }
  munit_assert_int(
      TC_FFI_piv_catalog_find(TC_PIV_APPLICATION_TWIC, TC_FFI_CARD_TWIC_NEXGEN, tag, row, n), ==,
      TC_FFI_OK);
  munit_assert_size(row[7], ==, TC_PIV_OPTIONAL);
  munit_assert_size(row[10], ==, 0x6011);
  memcpy(match, row, sizeof row);
  munit_assert_int(
      TC_FFI_piv_catalog_find(TC_PIV_APPLICATION_TWIC, TC_FFI_CARD_TWIC_LEGACY, tag, row, n), ==,
      TC_FFI_END);
  munit_assert_int(TC_FFI_piv_catalog_at(TC_PIV_APPLICATION_PIV, TC_FFI_CARD_PIV, 0, row, n - 1),
                   ==, TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_piv_catalog_at(UINT32_MAX, TC_FFI_CARD_PIV, 0, row, n), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_size(TC_FFI_piv_catalog_count(TC_PIV_APPLICATION_PIV, UINT32_MAX), ==, 0);
  munit_assert_memory_equal(sizeof row, row, match);
  return MUNIT_OK;
}

TC_TEST(metadata)
{
  const uint8_t ccc[] = {0xf0, 0, 0xf1, 0, 0xf2, 0, 0xf3, 0, 0xf4, 0, 0xf5, 1, 0x10, 0xf6, 0,
                         0xf7, 0, 0xfa, 0, 0xfb, 0, 0xfc, 0, 0xfd, 0, 0xfe, 0};
  const uint8_t history[] = {0x53, 8, 0xc1, 1, 2, 0xc2, 1, 0, 0xfe, 0};
  const uint8_t group[] = {0x7f, 0x61, 7, 2, 1, 1, 0x7f, 0x60, 1, 0x41};
  size_t row[TC_FFI_PIV_CCC_ENTRIES];
  const TC_FFI_bytes contents = {ccc, sizeof ccc}, wrapped = {history, sizeof history},
                     bit = {group, sizeof group};
  munit_assert_int(TC_FFI_piv_ccc_read(contents, 0, row, 10), ==, TC_FFI_OK);
  munit_assert_size(row[6], ==, SIZE_MAX);
  munit_assert_size(row[9], ==, 0x10);
  munit_assert_int(TC_FFI_piv_key_history_read(wrapped, 1, row, 4), ==, TC_FFI_OK);
  const size_t expected[] = {2, 0, SIZE_MAX, 0};
  munit_assert_memory_equal(sizeof expected, row, expected);
  munit_assert_int(TC_FFI_piv_bit_group_read(bit, row, 5), ==, TC_FFI_OK);
  const size_t offsets[] = {1, 9, 1, SIZE_MAX, 0};
  munit_assert_memory_equal(sizeof offsets, row, offsets);
  munit_assert_int(TC_FFI_piv_ccc_read(contents, 2, row, 10), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_piv_key_history_read(wrapped, 1, row, 3), ==, TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_piv_bit_group_read(bit, NULL, 5), ==, TC_FFI_ARGUMENT);
  const TC_FFI_bytes alias = {(const uint8_t*)row, 1};
  munit_assert_int(TC_FFI_piv_bit_group_read(alias, row, 5), ==, TC_FFI_ARGUMENT);
  munit_assert_memory_equal(sizeof offsets, row, offsets);
  return MUNIT_OK;
}

TC_TEST(printed_and_discovery)
{
  const uint8_t object[] = {0x7e, 18, 0x4f, 11, 0xa0, 0,    0,    3, 8,    0,
                            0,    16, 0,    1,  0,    0x5f, 0x2f, 2, 0x60, 0x20};
  const TC_FFI_bytes discovery = {object, sizeof object};
  size_t row[TC_FFI_PIV_PRINTED_ENTRIES] = {0};
  const size_t n = TC_FFI_PIV_DISCOVERY_ENTRIES;
  munit_assert_int(TC_FFI_piv_discovery_read(discovery, 0, row, n), ==, TC_FFI_OK);
  const size_t aid[] = {4, 11, 0x60, 0x20, 0};
  munit_assert_memory_equal(sizeof aid, row, aid);
  munit_assert_int(TC_FFI_piv_discovery_read(discovery, 2, row, n), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_piv_discovery_read(discovery, 0, row, n - 1), ==, TC_FFI_LIMIT);
  munit_assert_memory_equal(sizeof aid, row, aid);

  const uint8_t data[] = "\x53\x29\x01\x04TEST\x02\x00\x04\x09"
                         "2026SEP10"
                         "\x05\x01"
                         "1"
                         "\x06\x0f"
                         "123456789012345"
                         "\xfe\x00";
  const TC_FFI_bytes printed = {data, sizeof data - 1};
  const size_t count = TC_FFI_PIV_PRINTED_ENTRIES;
  munit_assert_int(TC_FFI_piv_printed_read(printed, 1, 0, row, count), ==, TC_FFI_OK);
  const size_t fields[] = {4,  4,        10, 0,        12, 9,    23, 1, 26,
                           15, SIZE_MAX, 0,  SIZE_MAX, 0,  2026, 9,  10};
  munit_assert_memory_equal(sizeof fields, row, fields);
  munit_assert_int(TC_FFI_piv_printed_read(printed, 1, 1, row, count), ==, TC_FFI_INVALID);
  munit_assert_int(TC_FFI_piv_printed_read(printed, 1, 0, row, count - 1), ==, TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_piv_printed_read(printed, 2, 0, row, count), ==, TC_FFI_ARGUMENT);
  munit_assert_memory_equal(sizeof fields, row, fields);

  const TC_FFI_bytes date = {(const uint8_t*)"20260910", 8};
  uint32_t at[] = {2026, 9, 10, 23, 59, 59};
  int32_t valid = -1;
  munit_assert_int(TC_FFI_piv_printed_expiration_check(20260910, date, at, 6, &valid), ==,
                   TC_FFI_OK);
  munit_assert_int(valid, ==, 1);
  munit_assert_int(TC_FFI_piv_printed_expiration_check(20260911, date, at, 6, &valid), ==,
                   TC_FFI_OK);
  munit_assert_int(valid, ==, 0);
  valid = -1;
  munit_assert_int(TC_FFI_piv_printed_expiration_check(20260229, date, at, 6, &valid), ==,
                   TC_FFI_INVALID);
  munit_assert_int(TC_FFI_piv_printed_expiration_check(20260910, date, at, 5, &valid), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_piv_printed_expiration_check(20260910, date, at, 6, (int32_t*)at), ==,
                   TC_FFI_ARGUMENT);
  at[1] += 256;
  munit_assert_int(TC_FFI_piv_printed_expiration_check(20260910, date, at, 6, &valid), ==,
                   TC_FFI_INVALID);
  munit_assert_int(valid, ==, -1);
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {
      {"/pairing", pairing, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/oid-roles", oid_roles, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/certificate", certificate_container, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/catalog", catalog, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/printed-discovery", printed_and_discovery, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/metadata", metadata, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  const MunitSuite suite = {"/ffi/piv-objects", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
