/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ffi.h>
#include <tiny_crypto/eac_cvc.h>
#include "test_util.h"
#include <string.h>

static const TC_FFI_limits limits = {256, 256, 64, 8};
static const uint8_t certificate[] = {
    0x7f, 0x21, 0x63, 0x7f, 0x4e, 0x5b, 0x5f, 0x29, 0x1,  0x0,  0x42, 0x7,  0x44, 0x45, 0x30,
    0x30, 0x30, 0x30, 0x31, 0x7f, 0x49, 0x13, 0x6,  0xa,  0x4,  0x0,  0x7f, 0x0,  0x7,  0x2,
    0x2,  0x2,  0x1,  0x1,  0x81, 0x2,  0xc,  0xa1, 0x82, 0x1,  0x11, 0x5f, 0x20, 0x7,  0x44,
    0x45, 0x30, 0x30, 0x30, 0x30, 0x32, 0x7f, 0x4c, 0xe,  0x6,  0x9,  0x4,  0x0,  0x7f, 0x0,
    0x7,  0x3,  0x1,  0x2,  0x1,  0x53, 0x1,  0x0,  0x5f, 0x25, 0x6,  0x2,  0x4,  0x0,  0x2,
    0x2,  0x9,  0x5f, 0x24, 0x6,  0x2,  0x9,  0x0,  0x1,  0x0,  0x1,  0x65, 0x9,  0x73, 0x7,
    0x6,  0x2,  0x2a, 0x3,  0x80, 0x1,  0x2a, 0x5f, 0x37, 0x2,  0x78, 0x78};
static const TC_FFI_bytes empty = {NULL, 0};

TC_TEST(certificate_fields)
{
  const TC_FFI_bytes input = {certificate, sizeof certificate};
  const TC_FFI_bytes key = {certificate + 19, 22};
  size_t row[TC_FFI_EAC_CVC_ENTRIES];
  size_t standalone[TC_FFI_EAC_CVC_KEY_ENTRIES];
  munit_assert_int(TC_FFI_eac_cvc_read(input, limits, row, 45), ==, TC_FFI_OK);
  const size_t expected[] = {3,        94, 12, 7,    44, 7,   56,
                             9,        67, 1,  86,   11, 100, 2,
                             2024,     2,  29, 2029, 1,  1,   TC_EAC_TERMINAL,
                             TC_EAC_IS};
  munit_assert_memory_equal(sizeof expected, expected, row);
  munit_assert_int(TC_FFI_eac_cvc_public_key_read(key, limits, standalone, 23), ==, TC_FFI_OK);
  for (size_t i = 0; i < 20; i += 2) {
    munit_assert_size(row[22 + i], ==, standalone[i] == SIZE_MAX ? SIZE_MAX : 19 + standalone[i]);
    munit_assert_size(row[23 + i], ==, standalone[i + 1]);
  }
  munit_assert_size(standalone[20], ==, TC_EAC_RSA_V15);
  munit_assert_size(standalone[21], ==, 160);
  munit_assert_size(standalone[22], ==, 0);
  munit_assert_memory_equal(3 * sizeof(size_t), row + 42, standalone + 20);
  TC_FFI_limits shallow = limits;
  shallow.max_depth = 1;
  munit_assert_int(TC_FFI_eac_cvc_read(input, shallow, row, 45), ==, TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_eac_cvc_read(input, limits, row, 44), ==, TC_FFI_LIMIT);
  const TC_FFI_bytes alias = {(const uint8_t*)row, 8};
  munit_assert_int(TC_FFI_eac_cvc_read(alias, limits, row, 45), ==, TC_FFI_ARGUMENT);
  munit_assert_memory_equal(sizeof expected, expected, row);
  return MUNIT_OK;
}

TC_TEST(extensions)
{
  const TC_FFI_bytes input = {certificate + 86, 11};
  size_t row[4], count = 99;
  munit_assert_int(TC_FFI_eac_cvc_extensions(input, limits, NULL, 0, &count), ==, TC_FFI_OK);
  munit_assert_size(count, ==, 1);
  munit_assert_int(TC_FFI_eac_cvc_extensions(input, limits, row, 4, &count), ==, TC_FFI_OK);
  const size_t expected[] = {6, 2, 8, 3};
  munit_assert_memory_equal(sizeof expected, expected, row);
  munit_assert_int(TC_FFI_eac_cvc_extensions(empty, limits, NULL, 0, &count), ==, TC_FFI_OK);
  munit_assert_size(count, ==, 0);
  munit_assert_int(TC_FFI_eac_cvc_extensions(input, limits, row, 3, &count), ==, TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_eac_cvc_extensions(input, limits, row, 4, row), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_eac_cvc_extensions(input, limits, row, SIZE_MAX, &count), ==,
                   TC_FFI_ARGUMENT);
  TC_FFI_limits small = limits;
  small.max_elements = 2;
  munit_assert_int(TC_FFI_eac_cvc_extensions(input, small, NULL, 0, &count), ==, TC_FFI_LIMIT);
  munit_assert_size(count, ==, 0);
  return MUNIT_OK;
}

TC_TEST(widths)
{
  const uint8_t point_bytes[] = {4, 1, 2, 3, 4};
  const TC_FFI_bytes point = {point_bytes, 5}, prime = {certificate + 36, 2},
                     signature = {certificate + 100, 2};
  const TC_FFI_bytes missing = {signature.data, 0};
  munit_assert_int(TC_FFI_eac_cvc_check_encoding(TC_EAC_RSA_V15, empty, empty, missing,
                                                 TC_EAC_RSA_V15, prime, empty, empty),
                   ==, TC_FFI_ARGUMENT);
  const TC_FFI_bytes short_signature = {signature.data, 1};
  munit_assert_int(TC_FFI_eac_cvc_check_encoding(TC_EAC_ECDSA, point, empty, signature,
                                                 TC_EAC_RSA_V15, prime, empty, prime),
                   ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_eac_cvc_check_encoding(TC_EAC_ECDSA, point, empty, signature,
                                                 TC_EAC_RSA_V15, prime, empty, empty),
                   ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_eac_cvc_check_encoding(TC_EAC_ECDSA, point, prime, short_signature,
                                                 TC_EAC_RSA_PSS, prime, empty, empty),
                   ==, TC_FFI_INVALID);
  munit_assert_int(TC_FFI_eac_cvc_check_encoding(TC_EAC_RSA_V15, empty, empty, signature,
                                                 TC_EAC_ECDSA, empty, short_signature, empty),
                   ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_eac_cvc_check_encoding(TC_EAC_ECDH, point, prime, signature,
                                                 TC_EAC_RSA_V15, prime, empty, empty),
                   ==, TC_FFI_UNSUPPORTED);
  munit_assert_int(TC_FFI_eac_cvc_check_encoding(256, point, prime, signature, TC_EAC_RSA_V15,
                                                 prime, empty, empty),
                   ==, TC_FFI_ARGUMENT);
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {
      {"/certificate", certificate_fields, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/extensions", extensions, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/widths", widths, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  const MunitSuite suite = {"/ffi/eac-cvc", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
