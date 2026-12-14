/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ffi.h>
#include <tiny_crypto/x509_crl.h>
#include "test_util.h"
#include <string.h>

/* Synthetic v2 list with serial 1, CRL number 7 and key identifier 42. */
static const uint8_t list[] = {
    0x30, 0x75, 0x30, 0x69, 0x02, 0x01, 0x01, 0x30, 0x04, 0x06, 0x02, 0x2a, 0x03, 0x30, 0x0c,
    0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, 0x41, 0x17, 0x0d, 0x32,
    0x36, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x17, 0x0d, 0x32,
    0x36, 0x30, 0x32, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x14, 0x30,
    0x12, 0x02, 0x01, 0x01, 0x17, 0x0d, 0x32, 0x36, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30,
    0x30, 0x30, 0x30, 0x5a, 0xa0, 0x1c, 0x30, 0x1a, 0x30, 0x0a, 0x06, 0x03, 0x55, 0x1d, 0x14,
    0x04, 0x03, 0x02, 0x01, 0x07, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x05, 0x30,
    0x03, 0x80, 0x01, 0x42, 0x30, 0x04, 0x06, 0x02, 0x2a, 0x03, 0x03, 0x02, 0x00, 0x07};
static const TC_FFI_limits bounds = {256, 256, 128, 16};

TC_TEST(crl)
{
  const TC_FFI_bytes encoded = {list, sizeof list};
  const TC_FFI_bytes truncated = {list, sizeof list - 1};
  const size_t n = TC_FFI_X509_CRL_ENTRIES;
  size_t row[TC_FFI_X509_CRL_ENTRIES], work = 10000;
  /* The signature algorithm belongs to the outer CertificateList. */
  const size_t expected[] = {2,    107, 13, 14, 118, 1, 57,   22, 81, 28, 113, 2, SIZE_MAX, 0,
                             2026, 1,   1,  0,  0,   0, 2026, 2,  1,  0,  0,   0, 2,        1};
  munit_assert_size(sizeof expected, ==, sizeof row);
  munit_assert_int(TC_FFI_x509_crl_read(encoded, bounds, &work, row, n), ==, TC_FFI_OK);
  munit_assert_size(work, <, 10000);
  munit_assert_memory_equal(sizeof row, row, expected);
  munit_assert_int(TC_FFI_x509_crl_read(truncated, bounds, &work, row, n), ==, TC_FFI_MORE);
  munit_assert_int(TC_FFI_x509_crl_read(encoded, bounds, &work, row, n - 1), ==, TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_x509_crl_read(encoded, bounds, row, row, n), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_x509_crl_read(encoded, bounds, NULL, row, n), ==, TC_FFI_ARGUMENT);
  work = 0;
  munit_assert_int(TC_FFI_x509_crl_read(encoded, bounds, &work, row, n), ==, TC_FFI_LIMIT);
  munit_assert_memory_equal(sizeof row, row, expected);
  return MUNIT_OK;
}

TC_TEST(extensions)
{
  const TC_FFI_bytes encoded = {list + 81, 28}, absent = {NULL, 0};
  const size_t n = TC_FFI_X509_CRL_EXTENSIONS_ENTRIES;
  size_t row[TC_FFI_X509_CRL_EXTENSIONS_ENTRIES], work = 10000;
  munit_assert_int(TC_FFI_x509_crl_extensions_read(encoded, bounds, &work, row, n), ==, TC_FFI_OK);
  munit_assert_size(row[0], ==, 13);
  munit_assert_size(row[1], ==, 1);
  munit_assert_size(row[12], ==, 27);
  munit_assert_size(row[13], ==, 1);
  munit_assert_size(row[22], ==, TC_X509_CRL_EXT_NUMBER | TC_X509_CRL_EXT_AUTHORITY);
  munit_assert_size(row[23], ==, 0);
  munit_assert_size(row[24], ==, 1);
  munit_assert_int(TC_FFI_x509_crl_extensions_read(absent, bounds, &work, row, n), ==, TC_FFI_OK);
  for (size_t i = 0; i < 22; i += 2) {
    munit_assert_size(row[i], ==, SIZE_MAX);
    munit_assert_size(row[i + 1], ==, 0);
  }
  for (size_t i = 22; i < n; ++i)
    munit_assert_size(row[i], ==, 0);
  const uint8_t unknown[] = {0x30, 13, 0x30, 11, 6, 2, 0x2a, 3, 1, 1, 0xff, 4, 2, 5, 0};
  const TC_FFI_bytes critical = {unknown, sizeof unknown};
  munit_assert_int(TC_FFI_x509_crl_extensions_read(critical, bounds, &work, row, n), ==, TC_FFI_OK);
  munit_assert_size(row[10], ==, 6);
  munit_assert_size(row[11], ==, 2);
  uint8_t repeated[26] = {0x30, 24};
  memcpy(repeated + 2, encoded.data + 2, 12);
  memcpy(repeated + 14, encoded.data + 2, 12);
  const TC_FFI_bytes duplicate = {repeated, sizeof repeated};
  munit_assert_int(TC_FFI_x509_crl_extensions_read(duplicate, bounds, &work, row, n), ==,
                   TC_FFI_INVALID);
  munit_assert_int(TC_FFI_x509_crl_extensions_read(encoded, bounds, row, row, n), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_x509_crl_extensions_read(encoded, bounds, &work, row, n - 1), ==,
                   TC_FFI_LIMIT);
  munit_assert_size(row[10], ==, 6);
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {{"/list", crl, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {"/extensions", extensions, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  const MunitSuite suite = {"/ffi/x509-crl", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
