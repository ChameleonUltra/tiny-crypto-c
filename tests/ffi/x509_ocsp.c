/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ffi.h>
#include <tiny_crypto/x509_ocsp.h>
#include "test_util.h"
#include <string.h>

TC_TEST(request)
{
  uint8_t name[32], key[32], output[97];
  memset(name, 0x11, sizeof name);
  memset(key, 0x22, sizeof key);
  memset(output, 0xaa, sizeof output);
  const uint8_t serial = 7;
  const TC_FFI_bytes issuer = {name, sizeof name}, public_key = {key, sizeof key},
                     number = {&serial, 1}, empty = {NULL, 0};
  TC_FFI_workspace buffer = {output, 95};
  size_t length = 0;
  munit_assert_int(TC_FFI_x509_ocsp_request_write(TC_FFI_SHA256, issuer, public_key, number, empty,
                                                  buffer, &length),
                   ==, TC_FFI_LIMIT);
  munit_assert_size(length, ==, 96);
  munit_assert_int(output[0], ==, 0xaa);
  buffer.capacity = sizeof output;
  munit_assert_int(TC_FFI_x509_ocsp_request_write(TC_FFI_SHA256, issuer, public_key, number, number,
                                                  buffer, &length),
                   ==, TC_FFI_ARGUMENT);
  munit_assert_size(length, ==, 96);
  munit_assert_int(TC_FFI_x509_ocsp_request_write(TC_FFI_SHA256, issuer, public_key, number, empty,
                                                  buffer, &length),
                   ==, TC_FFI_OK);
  const uint8_t prefix[] = {0x30, 94,   0x30, 92, 0x30, 90, 0x30, 88, 0x30, 86, 0x30, 13, 6, 9,
                            0x60, 0x86, 0x48, 1,  0x65, 3,  4,    2,  1,    5,  0,    4,  32};
  munit_assert_memory_equal(sizeof prefix, output, prefix);
  munit_assert_memory_equal(32, output + 27, name);
  munit_assert_memory_equal(2, output + 59, prefix + 25);
  munit_assert_memory_equal(32, output + 61, key);
  const uint8_t end[] = {2, 1, 7, 0xaa};
  munit_assert_memory_equal(sizeof end, output + 93, end);
  return MUNIT_OK;
}

TC_TEST(response)
{
  const uint8_t reply[] = {0x30, 3, 10, 1, 3};
  const TC_FFI_bytes encoded = {reply, sizeof reply}, truncated = {reply, sizeof reply - 1};
  const TC_FFI_limits limits = {256, 256, 128, 16};
  const size_t n = TC_FFI_X509_OCSP_RESPONSE_ENTRIES;
  size_t row[TC_FFI_X509_OCSP_RESPONSE_ENTRIES], work = 10000;
  const size_t expected[] = {SIZE_MAX,
                             0,
                             SIZE_MAX,
                             0,
                             SIZE_MAX,
                             0,
                             SIZE_MAX,
                             0,
                             SIZE_MAX,
                             0,
                             SIZE_MAX,
                             0,
                             SIZE_MAX,
                             0,
                             SIZE_MAX,
                             0,
                             0,
                             0,
                             0,
                             0,
                             0,
                             0,
                             TC_X509_OCSP_TRY_LATER,
                             0,
                             0};
  munit_assert_int(TC_FFI_x509_ocsp_response_read(encoded, limits, 1, &work, row, n), ==,
                   TC_FFI_OK);
  munit_assert_size(sizeof row, ==, sizeof expected);
  munit_assert_memory_equal(sizeof row, row, expected);
  munit_assert_int(TC_FFI_x509_ocsp_response_read(truncated, limits, 1, &work, row, n), ==,
                   TC_FFI_MORE);
  munit_assert_int(TC_FFI_x509_ocsp_response_read(encoded, limits, 0, &work, row, n), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_x509_ocsp_response_read(encoded, limits, 1, row, row, n), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_x509_ocsp_response_read(encoded, limits, 1, &work, row, n - 1), ==,
                   TC_FFI_LIMIT);
  work = 0;
  munit_assert_int(TC_FFI_x509_ocsp_response_read(encoded, limits, 1, &work, row, n), ==,
                   TC_FFI_LIMIT);
  munit_assert_memory_equal(sizeof row, row, expected);
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {{"/request", request, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {"/response", response, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  const MunitSuite suite = {"/ffi/x509-ocsp", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
