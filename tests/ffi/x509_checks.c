/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ffi.h>
#include "test_util.h"
#include <stdio.h>

#define SPAN(a) ((TC_FFI_bytes){(a), sizeof(a)})
static const TC_FFI_limits limits = {2048, 2048, 256, 16};
static const uint32_t last[] = {2028, 1, 1, 0, 0, 0}, later[] = {2028, 1, 1, 0, 0, 1};

TC_TEST(times)
{
  const uint32_t early[] = {1969, 12, 31, 23, 59, 59}, bad[] = {2023, 2, 29, 0, 0, 0},
                 wide[] = {2024, 257, 1, 0, 0, 0};
  int32_t order = 9;
  int64_t seconds = 0;
  munit_assert_int(TC_FFI_x509_time_compare(last, later, 6, &order), ==, TC_FFI_OK);
  munit_assert_int(order, ==, -1);
  munit_assert_int(TC_FFI_x509_time_compare(last, bad, 6, &order), ==, TC_FFI_INVALID);
  munit_assert_int(order, ==, -1);
  munit_assert_int(TC_FFI_x509_time_to_unix(early, 6, &seconds), ==, TC_FFI_OK);
  munit_assert_int64(seconds, ==, -1);
  munit_assert_int(TC_FFI_x509_time_to_unix(last, 6, &seconds), ==, TC_FFI_OK);
  munit_assert_int64(seconds, ==, 1830297600);
  munit_assert_int(TC_FFI_x509_time_to_unix(wide, 6, &seconds), ==, TC_FFI_INVALID);
  munit_assert_int(TC_FFI_x509_time_to_unix(last, 5, &seconds), ==, TC_FFI_ARGUMENT);
  munit_assert_int64(seconds, ==, 1830297600);
  return MUNIT_OK;
}

TC_TEST(names)
{
  const uint8_t name[] = {0x30, 12, 0x31, 10, 0x30, 8, 6, 3, 0x55, 4, 3, 12, 1, 'A'};
  const uint8_t lower[] = {0x30, 12, 0x31, 10, 0x30, 8, 6, 3, 0x55, 4, 3, 12, 1, 'a'};
  const uint8_t dns[] = {0x82, 12, 'w', 'w', 'w', '.', 't', 'e', 's', 't', '.', 'o', 'r', 'g'};
  const uint8_t base[] = {0x82, 8, 't', 'e', 's', 't', '.', 'o', 'r', 'g'};
  const uint8_t rule[] = {0x30, 15,  0xa0, 13,  0x30, 11,  0x82, 9,  '.',
                          't',  'e', 's',  't', '.',  'o', 'r',  'g'};
  const uint8_t pair[] = {0x82, 1, 'a', 0x82, 1, 'b'};
  const TC_FFI_bytes tree = {rule + 4, sizeof rule - 4};
  uint32_t data[520], ok = 7;
  const TC_FFI_workspace scratch = {data, sizeof data};
  size_t work = 100000;
  munit_assert_int(TC_FFI_x509_name_match(TC_FFI_X509_MATCH_EQUAL, SPAN(name), SPAN(lower), limits,
                                          &work, &scratch, 256, &ok),
                   ==, TC_FFI_OK);
  munit_assert_uint32(ok, ==, 1);
  munit_assert_int(TC_FFI_x509_name_match(TC_FFI_X509_MATCH_WITHIN, SPAN(name), SPAN(lower), limits,
                                          &work, &scratch, 256, &ok),
                   ==, TC_FFI_OK);
  munit_assert_uint32(ok, ==, 1);
  munit_assert_int(TC_FFI_x509_name_match(TC_FFI_X509_MATCH_GENERAL_WITHIN, SPAN(dns), tree, limits,
                                          &work, &scratch, 256, &ok),
                   ==, TC_FFI_OK);
  munit_assert_uint32(ok, ==, 1);
  munit_assert_int(TC_FFI_x509_name_match(TC_FFI_X509_MATCH_CONSTRAINTS, SPAN(base), SPAN(rule),
                                          limits, &work, &scratch, 256, &ok),
                   ==, TC_FFI_OK);
  munit_assert_uint32(ok, ==, 0);
  munit_assert_size(work, <, 100000);
  ok = 7;
  munit_assert_int(TC_FFI_x509_name_match(TC_FFI_X509_MATCH_GENERAL_WITHIN, SPAN(pair), tree,
                                          limits, &work, &scratch, 256, &ok),
                   ==, TC_FFI_INVALID);
  munit_assert_int(TC_FFI_x509_name_match(TC_FFI_X509_MATCH_EQUAL, SPAN(name), SPAN(lower), limits,
                                          &work, &scratch, SIZE_MAX, &ok),
                   ==, TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_x509_name_match(TC_FFI_X509_MATCH_EQUAL, SPAN(name), SPAN(lower), limits,
                                          &work, &scratch, 256, data),
                   ==, TC_FFI_ARGUMENT);
  work = 0;
  munit_assert_int(TC_FFI_x509_name_match(TC_FFI_X509_MATCH_GENERAL_WITHIN, SPAN(dns), tree, limits,
                                          &work, &scratch, 256, &ok),
                   ==, TC_FFI_LIMIT);
  munit_assert_uint32(ok, ==, 7);
  return MUNIT_OK;
}

TC_TEST(certificate)
{
  uint8_t bytes[2048];
  FILE* file = fopen(TC_NAME_CHECK_CERT, "rb");
  munit_assert_not_null(file);
  size_t length = fread(bytes, 1, sizeof bytes, file);
  munit_assert_int(fclose(file), ==, 0);
  munit_assert_size(length, <, sizeof bytes);
  const TC_FFI_bytes cert = {bytes, length};
  uint32_t data[520], ok = 7;
  const TC_FFI_workspace scratch = {data, sizeof data};
  size_t work = 100000;
  munit_assert_int(TC_FFI_x509_valid_at(cert, last, 6, limits, &work, &ok), ==, TC_FFI_OK);
  munit_assert_uint32(ok, ==, 1);
  munit_assert_int(TC_FFI_x509_valid_at(cert, later, 6, limits, &work, &ok), ==, TC_FFI_OK);
  munit_assert_uint32(ok, ==, 0);
  const uint8_t excluded[] = {0x30, 40,   0xa1, 38,  0x30, 36,   0xa4, 34,  0x30, 32,  0x31,
                              30,   0x30, 28,   6,   3,    0x55, 4,    3,   12,   21,  'S',
                              'y',  'n',  't',  'h', 'e',  't',  'i',  'c', ' ',  'N', 'E',
                              'X',  'G',  'E',  'N', ' ',  'c',  'a',  'r', 'd'};
  munit_assert_int(TC_FFI_x509_name_match(TC_FFI_X509_MATCH_CERTIFICATE, cert, SPAN(excluded),
                                          limits, &work, &scratch, 256, &ok),
                   ==, TC_FFI_OK);
  munit_assert_uint32(ok, ==, 0);
  work = length - 1;
  munit_assert_int(TC_FFI_x509_valid_at(cert, last, 6, limits, &work, &ok), ==, TC_FFI_LIMIT);
  munit_assert_size(work, ==, 0);
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {{"/names", names, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {"/times", times, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {"/certificate", certificate, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  const MunitSuite suite = {"/ffi/x509-checks", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
