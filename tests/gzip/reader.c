/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/gzip.h>
#include "munit.h"
#include "test_util.h"
#include "binary_stdio.h"
#include <stdio.h>
#include <string.h>

enum { INPUT_CAPACITY = 262144, OUTPUT_CAPACITY = 131072 };
static uint8_t input[INPUT_CAPACITY], expected[OUTPUT_CAPACITY], output[OUTPUT_CAPACITY + 1];
static size_t big_endian(const uint8_t* bytes)
{
  return ((size_t)bytes[0] << 24) | ((size_t)bytes[1] << 16) | ((size_t)bytes[2] << 8) | bytes[3];
}

TC_TEST(vectors)
{
  uint8_t header[9];
  size_t records = 0;
  TC_GZIP_workspace workspace;
  for (;;) {
    const size_t got = fread(header, 1, sizeof header, stdin);
    if (!got) {
      munit_assert_false(ferror(stdin));
      break;
    }
    munit_assert_size(got, ==, sizeof header);
    const size_t input_length = big_endian(header + 1), expected_length = big_endian(header + 5);
    munit_assert_size(input_length, <=, sizeof input);
    munit_assert_size(expected_length, <=, sizeof expected);
    munit_assert_size(fread(input, 1, input_length, stdin), ==, input_length);
    munit_assert_size(fread(expected, 1, expected_length, stdin), ==, expected_length);
    size_t work = 100000000, length = SIZE_MAX;
    memset(output, 0x5a, sizeof output);
    TC_GZIP_result result = TC_GZIP_decode((TC_bytes){input, input_length}, &workspace, &work,
                                           (TC_buffer){output, expected_length}, &length);
    const TC_GZIP_result expected_result = header[0] == 0 ? TC_GZIP_OK : TC_GZIP_INVALID;
    munit_assert_uint(header[0], <=, 1);
    munit_assert_int(result, ==, expected_result);
    if (result == TC_GZIP_OK) {
      munit_assert_size(length, ==, expected_length);
      munit_assert_memory_equal(length, output, expected);
      if (length) {
        work = 100000000;
        length = SIZE_MAX;
        munit_assert_int(TC_GZIP_decode((TC_bytes){input, input_length}, &workspace, &work,
                                        (TC_buffer){output, expected_length - 1}, &length),
                         ==, TC_GZIP_LIMIT);
        munit_assert_size(length, ==, SIZE_MAX);
      }
    } else {
      munit_assert_size(length, ==, SIZE_MAX);
      for (size_t i = 0; i < expected_length; ++i)
        munit_assert_uint(output[i], ==, 0);
    }
    munit_assert_uint(output[expected_length], ==, 0x5a);
    ++records;
  }
  tc_test_report_records(records);
  return MUNIT_OK;
}
int main(int argc, char** argv)
{
  if (!tc_test_binary_stdio())
    return 1;
  MunitTest tests[] = {{"/vectors", vectors, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  MunitSuite suite = {"/gzip", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
