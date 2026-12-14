/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ffi.h>
#include "test_util.h"
#include <stdlib.h>

TC_TEST(boundaries)
{
  const size_t bytes = TC_FFI_key_challenge_size(300);
  munit_assert_size(bytes, >, 300);
  munit_assert_size(TC_FFI_key_challenge_size(SIZE_MAX), ==, 0);
  uint8_t* data = calloc(bytes, 1);
  munit_assert_not_null(data);
  const TC_FFI_workspace job = {data, bytes};
  uint32_t remaining = 42;
  TC_FFI_bytes empty = {0};
  munit_assert_int(
      TC_FFI_key_challenge_prepare(&job, empty, 0, TC_FFI_SHA256, 0, 0, NULL, &remaining, &empty),
      ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_key_challenge_verify(&job, empty, &remaining), ==, TC_FFI_STATE);
  munit_assert_int(TC_FFI_key_challenge_clear(&job), ==, TC_FFI_OK);
  munit_assert_uint32(remaining, ==, 42);
  munit_assert_true(tc_test_all_zero(data, bytes));
  free(data);
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {{"/boundaries", boundaries, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  const MunitSuite suite = {"/ffi/key-challenge", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
