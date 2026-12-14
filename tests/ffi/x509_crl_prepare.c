/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ffi.h>
#include "test_util.h"
#include <stdlib.h>
#include <string.h>

static int32_t TC_FFI_CALL fail_read(void* context, uint64_t offset, uint8_t* out, size_t length)
{
  (void)context;
  (void)offset;
  (void)out;
  (void)length;
  return TC_FFI_IO;
}

TC_TEST(boundaries)
{
  const size_t size = TC_FFI_x509_crl_prepare_size();
  munit_assert_size(size, >, 0);
  munit_assert_size(TC_FFI_x509_crl_prepare_alignment(), >, 0);
  uint8_t* data = calloc(size, 1);
  munit_assert_not_null(data);
  TC_FFI_workspace job = {data, size};
  const TC_FFI_limits limits = {4096, 4096, 1024, 16};
  const TC_FFI_bytes overlap = {data, 4};
  const uint8_t invalid[] = {0x30, 0};
  const TC_FFI_bytes encoded = {invalid, sizeof invalid};
  size_t work = 100000, row[27];
  uint32_t complete = 73;
  munit_assert_int(
      TC_FFI_x509_crl_prepare_memory(&job, overlap, NULL, 0, limits, 512, 512, 32, &work), ==,
      TC_FFI_ARGUMENT);
  munit_assert_int(
      TC_FFI_x509_crl_prepare_memory(&job, encoded, NULL, 0, limits, 512, 512, 32, &work), ==,
      TC_FFI_INVALID);
  munit_assert_int(TC_FFI_x509_crl_prepare_begin(&job, fail_read, NULL, 500, NULL, 0, limits, 8192,
                                                 512, 32, &work),
                   ==, TC_FFI_IO);
  munit_assert_int(TC_FFI_x509_crl_prepare_step(&job, fail_read, NULL, 1, 8, &work, &complete), ==,
                   TC_FFI_STATE);
  munit_assert_uint(complete, ==, 73);
  munit_assert_int(TC_FFI_x509_crl_prepare_finish(&job), ==, TC_FFI_STATE);
  munit_assert_int(TC_FFI_x509_crl_prepared_info(&job, row, 27), ==, TC_FFI_STATE);
  munit_assert_int(TC_FFI_x509_crl_prepared_match(&job, 0, row, 15), ==, TC_FFI_STATE);
  munit_assert_int(TC_FFI_x509_crl_verify_prepared(&job, encoded, &work), ==, TC_FFI_STATE);
  munit_assert_int(TC_FFI_x509_crl_prepare_clear(&job), ==, TC_FFI_OK);
  munit_assert_true(tc_test_all_zero(data, size));
  free(data);
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {{"/boundaries", boundaries, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  const MunitSuite suite = {"/ffi/x509-crl-prepare", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
