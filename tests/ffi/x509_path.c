/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ffi.h>
#include "test_util.h"
#include <stdlib.h>

TC_TEST(boundaries)
{
  size_t counts[] = {16, 16, 64, 8, 32, 64, 64, 16, 16, 4};
  size_t bytes = 0;
  munit_assert_size(TC_FFI_x509_path_workspace_alignment(), >, 0);
  munit_assert_int(TC_FFI_x509_path_workspace_size(counts, 9, &bytes), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_x509_path_workspace_size(counts, 10, counts), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_x509_path_workspace_size(counts, 10, &bytes), ==, TC_FFI_OK);
  munit_assert_size(bytes, >, 0);
  uint8_t* data = calloc(bytes, 1);
  munit_assert_not_null(data);
  TC_FFI_workspace storage = {data, bytes - 1};
  munit_assert_int(TC_FFI_x509_path_workspace_init(&storage, counts, 10), ==, TC_FFI_LIMIT);
  storage.capacity = bytes;
  munit_assert_int(TC_FFI_x509_path_workspace_init(&storage, counts, 10), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_x509_path_workspace_init(&storage, (const size_t*)data, 10), ==,
                   TC_FFI_ARGUMENT);
  counts[2] = SIZE_MAX;
  munit_assert_int(TC_FFI_x509_path_workspace_size(counts, 10, &bytes), ==, TC_FFI_LIMIT);
  free(data);
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {{"/boundaries", boundaries, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  const MunitSuite suite = {"/ffi/x509-path", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
