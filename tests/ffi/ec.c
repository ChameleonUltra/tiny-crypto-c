/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ec.h>
#include <tiny_crypto/ffi.h>
#include "test_util.h"
#include <string.h>

TC_TEST(key_operations)
{
  TC_EC_workspace scratch;
  TC_FFI_workspace workspace = {&scratch, sizeof scratch};
  uint8_t scalar[32] = {0}, key[65] = {0}, secret[32] = {0};
  const TC_FFI_bytes input = {scalar, sizeof scalar}, peer = {key, sizeof key}, none = {NULL, 0};
  const TC_FFI_workspace point = {key, sizeof key}, empty = {NULL, 0};
  TC_FFI_workspace output = {secret, sizeof secret};
  const uint32_t curve = TC_FFI_P256;
  scalar[31] = 1;
  munit_assert_size(TC_FFI_ec_point_size(curve), ==, sizeof key);
  munit_assert_size(TC_FFI_ec_point_workspace_size(curve), ==, sizeof scratch);
  munit_assert_uint32(TC_FFI_ec_point_work(curve, TC_FFI_EC_POINT_ADD), ==, 0);
  uint32_t budget = TC_FFI_ec_point_work(curve, TC_FFI_EC_PUBLIC_KEY);
  munit_assert_uint32(budget, >, 0);
  munit_assert_int(
      TC_FFI_ec_point(curve, TC_FFI_EC_PUBLIC_KEY, input, peer, point, &workspace, &budget), ==,
      TC_FFI_ARGUMENT);
  munit_assert_int(
      TC_FFI_ec_point(curve, TC_FFI_EC_PUBLIC_KEY, input, none, point, &workspace, &budget), ==,
      TC_FFI_OK);
  munit_assert_uint32(budget, ==, 0);
  budget = TC_FFI_ec_point_work(curve, TC_FFI_EC_VALIDATE);
  munit_assert_int(
      TC_FFI_ec_point(curve, TC_FFI_EC_VALIDATE, peer, none, point, &workspace, &budget), ==,
      TC_FFI_ARGUMENT);
  munit_assert_int(
      TC_FFI_ec_point(curve, TC_FFI_EC_VALIDATE, peer, none, empty, &workspace, &budget), ==,
      TC_FFI_OK);
  munit_assert_uint32(budget, ==, 0);
  const uint32_t cost = TC_FFI_ec_point_work(curve, TC_FFI_EC_ECDH);
  munit_assert_uint32(cost, >, 0);
  budget = cost - 1;
  munit_assert_int(TC_FFI_ec_point(curve, TC_FFI_EC_ECDH, input, peer, output, &workspace, &budget),
                   ==, TC_FFI_LIMIT);
  munit_assert_uint32(budget, ==, cost - 1);
  budget = cost;
  output.capacity--;
  munit_assert_int(TC_FFI_ec_point(curve, TC_FFI_EC_ECDH, input, peer, output, &workspace, &budget),
                   ==, TC_FFI_LIMIT);
  output.capacity++;
  munit_assert_true(tc_test_all_zero(secret, sizeof secret));
  munit_assert_int(TC_FFI_ec_point(curve, TC_FFI_EC_ECDH, input, peer, point, &workspace, &budget),
                   ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_ec_point(curve, TC_FFI_EC_ECDH, input, peer, output, &workspace, &budget),
                   ==, TC_FFI_OK);
  munit_assert_memory_equal(sizeof secret, secret, key + 1);
  munit_assert_uint32(budget, ==, 0);
  munit_assert_true(tc_test_all_zero(&scratch, sizeof scratch));
  key[0] = 2;
  budget = TC_FFI_ec_point_work(curve, TC_FFI_EC_VALIDATE);
  munit_assert_int(
      TC_FFI_ec_point(curve, TC_FFI_EC_VALIDATE, peer, none, empty, &workspace, &budget), ==,
      TC_FFI_INVALID);
  munit_assert_uint32(budget, ==, 0);
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {
      {"/key-operations", key_operations, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  const MunitSuite suite = {"/ffi/ec", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
