/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <string.h>
#include <tiny_crypto/ec.h>
#include "munit.h"
#include "test_util.h"
#include "point_vectors.h"

/* ICAO Doc 9303 Part 11, Appendix G.1. */
static const uint8_t generator[] = {
    0x04, 0x8b, 0xd2, 0xae, 0xb9, 0xcb, 0x7e, 0x57, 0xcb, 0x2c, 0x4b, 0x48, 0x2f,
    0xfc, 0x81, 0xb7, 0xaf, 0xb9, 0xde, 0x27, 0xe1, 0xe3, 0xbd, 0x23, 0xc2, 0x3a,
    0x44, 0x53, 0xbd, 0x9a, 0xce, 0x32, 0x62, 0x54, 0x7e, 0xf8, 0x35, 0xc3, 0xda,
    0xc4, 0xfd, 0x97, 0xf8, 0x46, 0x1a, 0x14, 0x61, 0x1d, 0xc9, 0xc2, 0x77, 0x45,
    0x13, 0x2d, 0xed, 0x8e, 0x54, 0x5c, 0x1d, 0x54, 0xc7, 0x2f, 0x04, 0x69, 0x97};
static const uint8_t order[] = {0xa9, 0xfb, 0x57, 0xdb, 0xa1, 0xee, 0xa9, 0xbc, 0x3e, 0x66, 0x0a,
                                0x90, 0x9d, 0x83, 0x8d, 0x71, 0x8c, 0x39, 0x7a, 0xa3, 0xb5, 0x61,
                                0xa6, 0xf7, 0x90, 0x1e, 0x0e, 0x82, 0x97, 0x48, 0x56, 0xa7};
static const uint8_t nonce[] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                0x00, 0x00, 0x00, 0x00, 0x00, 0x3f, 0x00, 0xc4, 0xd3, 0x9d, 0x15,
                                0x3f, 0x2b, 0x2a, 0x21, 0x4a, 0x07, 0x8d, 0x89, 0x9b, 0x22};
static const uint8_t mapping_shared[] = {
    0x04, 0x60, 0x33, 0x2e, 0xf2, 0x45, 0x0b, 0x5d, 0x24, 0x7e, 0xf6, 0xd3, 0x86,
    0x83, 0x97, 0xd3, 0x98, 0x85, 0x2e, 0xd6, 0xe8, 0xca, 0xf6, 0xff, 0xee, 0xf6,
    0xbf, 0x85, 0xca, 0x57, 0x05, 0x7f, 0xd5, 0x08, 0x40, 0xca, 0x74, 0x15, 0xba,
    0xf3, 0xe4, 0x3b, 0xd4, 0x14, 0xd3, 0x5a, 0xa4, 0x60, 0x8b, 0x93, 0xa2, 0xca,
    0xf3, 0xa4, 0xe3, 0xea, 0x4e, 0x82, 0xc9, 0xc1, 0x3d, 0x03, 0xeb, 0x71, 0x81};
static const uint8_t terminal_mapping_private[] = {
    0x7f, 0x4e, 0xf0, 0x7b, 0x9e, 0xa8, 0x2f, 0xd7, 0x8a, 0xd6, 0x89, 0xb3, 0x8d, 0x0b, 0xc7, 0x8c,
    0xf2, 0x1f, 0x24, 0x9d, 0x95, 0x3b, 0xc4, 0x6f, 0x4c, 0x6e, 0x19, 0x25, 0x9c, 0x01, 0x0f, 0x99};
static const uint8_t chip_mapping_public[] = {
    0x04, 0x82, 0x4f, 0xba, 0x91, 0xc9, 0xcb, 0xe2, 0x6b, 0xef, 0x53, 0xa0, 0xeb,
    0xe7, 0x34, 0x2a, 0x3b, 0xf1, 0x78, 0xce, 0xa9, 0xf4, 0x5d, 0xe0, 0xb7, 0x0a,
    0xa6, 0x01, 0x65, 0x1f, 0xba, 0x3f, 0x57, 0x30, 0xd8, 0xc8, 0x79, 0xaa, 0xa9,
    0xc9, 0xf7, 0x39, 0x91, 0xe6, 0x1b, 0x58, 0xf4, 0xd5, 0x2e, 0xb8, 0x7a, 0x0a,
    0x0c, 0x70, 0x9a, 0x49, 0xdc, 0x63, 0x71, 0x93, 0x63, 0xcc, 0xd1, 0x3c, 0x54};
/* Inverse of the published generator, (x, p - y). */
static const uint8_t inverse[] = {0x04, 0x8b, 0xd2, 0xae, 0xb9, 0xcb, 0x7e, 0x57, 0xcb, 0x2c, 0x4b,
                                  0x48, 0x2f, 0xfc, 0x81, 0xb7, 0xaf, 0xb9, 0xde, 0x27, 0xe1, 0xe3,
                                  0xbd, 0x23, 0xc2, 0x3a, 0x44, 0x53, 0xbd, 0x9a, 0xce, 0x32, 0x62,
                                  0x55, 0x7c, 0x5f, 0xa5, 0xde, 0x13, 0xe4, 0xbe, 0xa6, 0x6d, 0xc4,
                                  0x76, 0x89, 0x22, 0x6f, 0xa8, 0xab, 0xc4, 0xb1, 0x10, 0xa7, 0x38,
                                  0x91, 0xd3, 0xc3, 0xf5, 0xf3, 0x55, 0xf0, 0x69, 0xe9, 0xe0};

#define INPUT(a) ((TC_bytes){a, sizeof(a)})
#define OUTPUT(a) ((TC_buffer){a, sizeof(a)})

static const TC_EC_curve curve = TC_EC_BRAINPOOL_P256;

TC_TEST(test_mapping)
{
  TC_EC_workspace workspace;
  TC_work_budget work = {UINT32_MAX};
  uint8_t shared[65], scaled[65], mapped[65], point[66];
  const uint32_t mul = TC_EC_operation_work(curve, TC_EC_OPERATION_POINT_MULTIPLY);
  const uint32_t add = TC_EC_operation_work(curve, TC_EC_OPERATION_POINT_ADD);
  munit_assert_uint32(mul, ==, 513);
  munit_assert_uint32(add, ==, 258);
  munit_assert_int(TC_EC_point_multiply(curve, INPUT(terminal_mapping_private),
                                        INPUT(chip_mapping_public), OUTPUT(shared), &workspace,
                                        &work),
                   ==, TC_EC_OK);
  munit_assert_memory_equal(sizeof shared, mapping_shared, shared);
  munit_assert_int(TC_EC_point_multiply(curve, INPUT(nonce), INPUT(generator), OUTPUT(scaled),
                                        &workspace, &work),
                   ==, TC_EC_OK);
  munit_assert_int(
      TC_EC_point_add(curve, INPUT(scaled), INPUT(shared), OUTPUT(mapped), &workspace, &work), ==,
      TC_EC_OK);
  munit_assert_memory_equal(sizeof mapped, mapped_generator, mapped);
  munit_assert_true(tc_test_all_zero(&workspace, sizeof workspace));
  point[65] = 0xa5;
  munit_assert_int(TC_EC_point_multiply(curve, INPUT(terminal_private), INPUT(mapped),
                                        OUTPUT(point), &workspace, &work),
                   ==, TC_EC_OK);
  munit_assert_memory_equal(sizeof terminal_public, terminal_public, point);
  munit_assert_uint8(point[65], ==, 0xa5);
  munit_assert_uint32(work.remaining, ==, UINT32_MAX - 3 * mul - add);
  munit_assert_true(tc_test_all_zero(&workspace, sizeof workspace));
  return MUNIT_OK;
}

TC_TEST(test_equal_and_inverse)
{
  TC_EC_workspace workspace;
  TC_work_budget work = {513 + 2 * 258};
  uint8_t two[32] = {0}, twice[65], sum[65];
  two[31] = 2;
  const TC_bytes g = INPUT(generator);
  munit_assert_int(TC_EC_point_multiply(curve, INPUT(two), g, OUTPUT(twice), &workspace, &work), ==,
                   TC_EC_OK);
  munit_assert_int(TC_EC_point_add(curve, g, g, OUTPUT(sum), &workspace, &work), ==, TC_EC_OK);
  munit_assert_memory_equal(sizeof sum, twice, sum);
  munit_assert_int(TC_EC_point_add(curve, g, INPUT(inverse), OUTPUT(sum), &workspace, &work), ==,
                   TC_EC_INVALID);
  munit_assert_memory_equal(sizeof sum, twice, sum);
  munit_assert_uint32(work.remaining, ==, 0);
  munit_assert_true(tc_test_all_zero(&workspace, sizeof workspace));
  return MUNIT_OK;
}

typedef TC_EC_result (*point_fn)(TC_EC_curve, TC_bytes, TC_bytes, TC_buffer, TC_EC_workspace*,
                                 TC_work_budget*);

static void check_failures(point_fn op, TC_EC_operation operation, TC_bytes first, TC_bytes invalid)
{
  TC_EC_workspace workspace;
  memset(&workspace, 0xa5, sizeof workspace);
  const uint32_t cost = TC_EC_operation_work(curve, operation);
  TC_work_budget work = {cost - 1};
  const TC_bytes g = INPUT(generator);
  uint8_t output[65], bad[65];
  memset(output, 0xa5, sizeof output);
  const TC_buffer out = OUTPUT(output);
  const TC_bytes missing = {NULL, 1};
  munit_assert_uint32(TC_EC_operation_work(TC_EC_UNKNOWN, operation), ==, 0);
  munit_assert_int(op(TC_EC_UNKNOWN, first, g, out, &workspace, &work), ==, TC_EC_UNSUPPORTED);
  munit_assert_int(op(curve, first, g, out, NULL, &work), ==, TC_EC_ARGUMENT);
  munit_assert_int(op(curve, first, g, out, &workspace, NULL), ==, TC_EC_ARGUMENT);
  munit_assert_int(op(curve, missing, g, out, &workspace, &work), ==, TC_EC_ARGUMENT);
  munit_assert_int(op(curve, first, missing, out, &workspace, &work), ==, TC_EC_ARGUMENT);
  munit_assert_int(op(curve, first, g, (TC_buffer){NULL, 65}, &workspace, &work), ==,
                   TC_EC_ARGUMENT);
  munit_assert_int(op(curve, INPUT(output), g, out, &workspace, &work), ==, TC_EC_ARGUMENT);
  munit_assert_int(op(curve, first, INPUT(output), out, &workspace, &work), ==, TC_EC_ARGUMENT);
  munit_assert_int(op(curve, first, g, (TC_buffer){(uint8_t*)&workspace, 65}, &workspace, &work),
                   ==, TC_EC_ARGUMENT);
  munit_assert_int(op(curve, first, g, (TC_buffer){(uint8_t*)&work, 65}, &workspace, &work), ==,
                   TC_EC_ARGUMENT);
  munit_assert_int(op(curve, (TC_bytes){first.data, first.length - 1}, g, out, &workspace, &work),
                   ==, TC_EC_INVALID);
  munit_assert_int(op(curve, first, (TC_bytes){g.data, 64}, out, &workspace, &work), ==,
                   TC_EC_INVALID);
  memcpy(bad, g.data, 65);
  bad[0] = 2;
  munit_assert_int(op(curve, first, INPUT(bad), out, &workspace, &work), ==, TC_EC_INVALID);
  munit_assert_int(op(curve, first, g, out, &workspace, &work), ==, TC_EC_LIMIT);
  munit_assert_uint32(work.remaining, ==, cost - 1);
  work.remaining = cost;
  munit_assert_int(op(curve, first, g, (TC_buffer){output, 64}, &workspace, &work), ==,
                   TC_EC_LIMIT);
  munit_assert_uint32(work.remaining, ==, cost);
  munit_assert_true(tc_test_all_value(&workspace, sizeof workspace, 0xa5));
  munit_assert_int(op(curve, invalid, g, out, &workspace, &work), ==, TC_EC_INVALID);
  munit_assert_true(tc_test_all_zero(&workspace, sizeof workspace));
  munit_assert_uint32(work.remaining, ==, 0);
  memset(bad, 0xff, 65);
  bad[0] = 4;
  work.remaining = cost;
  munit_assert_int(op(curve, first, INPUT(bad), out, &workspace, &work), ==, TC_EC_INVALID);
  munit_assert_true(tc_test_all_zero(&workspace, sizeof workspace));
  munit_assert_uint32(work.remaining, ==, 0);
  munit_assert_true(tc_test_all_value(output, sizeof output, 0xa5));
}

TC_TEST(test_failures)
{
  uint8_t off_curve[65] = {4}, zero[32] = {0}, output[65];
  check_failures(TC_EC_point_add, TC_EC_OPERATION_POINT_ADD, INPUT(generator), INPUT(off_curve));
  check_failures(TC_EC_point_multiply, TC_EC_OPERATION_POINT_MULTIPLY, INPUT(nonce), INPUT(order));
  TC_EC_workspace workspace;
  TC_work_budget work = {513};
  memset(output, 0xa5, sizeof output);
  munit_assert_int(
      TC_EC_point_multiply(curve, INPUT(zero), INPUT(generator), OUTPUT(output), &workspace, &work),
      ==, TC_EC_INVALID);
  munit_assert_true(tc_test_all_value(output, sizeof output, 0xa5));
  munit_assert_true(tc_test_all_zero(&workspace, sizeof workspace));
  return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/mapping", test_mapping, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/equal-and-inverse", test_equal_and_inverse, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/failures", test_failures, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/ec/points", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
int main(int argc, char* argv[])
{
  return munit_suite_main(&suite, NULL, argc, argv);
}
