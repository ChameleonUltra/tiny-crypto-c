/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ffi.h>
#include <tiny_crypto/x509_trust_anchor.h>
#include "test_util.h"
#include <string.h>

/* Two TrustAnchorInfo records with different key IDs and no certPath. */
static const uint8_t list[] = {
    0x30, 42,   0xa2, 19,   0x30, 17,   0x30, 12,   0x30, 5, 6, 3,  42, 3, 4, 3, 3, 0, 1, 2, 4, 1,
    1,    0xa2, 19,   0x30, 17,   0x30, 12,   0x30, 5,    6, 3, 42, 3,  4, 3, 3, 0, 1, 2, 4, 1, 2};
static const TC_FFI_limits limits = {256, 256, 128, 16};
enum { width = TC_FFI_X509_TRUST_ANCHOR_ENTRIES };

TC_TEST(records)
{
  const TC_FFI_bytes input = {list, sizeof list};
  size_t layout[2 * width], count = 0;
  munit_assert_int(TC_FFI_x509_trust_anchors_read(input, limits, layout, 2 * width, &count), ==,
                   TC_FFI_OK);
  munit_assert_size(count, ==, 2);
  for (size_t i = 0; i < count; ++i) {
    const size_t* row = layout + i * width;
    for (size_t j = 0; j < 30; j += 2) {
      if (j == 2 || j == 6 || j == 18)
        continue;
      munit_assert_size(row[j], ==, SIZE_MAX);
      munit_assert_size(row[j + 1], ==, 0);
    }
    munit_assert_size(row[2], ==, 12 + i * 21);
    munit_assert_size(row[3], ==, 3);
    munit_assert_size(row[6], ==, 18 + i * 21);
    munit_assert_size(row[7], ==, 2);
    munit_assert_size(row[18], ==, 22 + i * 21);
    munit_assert_size(row[19], ==, 1);
    munit_assert_size(row[30], ==, TC_KEY_UNKNOWN);
    munit_assert_size(row[37], ==, 0);
    munit_assert_size(row[38], ==, 1);
  }
  return MUNIT_OK;
}

TC_TEST(reject_partial)
{
  uint8_t copy[sizeof list];
  memcpy(copy, list, sizeof list);
  TC_FFI_bytes input = {copy, sizeof copy};
  size_t layout[2 * width], count = 99;
  munit_assert_int(TC_FFI_x509_trust_anchors_read(input, limits, layout, 2 * width - 1, &count), ==,
                   TC_FFI_LIMIT);
  munit_assert_size(count, ==, 99);
  munit_assert_int(TC_FFI_x509_trust_anchors_read(input, limits, layout, 2 * width, layout), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_x509_trust_anchors_read(input, limits, layout, SIZE_MAX, &count), ==,
                   TC_FFI_ARGUMENT);
  copy[sizeof copy - 3] = 5;
  munit_assert_int(TC_FFI_x509_trust_anchors_read(input, limits, layout, 2 * width, &count), ==,
                   TC_FFI_INVALID);
  munit_assert_size(count, ==, 99);
  input.data = (const uint8_t*)&count;
  input.length = sizeof count;
  munit_assert_int(TC_FFI_x509_trust_anchors_read(input, limits, layout, 2 * width, &count), ==,
                   TC_FFI_ARGUMENT);
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {
      {"/records", records, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/reject-partial", reject_partial, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  const MunitSuite suite = {"/ffi/x509-trust-anchors", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
