/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ffi.h>
#include <tiny_crypto/piv_cbeff.h>
#include "test_util.h"
#include <string.h>

TC_TEST(envelope)
{
  uint8_t bytes[134] = {3, 0x0d, 0, 0, 0, 44, 0, 2, 0, 0x1b, 2, 1};
  const uint8_t record[] = {
#include "../piv/fingerprint.inc"
  };
  const uint8_t timestamp[] = {20, 24, 2, 29, 12, 30, 0, 'Z'};
  for (size_t i = 12; i <= 28; i += sizeof timestamp)
    memcpy(bytes + i, timestamp, sizeof timestamp);
  bytes[38] = 8;
  bytes[39] = 0x80;
  bytes[40] = 254;
  memcpy(bytes + 41, "TEST", 4);
  memcpy(bytes + 88, record, sizeof record);
  const TC_FFI_bytes input = {bytes, sizeof bytes};
  size_t row[TC_FFI_PIV_CBEFF_METADATA_ENTRIES];
  const size_t spans[] = {0, 132, 88, 44, 132, 2, 59, 25};
  munit_assert_int(TC_FFI_piv_cbeff_read(input, row, 8), ==, TC_FFI_OK);
  munit_assert_memory_equal(sizeof spans, spans, row);
  const TC_FFI_bytes payload = {input.data + row[2], row[3]};
  munit_assert_int(TC_FFI_piv_fingerprint_read(payload, row, 6), ==, TC_FFI_OK);
  const size_t fingerprint[] = {1, 2, 0x8001, 256, 256, 2};
  munit_assert_memory_equal(sizeof fingerprint, fingerprint, row);
  munit_assert_int(TC_FFI_piv_cbeff_metadata_read(input, row, 26), ==, TC_FFI_OK);
  const size_t metadata[] = {41, 4,    27, 513, 8,  128, 0, 0,    2024, 2,  29, 12, 30,
                             0,  2024, 2,  29,  12, 30,  0, 2024, 2,    29, 12, 30, 0};
  munit_assert_memory_equal(sizeof metadata, metadata, row);
  bytes[40] = 101;
  munit_assert_int(TC_FFI_piv_cbeff_metadata_read(input, row, 26), ==, TC_FFI_INVALID);
  munit_assert_int(TC_FFI_piv_cbeff_metadata_read(input, row, 25), ==, TC_FFI_LIMIT);
  bytes[5]--;
  munit_assert_int(TC_FFI_piv_cbeff_read(input, row, 8), ==, TC_FFI_INVALID);
  bytes[88] = 0;
  munit_assert_int(TC_FFI_piv_fingerprint_read(payload, row, 6), ==, TC_FFI_INVALID);
  munit_assert_memory_equal(sizeof metadata, metadata, row);
  uint32_t format = UINT32_MAX;
  munit_assert_int(TC_FFI_piv_cbeff_format_identify(27, 513, 8, 128, &format), ==, TC_FFI_OK);
  munit_assert_uint(format, ==, TC_PIV_CBEFF_FINGERPRINT_TEMPLATE);
  munit_assert_int(TC_FFI_piv_cbeff_format_identify(27, 513, 8, 384, &format), ==, TC_FFI_ARGUMENT);
  munit_assert_uint(format, ==, TC_PIV_CBEFF_FINGERPRINT_TEMPLATE);
  munit_assert_int(TC_FFI_piv_cbeff_format_identify(27, 513, 8, 0, &format), ==, TC_FFI_OK);
  munit_assert_uint(format, ==, TC_PIV_CBEFF_FORMAT_UNKNOWN);
  return MUNIT_OK;
}

TC_TEST(images)
{
  uint8_t bytes[] = {
#include "../piv/face.inc"
  };
  const TC_FFI_bytes input = {bytes, sizeof bytes};
  size_t row[TC_FFI_PIV_FACE_IMAGE_ENTRIES];
  munit_assert_int(TC_FFI_piv_face_read(input, 0, row, 1), ==, TC_FFI_OK);
  munit_assert_size(row[0], ==, 1);
  munit_assert_int(TC_FFI_piv_face_image_read(input, 0, 0, row, 11), ==, TC_FFI_OK);
  const size_t expected[] = {46, 4, 0, 421, 600, 0, 0, 1, 0, 1, 2};
  munit_assert_memory_equal(sizeof expected, expected, row);
  munit_assert_int(TC_FFI_piv_face_image_read(input, 0, 1, row, 11), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_piv_face_image_read(input, 0, 0, row, 10), ==, TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_piv_face_read(input, 2, row, 1), ==, TC_FFI_ARGUMENT);
  bytes[40] = 0;
  munit_assert_int(TC_FFI_piv_face_image_read(input, 0, 0, row, 11), ==, TC_FFI_INVALID);
  munit_assert_memory_equal(sizeof expected, expected, row);
  bytes[40] = 1;
  bytes[27] = bytes[34] = 0;
  bytes[37] = 18;
  munit_assert_int(TC_FFI_piv_face_read(input, 0, row, 1), ==, TC_FFI_INVALID);
  munit_assert_int(TC_FFI_piv_face_image_read(input, 1, 0, row, 11), ==, TC_FFI_OK);
  munit_assert_size(row[3], ==, 274);
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {{"/envelope", envelope, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {"/images", images, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  const MunitSuite suite = {"/ffi/piv-biometric", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
