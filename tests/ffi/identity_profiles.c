/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/common.h>
#include <tiny_crypto/ffi.h>
#include "identity_fixture.h"
#include "test_util.h"

/* Check the public operations with independently selected native readers.
 * Compare against the entire expected mask so a missing bit fails the test. */
TC_TEST(selected_identity_operations)
{
  const int read =
      TC_CREDENTIAL_FORMAT_OPERATIONS == (TC_FORMAT_OP_AAMVA_SUBFILE | TC_FORMAT_OP_TWIC_UUID_READ);
  const int write =
      TC_CREDENTIAL_FORMAT_OPERATIONS ==
      (TC_FORMAT_OP_AAMVA_FIELD | TC_FORMAT_OP_TWIC_UUID_WRITE | TC_FORMAT_OP_TWIC_UUID_MATCH);
  const int match =
      TC_CREDENTIAL_FORMAT_OPERATIONS == (TC_FORMAT_OP_FASCN_READ | TC_FORMAT_OP_TWIC_UUID_MATCH);
  munit_assert_true(read || write || match);

  static const uint8_t payload[] = "@\n\x1e\rANSI 123456100001DL00310007DLDAQ1\r";
  const TC_FFI_bytes wire = {payload, sizeof payload - 1};
  const TC_FFI_bytes subfile = {payload + 31, 7};
  const TC_FFI_bytes dl = {(const uint8_t*)"DL", 2};
  const TC_FFI_bytes daq = {(const uint8_t*)"DAQ", 3};
  size_t offset = SIZE_MAX, length = SIZE_MAX;
  munit_assert_int(TC_FFI_aamva_subfile_find(wire, dl, &offset, &length), ==,
                   read ? TC_FFI_OK : TC_FFI_UNSUPPORTED);
  munit_assert_size(offset, ==, read ? 31 : SIZE_MAX);
  munit_assert_size(length, ==, read ? 7 : SIZE_MAX);
  offset = length = SIZE_MAX;
  munit_assert_int(TC_FFI_aamva_field_find(subfile, daq, &offset, &length), ==,
                   write ? TC_FFI_OK : TC_FFI_UNSUPPORTED);
  munit_assert_size(offset, ==, write ? 5 : SIZE_MAX);
  munit_assert_size(length, ==, write ? 1 : SIZE_MAX);

  const TC_FFI_bytes encoded = {test_uuid, sizeof test_uuid};
  const TC_FFI_bytes fascn = {test_card_fascn, sizeof test_card_fascn};
  uint64_t number = 0;
  uint32_t matched = 2;
  uint8_t bytes[sizeof test_uuid] = {0};
  const TC_FFI_workspace output = {bytes, sizeof bytes};
  munit_assert_int(TC_FFI_twic_uuid_read(encoded, &number), ==,
                   read ? TC_FFI_OK : TC_FFI_UNSUPPORTED);
  munit_assert_uint64(number, ==, read ? test_uuid_number : 0);
  munit_assert_int(TC_FFI_twic_uuid_write(test_uuid_number, output), ==,
                   write ? TC_FFI_OK : TC_FFI_UNSUPPORTED);
  for (size_t i = 0; i < sizeof test_uuid; ++i)
    munit_assert_uint8(bytes[i], ==, write ? test_uuid[i] : 0);
  munit_assert_int(TC_FFI_twic_uuid_match(encoded, fascn, &matched), ==,
                   match ? TC_FFI_OK : TC_FFI_UNSUPPORTED);
  munit_assert_uint32(matched, ==, match ? 1 : 2);
  return MUNIT_OK;
}

int main(int argc, char* argv[MUNIT_ARRAY_PARAM(argc + 1)])
{
  static MunitTest tests[] = {
      {"/selectors", selected_identity_operations, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  const MunitSuite suite = {"/ffi/identity", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
