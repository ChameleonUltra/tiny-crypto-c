/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <stdio.h>
#include <string.h>
#include <tiny_crypto/hash.h>
#include <tiny_crypto/pbkdf2.h>
#include "cavp.h"
#include "munit.h"
#include "test_util.h"

typedef TC_status (*derive_fn)(TC_bytes, TC_bytes, uint32_t, uint32_t, TC_buffer);

struct family {
  derive_fn derive;
  size_t digest;
  const char* multiblock;
  const char* empty;
  const char* long_password;
};

/* Independent references from Python hashlib.pbkdf2_hmac. */
static const struct family families[] = {
#if TC_ENABLE_SHA1
    {TC_PBKDF2_HMAC_SHA1_derive_bounded, TC_SHA1_DIGESTLEN,
     "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957cae9313626", "1e437a1c79d75be61e91141d",
     "7e82c29761e41a06f0cfa19a1bcbf8b9"},
#endif
#if TC_ENABLE_SHA224
    {TC_PBKDF2_HMAC_SHA224_derive_bounded, TC_SHA224_DIGESTLEN,
     "93200ffa96c5776d38fa10abdf8f5bfc0054b9718513df472d2331d2d1e66a3f97",
     "107246fb539a69ada4333322", "024662878d8b4e9a23e215b7faf835a4"},
#endif
#if TC_ENABLE_SHA256
    {TC_PBKDF2_HMAC_SHA256_derive_bounded, TC_SHA256_DIGESTLEN,
     "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43830651afcb",
     "f7ce0b653d2d72a4108cf5ab", "be27ae788e841ef443eed38618ee4f08"},
#endif
#if TC_ENABLE_SHA384
    {TC_PBKDF2_HMAC_SHA384_derive_bounded, TC_SHA384_DIGESTLEN,
     "54f775c6d790f21930459162fc535dbf04a939185127016a04176a0730c6f1f4fb48832ad1261baa"
     "dd2cedd50814b1c806ad1bbf43",
     "4bb042a5c28cee6f66f991c7", "984985c6de16e582b7e8a58ba52b5722"},
#endif
#if TC_ENABLE_SHA512
    {TC_PBKDF2_HMAC_SHA512_derive_bounded, TC_SHA512_DIGESTLEN,
     "e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713f18aefdb866d53cf76cab2868a39b9f"
     "7840edce4fef5a82be67335c77a6068e04112754f27ccf4e473e311ad8",
     "6d2ecbbbfb2e6dcd7056faf9", "d7b286745270554ae2a31c47a72fbfc8"},
#endif
};

static void check_vector(derive_fn derive, TC_bytes password, TC_bytes salt, uint32_t iterations,
                         const char* reference)
{
  uint8_t expected[256], output[257];
  const size_t length = tc_test_hex(reference, expected, sizeof expected);
  munit_assert_size(length, ==, strlen(reference) / 2);
  memset(output, 0xa5, sizeof output);
  munit_assert_int(derive(password, salt, iterations, UINT32_MAX, (TC_buffer){output, length}), ==,
                   TC_OK);
  munit_assert_memory_equal(length, expected, output);
  munit_assert_uint8(output[length], ==, 0xa5);
}

#define LITERAL(s) ((TC_bytes){(const uint8_t*)(s), sizeof(s) - 1})

TC_TEST(test_vectors)
{
  uint8_t data[129];
  tc_test_fill_incrementing(data, sizeof data);
  const TC_bytes empty = {NULL, 0};
  for (size_t i = 0; i < sizeof families / sizeof families[0]; ++i) {
    const struct family* f = &families[i];
    check_vector(f->derive, LITERAL("password"), LITERAL("salt"), 2, f->multiblock);
    check_vector(f->derive, empty, empty, 1, f->empty);
    check_vector(f->derive, (TC_bytes){data, sizeof data}, (TC_bytes){data, 123}, 3,
                 f->long_password);
  }
#if TC_ENABLE_SHA1
  /* RFC 6070 section 2, including binary inputs and a partial second block. */
  check_vector(TC_PBKDF2_HMAC_SHA1_derive_bounded, LITERAL("password"), LITERAL("salt"), 1,
               "0c60c80f961f0e71f3a9b524af6012062fe037a6");
  check_vector(TC_PBKDF2_HMAC_SHA1_derive_bounded, LITERAL("passwordPASSWORDpassword"),
               LITERAL("saltSALTsaltSALTsaltSALTsaltSALTsalt"), 4096,
               "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038");
  check_vector(TC_PBKDF2_HMAC_SHA1_derive_bounded, LITERAL("pass\0word"), LITERAL("sa\0lt"), 4096,
               "56fa6aa75548099dcc37d7f03425e0c3");
#endif
#if TC_ENABLE_SHA256
  /* RFC 7914 section 11, two complete HMAC-SHA-256 blocks. */
  check_vector(TC_PBKDF2_HMAC_SHA256_derive_bounded, LITERAL("passwd"), LITERAL("salt"), 1,
               "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
               "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783");

  /* Check the carry into the next byte of INT(i) against hashlib. */
  uint8_t blocks[256 * TC_SHA256_DIGESTLEN], last[TC_SHA256_DIGESTLEN];
  munit_assert_size(tc_test_hex("44fdbdb796bc528a2b2c935b8d1aa6dd6e835d9d408a73e9df7193d20132092f",
                                last, sizeof last),
                    ==, sizeof last);
  munit_assert_int(TC_PBKDF2_HMAC_SHA256_derive_bounded(LITERAL("password"), LITERAL("salt"), 1,
                                                        256, (TC_buffer){blocks, sizeof blocks}),
                   ==, TC_OK);
  munit_assert_memory_equal(sizeof last, blocks + sizeof blocks - sizeof last, last);
#endif
  return MUNIT_OK;
}

#if TC_ENABLE_SHA224
/* The PBKDF 1.0 prompt contains one SHA2-224 group. The adapter checks
 * group and case IDs and sends one ASCII record per case. */
TC_TEST(test_acvp)
{
  char line[1024], password_hex[129], salt_hex[129], reference[513];
  uint8_t password[64], salt[64];
  unsigned count = 0;
  while (fgets(line, sizeof line, stdin)) {
    unsigned iterations;
    char extra;
    munit_assert_int(sscanf(line, "%u %128s %128s %512s %c", &iterations, password_hex, salt_hex,
                            reference, &extra),
                     ==, 4);
    const size_t password_len = tc_test_hex(password_hex, password, sizeof password);
    const size_t salt_len = tc_test_hex(salt_hex, salt, sizeof salt);
    munit_assert_size(password_len * 2, ==, strlen(password_hex));
    munit_assert_size(salt_len * 2, ==, strlen(salt_hex));
    munit_assert_uint(iterations, <=, 10000);
    check_vector(TC_PBKDF2_HMAC_SHA224_derive_bounded, (TC_bytes){password, password_len},
                 (TC_bytes){salt, salt_len}, iterations, reference);
    ++count;
  }
  munit_assert_true(feof(stdin));
  munit_assert_uint(count, ==, 50);
  return MUNIT_OK;
}
#endif

TC_TEST(test_work_limit)
{
  const TC_bytes empty = {NULL, 0};
  uint8_t data[65];
  for (size_t i = 0; i < sizeof families / sizeof families[0]; ++i) {
    const struct family* f = &families[i];
    const TC_buffer two = {data, f->digest + 1};
    memset(data, 0x5a, sizeof data);
    munit_assert_int(f->derive(empty, empty, 1, 0, two), ==, TC_RESULT_LIMIT);
    munit_assert_int(f->derive(empty, empty, 3, 5, two), ==, TC_RESULT_LIMIT);
    munit_assert_int(f->derive(empty, empty, UINT32_MAX, UINT32_MAX, two), ==, TC_RESULT_LIMIT);
    munit_assert_true(tc_test_all_value(data, sizeof data, 0x5a));
    munit_assert_int(f->derive(empty, empty, 3, 6, two), ==, TC_OK);
    munit_assert_int(f->derive(empty, empty, 3, 3, (TC_buffer){data, f->digest}), ==, TC_OK);
  }
  return MUNIT_OK;
}

TC_TEST(test_arguments)
{
  uint8_t data[16];
  memset(data, 0x5a, sizeof data);
  const TC_bytes empty = {NULL, 0}, missing = {NULL, 1}, left = {data, 5}, right = {data + 11, 5};
  const TC_buffer output = {data + 4, 8};
  for (size_t i = 0; i < sizeof families / sizeof families[0]; ++i) {
    derive_fn derive = families[i].derive;
    munit_assert_int(derive(empty, empty, 0, 0, output), ==, TC_ERROR);
    munit_assert_int(derive(missing, empty, 1, 1, output), ==, TC_ERROR);
    munit_assert_int(derive(empty, missing, 1, 1, output), ==, TC_ERROR);
    munit_assert_int(derive(left, empty, 1, 1, output), ==, TC_ERROR);
    munit_assert_int(derive(empty, right, 1, 1, output), ==, TC_ERROR);
    munit_assert_int(derive(empty, empty, 1, 1, (TC_buffer){data, 0}), ==, TC_ERROR);
    munit_assert_int(derive(empty, empty, 1, 1, (TC_buffer){NULL, 1}), ==, TC_ERROR);
    munit_assert_int(derive(empty, empty, 1, 1, (TC_buffer){data, SIZE_MAX}), ==, TC_ERROR);
#if SIZE_MAX > UINT32_MAX
    const size_t too_long = (size_t)UINT32_MAX * families[i].digest + 1;
    munit_assert_int(derive(empty, empty, 1, 1, (TC_buffer){data, too_long}), ==, TC_ERROR);
#endif
    munit_assert_true(tc_test_all_value(data, sizeof data, 0x5a));
  }
#if TC_ENABLE_SHA256 && SIZE_MAX == UINT64_MAX
  /* HMAC's inner pad takes the message past SHA-256's bit-count limit.
   * The hash rejects the length before reading the salt. */
  const TC_bytes excessive = {data + 12, UINT64_MAX >> 3};
  munit_assert_int(TC_PBKDF2_HMAC_SHA256_derive_bounded(empty, excessive, 1, 1, output), ==,
                   TC_ERROR);
  munit_assert_true(tc_test_all_zero(output.data, output.capacity));
  munit_assert_uint8(data[3], ==, 0x5a);
  munit_assert_uint8(data[12], ==, 0x5a);
#endif
  return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/vectors", test_vectors, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/work-limit", test_work_limit, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/arguments", test_arguments, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

static const MunitSuite suite = {"/pbkdf2", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[])
{
#if TC_ENABLE_SHA224
  if (argc == 2 && strcmp(argv[1], "--acvp") == 0) {
    static MunitTest acvp[] = {{"/acvp", test_acvp, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                               {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
    static const MunitSuite extended = {"/pbkdf2", acvp, NULL, 1, MUNIT_SUITE_OPTION_NONE};
    return munit_suite_main(&extended, NULL, 1, argv);
  }
#endif
  return munit_suite_main(&suite, NULL, argc, argv);
}
