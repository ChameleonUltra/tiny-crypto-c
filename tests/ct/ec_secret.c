/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ec.h>
#include "munit.h"
#include "test_util.h"
#include <sanitizer/msan_interface.h>
#include <stdint.h>
#include <string.h>

static void exercise_curve(TC_EC_curve curve, size_t width, TC_hash_algorithm hash,
                           size_t digest_length)
{
  uint8_t private_key[TC_EC_MAX_BYTES] = {0};
  uint8_t public_key[1 + 2 * TC_EC_MAX_BYTES];
  uint8_t public_output[1 + 2 * TC_EC_MAX_BYTES];
  uint8_t shared_secret[TC_EC_MAX_BYTES];
  uint8_t signature[2 * TC_EC_MAX_BYTES];
  uint8_t digest[TC_EC_MAX_BYTES];
  TC_EC_workspace key_workspace;
  TC_ECDSA_workspace sign_workspace;

  private_key[width - 1] = 1;
  memset(digest, 0x5a, digest_length);
  TC_work_budget work = {UINT32_MAX};
  munit_assert_int(TC_EC_public_key(curve, (TC_bytes){private_key, width},
                                    (TC_buffer){public_key, 1 + 2 * width}, &key_workspace, &work),
                   ==, TC_EC_OK);

  __msan_poison(private_key, width);

  work.remaining = UINT32_MAX;
  munit_assert_int(TC_EC_public_key(curve, (TC_bytes){private_key, width},
                                    (TC_buffer){public_output, 1 + 2 * width}, &key_workspace,
                                    &work),
                   ==, TC_EC_OK);

  work.remaining = UINT32_MAX;
  munit_assert_int(TC_ECDH(curve, (TC_bytes){private_key, width},
                           (TC_bytes){public_key, 1 + 2 * width}, (TC_buffer){shared_secret, width},
                           &key_workspace, &work),
                   ==, TC_EC_OK);

#if TC_EC_POINT_MASK
  /* Keep the SEC 1 prefix public and poison both affine coordinates. */
  __msan_poison(public_key + 1, 2 * width);
  const TC_bytes base = {public_key, 1 + 2 * width};
  const TC_buffer result = {public_output, 1 + 2 * width};
  munit_assert_int(TC_EC_point_multiply(curve, (TC_bytes){private_key, width}, base, result,
                                        &key_workspace, &work),
                   ==, TC_EC_OK);
  munit_assert_int(TC_EC_point_add(curve, base, base, result, &key_workspace, &work), ==, TC_EC_OK);
  __msan_unpoison(public_key + 1, 2 * width);
#endif

  work.remaining = UINT32_MAX;
  const TC_ECDSA_sign_options options = {hash, 4};
  munit_assert_int(TC_ECDSA_sign_digest(curve, &options, (TC_bytes){private_key, width},
                                        (TC_bytes){public_key, 1 + 2 * width},
                                        (TC_bytes){digest, digest_length},
                                        (TC_buffer){signature, 2 * width}, &sign_workspace, &work),
                   ==, TC_EC_OK);

  __msan_unpoison(private_key, width);
}

TC_TEST(secret_control_flow)
{
#if TC_EC_ENABLE_P256
  exercise_curve(TC_EC_P256, 32, TC_HASH_SHA256, 32);
#endif
#if TC_EC_ENABLE_P384
  exercise_curve(TC_EC_P384, 48, TC_HASH_SHA384, 48);
#endif
#if TC_EC_ENABLE_P521
  exercise_curve(TC_EC_P521, 66, TC_HASH_SHA512, 64);
#endif
#if TC_EC_ENABLE_BRAINPOOL_P256
  exercise_curve(TC_EC_BRAINPOOL_P256, 32, TC_HASH_SHA256, 32);
#endif
#if TC_EC_ENABLE_BRAINPOOL_P384
  exercise_curve(TC_EC_BRAINPOOL_P384, 48, TC_HASH_SHA384, 48);
#endif
#if TC_EC_ENABLE_BRAINPOOL_P512
  exercise_curve(TC_EC_BRAINPOOL_P512, 64, TC_HASH_SHA512, 64);
#endif
  return MUNIT_OK;
}

static TC_status p521_sample(void* context, uint8_t* output, size_t length)
{
  munit_assert_size(length, ==, 66);
  memset(output, 0, length);
  output[0] = 0xfe;
  output[length - 1] = *(const uint8_t*)context;
  __msan_poison(output, length);
  return TC_OK;
}

TC_TEST(p521_random_operations)
{
  uint8_t sample = 3;
  uint8_t private_key[66], public_key[133], signature[132], digest[80];
  TC_EC_workspace key_workspace;
  TC_ECDSA_workspace sign_workspace;
  TC_EC_execution execution = {{p521_sample, &sample}, 1, {UINT32_MAX}};
  const TC_bytes scalar = {private_key, sizeof private_key};
  const TC_bytes point = {public_key, sizeof public_key};
  const TC_bytes hash = {digest, sizeof digest};
  memset(digest, 0xa5, sizeof digest);

  munit_assert_int(TC_EC_generate_key_pair(TC_EC_P521, (TC_buffer){private_key, sizeof private_key},
                                           (TC_buffer){public_key, sizeof public_key},
                                           &key_workspace, &execution),
                   ==, TC_EC_OK);
  __msan_unpoison(public_key, sizeof public_key);
  munit_assert_uint8(public_key[0], ==, 4);
  sample = 5;
  execution.work.remaining = UINT32_MAX;
  munit_assert_int(TC_ECDSA_sign_digest_external_random(TC_EC_P521, scalar, point, hash,
                                                        (TC_buffer){signature, sizeof signature},
                                                        &sign_workspace, &execution),
                   ==, TC_EC_OK);
  __msan_unpoison(signature, sizeof signature);
  TC_work_budget work = {UINT32_MAX};
  munit_assert_int(TC_ECDSA_verify_digest(TC_EC_P521, point, hash,
                                          (TC_bytes){signature, sizeof signature}, &sign_workspace,
                                          &work),
                   ==, TC_EC_OK);
  __msan_unpoison(private_key, sizeof private_key);
  const uint8_t expected[66] = {[65] = 3};
  munit_assert_memory_equal(sizeof expected, private_key, expected);
  return MUNIT_OK;
}

int main(int argc, char* argv[])
{
  static MunitTest tests[] = {
      {"/private-operations", secret_control_flow, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/p521-random", p521_random_operations, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  static const MunitSuite suite = {"/ct/ec", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
