/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ffi.h>
#include <tiny_crypto/rsa.h>
#include "test_util.h"
#include <stdlib.h>
#include <string.h>

#define SPAN(a) ((TC_FFI_bytes){(a), sizeof(a)})

static int32_t TC_FFI_CALL unavailable(void* context, uint8_t* data, size_t length)
{
  (void)context;
  (void)data;
  (void)length;
  return TC_FFI_ENTROPY;
}

TC_TEST(generation_limits)
{
  size_t bytes = TC_FFI_rsa_keygen_size(2048);
  munit_assert_size(bytes, >, 0);
  TC_FFI_workspace job = {calloc(1, bytes), bytes};
  munit_assert_not_null(job.data);
  const TC_FFI_entropy source = {unavailable, NULL};
  uint8_t result[771] = {1};
  TC_FFI_workspace output = {result, sizeof result};
  uint32_t budget = 0;
  munit_assert_int(TC_FFI_rsa_keygen_init(&job, 2048, 10, 10), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_rsa_keygen_step(&job, &source, output, &budget), ==, TC_FFI_IN_PROGRESS);
  munit_assert_int(TC_FFI_rsa_keygen_step(&job, &source, job, &budget), ==, TC_FFI_ARGUMENT);
  budget = TC_FFI_rsa_keygen_step_work(2048);
  munit_assert_uint(budget, >, 0);
  munit_assert_int(TC_FFI_rsa_keygen_step(&job, &source, output, &budget), ==, TC_FFI_ERROR);
  munit_assert_uint(result[0], ==, 1);
  munit_assert_int(TC_FFI_rsa_keygen_clear(&job), ==, TC_FFI_OK);
  for (size_t i = 0; i < bytes; i++)
    munit_assert_uint(((uint8_t*)job.data)[i], ==, 0);
  free(job.data);
  return MUNIT_OK;
}

TC_TEST(private_limits)
{
  uint8_t modulus[256] = {0x80}, exponent[] = {1, 0, 1};
  modulus[255] = 1;
  TC_FFI_bytes key[] = {SPAN(modulus), SPAN(exponent)};
  uint32_t cost = 0;
  const TC_FFI_bytes empty = {NULL, 0};
  munit_assert_int(
      TC_FFI_rsa_cost(TC_FFI_RSA_ENCRYPT, key, 2, TC_FFI_SHA256, TC_FFI_SHA256, 0, empty, 1, &cost),
      ==, TC_FFI_OK);
  munit_assert_uint(cost, >, 0);
  munit_assert_int(
      TC_FFI_rsa_cost(TC_FFI_RSA_ENCRYPT, key, 1, TC_FFI_SHA256, TC_FFI_SHA256, 0, empty, 1, &cost),
      ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_rsa_cost(TC_FFI_RSA_ENCRYPT, key, 2, TC_FFI_SHA256, TC_FFI_SHA256, 0,
                                   empty, 1, (uint32_t*)(void*)modulus),
                   ==, TC_FFI_ARGUMENT);
  return MUNIT_OK;
}

TC_TEST(public_operation)
{
  uint8_t modulus[256], input[256] = {0}, output[257] = {0};
  const uint8_t e[] = {1, 0, 1}, even[] = {1, 0, 0};
  uint32_t result = 2;
  munit_assert_int(TC_FFI_rsa_modulus_supported(2048, &result), ==, TC_FFI_OK);
  munit_assert_uint(result, ==, 1);
  munit_assert_int(TC_FFI_rsa_modulus_supported(256, &result), ==, TC_FFI_OK);
  munit_assert_uint(result, ==, 0);
  munit_assert_int(TC_FFI_rsa_modulus_supported(2048, NULL), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_rsa_exponent_in_fips_range(SPAN(e), &result), ==, TC_FFI_OK);
  munit_assert_uint(result, ==, 1);
  munit_assert_int(TC_FFI_rsa_exponent_in_fips_range(SPAN(even), &result), ==, TC_FFI_OK);
  munit_assert_uint(result, ==, 0);
  munit_assert_int(TC_FFI_rsa_exponent_in_fips_range((TC_FFI_bytes){NULL, 1}, &result), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_size(TC_FFI_rsa_public_workspace_size(SIZE_MAX), ==, 0);
  munit_assert_size(TC_FFI_rsa_public_workspace_alignment(255), ==, 0);
  TC_RSA_word words[TC_RSA_RAW_PUBLIC_WORKSPACE_WORDS(2048)];
  TC_FFI_workspace scratch = {words, sizeof words};
  munit_assert_size(TC_FFI_rsa_public_workspace_size(256), ==, sizeof words);
  memset(modulus, 0xff, sizeof modulus);
  input[255] = 1;
  output[256] = 99;
#define APPLY(out, cap)                                                                            \
  TC_FFI_rsa_raw_public(SPAN(modulus), SPAN(e), SPAN(input), out, cap, &scratch)
  munit_assert_int(APPLY(output, 255), ==, TC_FFI_LIMIT);
  munit_assert_int(APPLY(input, 256), ==, TC_FFI_ARGUMENT);
  munit_assert_int(APPLY((uint8_t*)&scratch, 256), ==, TC_FFI_ARGUMENT);
  munit_assert_int(APPLY((uint8_t*)words, 256), ==, TC_FFI_ARGUMENT);
  scratch.capacity--;
  munit_assert_int(APPLY(output, 256), ==, TC_FFI_LIMIT);
  scratch.capacity++;
  munit_assert_int(APPLY(output, sizeof output), ==, TC_FFI_OK);
  munit_assert_memory_equal(sizeof input, output, input);
  munit_assert_uint(output[256], ==, 99);
  memcpy(input, modulus, sizeof input);
  munit_assert_int(APPLY(output, sizeof output), ==, TC_FFI_INVALID);
  munit_assert_uint(output[255], ==, 1);
#undef APPLY
  return MUNIT_OK;
}

TC_TEST(encode)
{
  uint8_t digest[32] = {0}, output[256], salt[32] = {0};
  const TC_FFI_bytes empty = {NULL, 0};
#define ENCODE(mode, mgf, s)                                                                       \
  TC_FFI_rsa_encode_digest(mode, TC_FFI_SHA256, mgf, SPAN(digest), s, output, sizeof output)
  memset(output, 0x77, sizeof output);
  munit_assert_int(ENCODE(TC_FFI_RSA_V15, 0, SPAN(salt)), ==, TC_FFI_ARGUMENT);
  munit_assert_int(ENCODE(TC_FFI_RSA_V15, TC_FFI_SHA256, empty), ==, TC_FFI_ARGUMENT);
  munit_assert_int(ENCODE(TC_FFI_RSA_PSS, 0, empty), ==, TC_FFI_UNSUPPORTED);
  munit_assert_int(ENCODE(TC_FFI_RSA_PSS, TC_FFI_SHA256, SPAN(output)), ==, TC_FFI_ARGUMENT);
  munit_assert_uint(output[0], ==, 0x77);
  munit_assert_int(ENCODE(TC_FFI_RSA_V15, 0, empty), ==, TC_FFI_OK);
  munit_assert_memory_equal(sizeof digest, output + 224, digest);
  munit_assert_int(ENCODE(TC_FFI_RSA_PSS, TC_FFI_SHA256, SPAN(salt)), ==, TC_FFI_OK);
  munit_assert_uint(output[255], ==, 0xbc);
#undef ENCODE
  return MUNIT_OK;
}

TC_TEST(prepared)
{
  uint8_t modulus[256], exponent[] = {1, 0, 1}, digest[32] = {0}, signature[256] = {0};
  memset(modulus, 0xff, sizeof modulus);
  const size_t size = TC_FFI_rsa_prepared_size(sizeof modulus);
  const size_t alignment = TC_FFI_rsa_prepared_alignment(sizeof modulus);
  munit_assert_size(size, >, 0);
  munit_assert_size(alignment, >, 0);
  munit_assert_size(TC_FFI_rsa_prepared_size(SIZE_MAX), ==, 0);
  munit_assert_size(TC_FFI_rsa_prepared_alignment(257), ==, 0);
  uint8_t* bytes = munit_malloc(size + 1);
  TC_FFI_workspace storage = {bytes + 1, size};
  uint32_t work = 42;
#define PREPARE() TC_FFI_rsa_prepare_public_key(&storage, SPAN(modulus), SPAN(exponent))
  if (alignment > 1)
    munit_assert_int(PREPARE(), ==, TC_FFI_ARGUMENT);
  storage.data = bytes;
  storage.capacity--;
  munit_assert_int(PREPARE(), ==, TC_FFI_LIMIT);
  storage.capacity++;
  munit_assert_int(TC_FFI_rsa_prepared_clear(&storage), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_rsa_prepared_public_work(&storage, &work), ==, TC_FFI_STATE);
  munit_assert_uint(work, ==, 42);
  exponent[2] = 0;
  munit_assert_int(PREPARE(), ==, TC_FFI_INVALID);
  exponent[2] = 1;
  munit_assert_int(PREPARE(), ==, TC_FFI_OK);
  modulus[0] = exponent[2] = 0;
  munit_assert_int(TC_FFI_rsa_prepared_public_work(&storage, (uint32_t*)bytes), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_rsa_prepared_public_work(&storage, &work), ==, TC_FFI_OK);
  munit_assert_uint(work, ==, 52);
#define VERIFY(mode, mgf, len, sig)                                                                \
  TC_FFI_rsa_verify_prepared(&storage, mode, TC_FFI_SHA256, mgf, len, SPAN(digest), sig)
  const TC_FFI_bytes overlap = {bytes, 256};
  munit_assert_int(VERIFY(TC_FFI_RSA_V15, 0, 0, overlap), ==, TC_FFI_ARGUMENT);
  munit_assert_int(VERIFY(TC_FFI_RSA_V15, 0, 1, SPAN(signature)), ==, TC_FFI_ARGUMENT);
  munit_assert_int(VERIFY(TC_FFI_RSA_V15, 0, 0, SPAN(signature)), ==, TC_FFI_INVALID);
  munit_assert_int(VERIFY(TC_FFI_RSA_PSS, TC_FFI_SHA256, 32, SPAN(signature)), ==, TC_FFI_INVALID);
  munit_assert_int(TC_FFI_rsa_prepared_public_work(&storage, &work), ==, TC_FFI_OK);
  storage.capacity--;
  munit_assert_int(VERIFY(TC_FFI_RSA_V15, 0, 0, SPAN(signature)), ==, TC_FFI_LIMIT);
  storage.capacity++;
  munit_assert_int(TC_FFI_rsa_prepared_clear(&storage), ==, TC_FFI_OK);
  for (size_t i = 0; i < size; i++)
    munit_assert_uint(bytes[i], ==, 0);
  munit_assert_int(VERIFY(TC_FFI_RSA_V15, 0, 0, SPAN(signature)), ==, TC_FFI_STATE);
  munit_assert_int(TC_FFI_rsa_prepared_clear(&storage), ==, TC_FFI_OK);
#undef VERIFY
#undef PREPARE
  free(bytes);
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {
      {"/public", public_operation, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/generation-limits", generation_limits, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/private-limits", private_limits, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/prepared", prepared, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/encode", encode, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  const MunitSuite suite = {"/ffi/rsa", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
