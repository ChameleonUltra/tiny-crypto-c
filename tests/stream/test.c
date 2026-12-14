/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/stream.h>
#include "cavp.h"
#include "test_util.h"
#include <string.h>

#if TC_ENABLE_CHACHA20
TC_TEST(test_chacha20)
{
  /* RFC 8439 section 2.3.2, including the high nonce word. */
  struct TC_ChaCha20_ctx ctx;
  uint8_t raw[33], out[64] = {0}, expected[64];
  const uint8_t nonce[] = {0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0};
  const TC_bytes k = {raw + 1, 32}, n = {nonce, sizeof nonce};
  tc_test_fill_incrementing(raw + 1, 32);
  tc_test_hex("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
              "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e",
              expected, sizeof expected);
  munit_assert(TC_ChaCha20_init(&ctx, k, n, 1) == TC_OK);
  munit_assert(TC_ChaCha20_xor(&ctx, (TC_buffer){out, 1}) == TC_OK);
  munit_assert(TC_ChaCha20_xor(&ctx, (TC_buffer){out + 1, 63}) == TC_OK);
  munit_assert_memory_equal(sizeof out, out, expected);
  TC_ChaCha20_ctx_clear(&ctx);
  munit_assert(tc_test_all_zero(&ctx, sizeof ctx));
  return MUNIT_OK;
}

TC_TEST(test_chacha20_limits)
{
  struct TC_ChaCha20_ctx ctx = {0};
  uint8_t key[32] = {0}, nonce[12] = {0}, out[129] = {0}, saved[sizeof ctx];
  const TC_bytes k = {key, sizeof key}, n = {nonce, sizeof nonce};
  const TC_buffer one = {out, 1}, empty = {NULL, 0};
  munit_assert(TC_ChaCha20_init(NULL, k, n, 1) == TC_ERROR);
  munit_assert(TC_ChaCha20_xor(NULL, one) == TC_ERROR);
  munit_assert(TC_ChaCha20_xor(&ctx, empty) == TC_ERROR);
  munit_assert(TC_ChaCha20_init(&ctx, k, n, UINT32_MAX - 1) == TC_OK);
  memcpy(saved, &ctx, sizeof ctx);
  munit_assert(TC_ChaCha20_xor(&ctx, (TC_buffer){out, sizeof out}) == TC_RESULT_LIMIT);
  munit_assert(tc_test_all_zero(out, sizeof out));
  munit_assert(TC_ChaCha20_xor(&ctx, (TC_buffer){NULL, 1}) == TC_ERROR);
  munit_assert(TC_ChaCha20_xor(&ctx, (TC_buffer){(uint8_t*)&ctx, 1}) == TC_ERROR);
  munit_assert(TC_ChaCha20_init(&ctx, (TC_bytes){(uint8_t*)&ctx, 32}, n, 0) == TC_ERROR);
  munit_assert_memory_equal(sizeof ctx, &ctx, saved);
  munit_assert(TC_ChaCha20_xor(&ctx, (TC_buffer){out, 65}) == TC_OK);
  memcpy(saved, &ctx, sizeof ctx);
  munit_assert(TC_ChaCha20_xor(&ctx, (TC_buffer){out + 65, 64}) == TC_RESULT_LIMIT);
  munit_assert_memory_equal(sizeof ctx, &ctx, saved);
  munit_assert(tc_test_all_zero(out + 65, 64));
  munit_assert(TC_ChaCha20_xor(&ctx, (TC_buffer){out + 65, 63}) == TC_OK);
  munit_assert(TC_ChaCha20_xor(&ctx, one) == TC_RESULT_LIMIT);
  munit_assert(TC_ChaCha20_xor(&ctx, empty) == TC_OK);
  munit_assert(TC_ChaCha20_init(&ctx, k, (TC_bytes){nonce, 8}, 0) == TC_ERROR);
  munit_assert(tc_test_all_zero(&ctx, sizeof ctx));
  munit_assert(TC_ChaCha20_xor(&ctx, one) == TC_ERROR);
  TC_ChaCha20_ctx_clear(NULL);
  return MUNIT_OK;
}
#endif

#if TC_ENABLE_SALSA20
TC_TEST(test_salsa20)
{
  /* Bernstein, Salsa20 specification section 9, expansion with a 32-byte key.
   * The last eight input bytes (109..116) form the little-endian counter. */
  struct TC_Salsa20_ctx ctx;
  uint8_t key[32], nonce[8], out[64] = {0}, expected[64];
  const TC_bytes k = {key, sizeof key}, n = {nonce, sizeof nonce};
  tc_test_fill_bytes(key, 16, 1, 1);
  tc_test_fill_bytes(key + 16, 16, 201, 1);
  tc_test_fill_bytes(nonce, sizeof nonce, 101, 1);
  tc_test_hex("45254427290f6bc1ff8b7a06aae9d9625990b66a1533c841ef31de22d772287e"
              "68c507e1c5991f02664e4cb054f5f6b8b1a0858206489577c0c384ecea67f64a",
              expected, sizeof expected);
  munit_assert(TC_Salsa20_init(&ctx, k, n, UINT64_C(0x74737271706f6e6d)) == TC_OK);
  munit_assert(TC_Salsa20_xor(&ctx, (TC_buffer){out, sizeof out}) == TC_OK);
  munit_assert_memory_equal(sizeof out, out, expected);
  TC_Salsa20_ctx_clear(&ctx);
  munit_assert(tc_test_all_zero(&ctx, sizeof ctx));
  return MUNIT_OK;
}

TC_TEST(test_salsa20_limits)
{
  struct TC_Salsa20_ctx ctx = {0};
  uint8_t key[32], nonce[8], out[128] = {0}, expected[64], saved[sizeof ctx];
  const TC_bytes k = {key, sizeof key}, n = {nonce, sizeof nonce};
  const TC_buffer one = {out, 1};
  tc_test_fill_incrementing(key, sizeof key);
  tc_test_fill_incrementing(nonce, sizeof nonce);
  munit_assert(TC_Salsa20_init(NULL, k, n, 0) == TC_ERROR);
  munit_assert(TC_Salsa20_xor(NULL, one) == TC_ERROR);
  munit_assert(TC_Salsa20_xor(&ctx, one) == TC_ERROR);
  munit_assert(TC_Salsa20_init(&ctx, k, n, UINT32_MAX) == TC_OK);
  munit_assert(TC_Salsa20_xor(&ctx, (TC_buffer){out, 63}) == TC_OK);
  munit_assert(TC_Salsa20_xor(&ctx, (TC_buffer){out + 63, 65}) == TC_OK);
  /* libsodium crypto_stream_salsa20_xor_ic, block 2^32 after the carry. */
  tc_test_hex("e58a3ce12a19d89b151819eec0956ae8b8ba7df7d537480a39b6678cbbda10f3"
              "f095aa1bc8e860392de7b267fb1245d1ff12efd12887cd1c797ea18bb7261e74",
              expected, sizeof expected);
  munit_assert_memory_equal(sizeof expected, out + 64, expected);
  munit_assert(TC_Salsa20_init(&ctx, k, n, UINT64_MAX) == TC_OK);
  memset(out, 0, sizeof out);
  memcpy(saved, &ctx, sizeof ctx);
  munit_assert(TC_Salsa20_xor(&ctx, (TC_buffer){out, 65}) == TC_RESULT_LIMIT);
  munit_assert(TC_Salsa20_xor(&ctx, (TC_buffer){(uint8_t*)&ctx, 1}) == TC_ERROR);
  munit_assert(TC_Salsa20_init(&ctx, k, (TC_bytes){(uint8_t*)&ctx, 8}, 0) == TC_ERROR);
  munit_assert_memory_equal(sizeof ctx, &ctx, saved);
  munit_assert(tc_test_all_zero(out, sizeof out));
  munit_assert(TC_Salsa20_xor(&ctx, one) == TC_OK);
  munit_assert(TC_Salsa20_xor(&ctx, (TC_buffer){out + 1, 64}) == TC_RESULT_LIMIT);
  munit_assert(TC_Salsa20_xor(&ctx, (TC_buffer){out + 1, 63}) == TC_OK);
  munit_assert(TC_Salsa20_xor(&ctx, one) == TC_RESULT_LIMIT);
  munit_assert(TC_Salsa20_xor(&ctx, (TC_buffer){NULL, 0}) == TC_OK);
  munit_assert(TC_Salsa20_init(&ctx, (TC_bytes){key, 16}, n, 0) == TC_ERROR);
  munit_assert(tc_test_all_zero(&ctx, sizeof ctx));
  TC_Salsa20_ctx_clear(NULL);
  return MUNIT_OK;
}
#endif

static MunitTest tests[] = {
#if TC_ENABLE_CHACHA20
    {"/chacha20", test_chacha20, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/chacha20/limits", test_chacha20_limits, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
#if TC_ENABLE_SALSA20
    {"/salsa20", test_salsa20, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/salsa20/limits", test_salsa20_limits, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};

int main(int argc, char* argv[])
{
  static const MunitSuite suite = {"/stream", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
