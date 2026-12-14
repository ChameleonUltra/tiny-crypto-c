/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "test_util.h"
#ifdef TC_BLAKE2_KAT_DIR
#include "cavp.h"
#endif
#include <tiny_crypto/blake2.h>
#include <string.h>

/* RFC 7693 Appendix E builds a 32-byte digest over 48 keyed and unkeyed
 * results. Split the messages to exercise streaming at block boundaries. */
static void sequence(uint8_t* bytes, size_t length)
{
  uint32_t first = UINT32_C(0xdead4bad) * (uint32_t)length, second = 1;
  size_t i;
  for (i = 0; i < length; ++i) {
    uint32_t next = first + second;
    bytes[i] = (uint8_t)(next >> 24);
    first = second;
    second = next;
  }
}

union hash {
  struct TC_BLAKE2B_ctx b;
  struct TC_BLAKE2S_ctx s;
};

static void start(union hash* ctx, int wide, size_t length, TC_bytes key)
{
  TC_status status =
      wide ? TC_BLAKE2B_init(&ctx->b, length, key) : TC_BLAKE2S_init(&ctx->s, length, key);
  munit_assert_int(status, ==, TC_OK);
}

static void absorb(union hash* ctx, int wide, const uint8_t* data, size_t length)
{
  TC_bytes input = {data, length};
  TC_status status = wide ? TC_BLAKE2B_update(&ctx->b, input) : TC_BLAKE2S_update(&ctx->s, input);
  munit_assert_int(status, ==, TC_OK);
}

static void finish(union hash* ctx, int wide, uint8_t* digest, size_t length)
{
  TC_buffer output = {digest, length};
  TC_status status = wide ? TC_BLAKE2B_final(&ctx->b, output) : TC_BLAKE2S_final(&ctx->s, output);
  munit_assert_int(status, ==, TC_OK);
  munit_assert(tc_test_all_zero(ctx, wide ? sizeof(ctx->b) : sizeof(ctx->s)));
}

TC_TEST(test_rfc7693)
{
  static const size_t lengths[][4] = {{16, 20, 28, 32}, {20, 32, 48, 64}};
  static const size_t sizes[][6] = {{0, 3, 64, 65, 255, 1024}, {0, 3, 128, 129, 255, 1024}};
  static const uint8_t expected[][32] = {
      {0x6a, 0x41, 0x1f, 0x08, 0xce, 0x25, 0xad, 0xcd, 0xfb, 0x02, 0xab,
       0xa6, 0x41, 0x45, 0x1c, 0xec, 0x53, 0xc5, 0x98, 0xb2, 0x4f, 0x4f,
       0xc7, 0x87, 0xfb, 0xdc, 0x88, 0x79, 0x7f, 0x4c, 0x1d, 0xfe},
      {0xc2, 0x3a, 0x78, 0x00, 0xd9, 0x81, 0x23, 0xbd, 0x10, 0xf5, 0x06,
       0xc6, 0x1e, 0x29, 0xda, 0x56, 0x03, 0xd7, 0x63, 0xb8, 0xbb, 0xad,
       0x2e, 0x73, 0x7f, 0x5e, 0x76, 0x5a, 0x7b, 0xcc, 0xd4, 0x75}};
  union hash chain, child;
  uint8_t message[1024], key[64], digest[64];
  size_t i, j;
  int wide, keyed;
  for (wide = 0; wide <= 1; ++wide) {
    start(&chain, wide, 32, (TC_bytes){NULL, 0});
    for (i = 0; i < 4; ++i) {
      size_t n = lengths[wide][i];
      sequence(key, n);
      for (j = 0; j < 6; ++j) {
        size_t size = sizes[wide][j], split = size > 3 ? size / 2 : size;
        sequence(message, size);
        for (keyed = 0; keyed <= 1; ++keyed) {
          start(&child, wide, n, (TC_bytes){key, keyed ? n : 0});
          absorb(&child, wide, message, split);
          absorb(&child, wide, NULL, 0);
          absorb(&child, wide, message + split, size - split);
          finish(&child, wide, digest, n);
          absorb(&chain, wide, digest, n);
        }
      }
    }
    finish(&chain, wide, digest, 32);
    munit_assert_memory_equal(32, digest, expected[wide]);
  }
  return MUNIT_OK;
}

#ifdef TC_BLAKE2_KAT_DIR
static void read_field(tc_cavp_reader* reader, const char* name, uint8_t* output, size_t length)
{
  munit_assert_int(tc_cavp_next(reader), ==, TC_CAVP_FIELD);
  munit_assert_true(tc_cavp_is(reader, name));
  munit_assert_size(tc_test_hex(reader->value, output, length), ==, length);
}

static void keyed_answers(const char* file, int wide)
{
  tc_cavp_reader reader;
  char line[520];
  uint8_t input[255], key[64], expected[64], actual[64];
  const size_t size = wide ? TC_BLAKE2B_MAX_DIGESTLEN : TC_BLAKE2S_MAX_DIGESTLEN;
  const size_t block = wide ? TC_BLAKE2B_BLOCKLEN : TC_BLAKE2S_BLOCKLEN;

  munit_assert_true(tc_cavp_open(&reader, TC_BLAKE2_KAT_DIR, file, line, sizeof line));
  /* Upstream supplies one message per length from zero through 255 bytes. */
  for (size_t length = 0; length <= sizeof input; ++length) {
    union hash ctx;
    size_t split = length < block ? length : block;
    read_field(&reader, "in", input, length);
    read_field(&reader, "key", key, size);
    read_field(&reader, "hash", expected, size);
    munit_assert_int(tc_cavp_next(&reader), ==, TC_CAVP_RECORD_END);
    start(&ctx, wide, size, (TC_bytes){key, size});
    absorb(&ctx, wide, input, split);
    absorb(&ctx, wide, input + split, length - split);
    finish(&ctx, wide, actual, size);
    if (memcmp(actual, expected, size))
      munit_errorf("%s failed for %zu input bytes", file, length);
  }
  munit_assert_int(tc_cavp_next(&reader), ==, TC_CAVP_END);
  tc_cavp_close(&reader);
}

TC_TEST(test_keyed_answers)
{
  keyed_answers("blake2b-kat.txt", 1);
  keyed_answers("blake2s-kat.txt", 0);
  return MUNIT_OK;
}
#endif

TC_TEST(test_contract)
{
  struct TC_BLAKE2B_ctx b;
  struct TC_BLAKE2S_ctx s;
  uint8_t out[65] = {0}, saved[sizeof b];
  TC_bytes empty = {NULL, 0}, key = {out, 1}, invalid = {NULL, 1};
  TC_buffer digest = {out, 32};
  munit_assert(TC_BLAKE2B_init(NULL, 32, empty) == TC_ERROR);
  munit_assert(TC_BLAKE2B_init(&b, 32, key) == TC_OK);
  memcpy(saved, &b, sizeof b);
  munit_assert(TC_BLAKE2B_init(&b, 32, (TC_bytes){b.buf, 1}) == TC_ERROR);
  munit_assert(TC_BLAKE2B_update(&b, (TC_bytes){b.buf, 1}) == TC_ERROR);
  munit_assert(TC_BLAKE2B_update(&b, invalid) == TC_ERROR);
  munit_assert(TC_BLAKE2B_final(&b, (TC_buffer){b.buf, 32}) == TC_ERROR);
  munit_assert(TC_BLAKE2B_final(&b, (TC_buffer){NULL, 32}) == TC_ERROR);
  munit_assert(TC_BLAKE2B_final(&b, (TC_buffer){out, 31}) == TC_ERROR);
  munit_assert(TC_BLAKE2B_final(&b, (TC_buffer){out, 33}) == TC_ERROR);
  munit_assert_memory_equal(sizeof b, saved, &b);
  munit_assert(tc_test_all_zero(out, sizeof out));
  munit_assert(TC_BLAKE2B_final(&b, digest) == TC_OK);
  munit_assert(TC_BLAKE2B_final(&b, digest) == TC_ERROR);
  munit_assert(TC_BLAKE2B_update(&b, empty) == TC_ERROR);
  munit_assert(TC_BLAKE2B_init(&b, 1, key) == TC_OK);
  munit_assert(TC_BLAKE2B_init(&b, 65, key) == TC_ERROR);
  munit_assert(tc_test_all_zero(&b, sizeof b));
  munit_assert(TC_BLAKE2B_init(&b, 64, (TC_bytes){out, 65}) == TC_ERROR);
  munit_assert(TC_BLAKE2S_init(&s, 32, key) == TC_OK);
  munit_assert(TC_BLAKE2S_init(&s, 0, empty) == TC_ERROR);
  munit_assert(tc_test_all_zero(&s, sizeof s));
  munit_assert(TC_BLAKE2S_init(&s, 33, empty) == TC_ERROR);
  munit_assert(TC_BLAKE2S_init(&s, 32, (TC_bytes){out, 33}) == TC_ERROR);
  munit_assert(TC_BLAKE2S_init(&s, 32, invalid) == TC_ERROR);
  TC_BLAKE2B_ctx_clear(NULL);
  TC_BLAKE2S_ctx_clear(NULL);
  return MUNIT_OK;
}

TC_TEST(test_length_limit)
{
  struct TC_BLAKE2B_ctx b;
  struct TC_BLAKE2S_ctx s;
  uint8_t input[2] = {0}, saved[sizeof b];
  TC_bytes empty = {NULL, 0}, one = {input, 1}, two = {input, 2};
  munit_assert(TC_BLAKE2S_init(&s, 32, empty) == TC_OK);
  s.count = UINT64_MAX - 1;
  s.buf_len = 62;
  memcpy(saved, &s, sizeof s);
  munit_assert(TC_BLAKE2S_update(&s, two) == TC_ERROR);
  munit_assert_memory_equal(sizeof s, saved, &s);
  munit_assert(TC_BLAKE2S_update(&s, one) == TC_OK);
  munit_assert(TC_BLAKE2S_update(&s, one) == TC_ERROR);
  TC_BLAKE2S_ctx_clear(&s);
  munit_assert(tc_test_all_zero(&s, sizeof s));
  munit_assert(TC_BLAKE2B_init(&b, 64, empty) == TC_OK);
  b.count = UINT64_MAX;
  b.buf_len = 127;
  munit_assert(TC_BLAKE2B_update(&b, one) == TC_OK);
  munit_assert(b.count == 0 && b.count_high == 1);
  b.count_high = UINT64_MAX;
  b.count = UINT64_MAX;
  b.buf_len = 127;
  memcpy(saved, &b, sizeof b);
  munit_assert(TC_BLAKE2B_update(&b, one) == TC_ERROR);
  munit_assert_memory_equal(sizeof b, saved, &b);
  TC_BLAKE2B_ctx_clear(&b);
  munit_assert(tc_test_all_zero(&b, sizeof b));
  return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/rfc7693", test_rfc7693, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#ifdef TC_BLAKE2_KAT_DIR
    {"/keyed_answers", test_keyed_answers, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
    {"/contract", test_contract, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/length_limit", test_length_limit, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/blake2", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};

int main(int argc, char* argv[])
{
  return munit_suite_main(&suite, NULL, argc, argv);
}
