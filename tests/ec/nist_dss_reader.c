/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ec.h>
#include "munit.h"
#include "vector_curve.h"
#include "test_util.h"
#include "cavp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char* vector_path;

typedef struct {
  TC_bytes nonce;
  int used;
} fixed_nonce;

static TC_status fixed_random_fill(void* context, uint8_t* out, size_t length)
{
  fixed_nonce* source = context;
  if (source->used || length != source->nonce.length)
    return TC_ERROR;
  memcpy(out, source->nonce.data, length);
  source->used = 1;
  return TC_OK;
}

TC_TEST(vectors)
{
  char line[1024];
  uint8_t scalar[TC_EC_MAX_BYTES], nonce[TC_EC_MAX_BYTES], digest[64];
  uint8_t point[1 + 2 * TC_EC_MAX_BYTES], actual[sizeof point], expected_sig[2 * TC_EC_MAX_BYTES];
  TC_EC_workspace workspace;
  size_t count = 0;
  FILE* file;
  if (!vector_path)
    return MUNIT_SKIP;
  file = fopen(vector_path, "r");
  munit_assert_not_null(file);
  while (fgets(line, sizeof line, file)) {
    char *fields[7], *token = strtok(line, " \t\r\n");
    size_t columns = 0;
    while (token) {
      munit_assert_size(columns, <, 7);
      fields[columns++] = token;
      token = strtok(NULL, " \t\r\n");
    }
    munit_assert_true(columns == 4 || columns == 5 || columns == 6);
    const TC_EC_curve curve = vector_curve(fields[1]);
    const size_t width = TC_EC_coordinate_bytes(curve);
    if (!strcmp(fields[0], "siggen")) {
      munit_assert_size(columns, ==, 6);
      size_t d_len = tc_test_hex(fields[2], scalar, sizeof scalar);
      size_t k_len = tc_test_hex(fields[3], nonce, sizeof nonce);
      size_t h_len = tc_test_hex(fields[4], digest, sizeof digest);
      size_t s_len = tc_test_hex(fields[5], expected_sig, sizeof expected_sig);
      munit_assert_size(d_len, ==, width);
      munit_assert_size(k_len, ==, width);
      munit_assert_size(s_len, ==, 2 * width);
      fixed_nonce source = {{nonce, width}, 0};
      TC_ECDSA_workspace ecdsa_ws;
      TC_work_budget pub_work = {UINT32_MAX};
      TC_EC_result pub_result =
          TC_EC_public_key(curve, (TC_bytes){scalar, width}, (TC_buffer){point, 1 + 2 * width},
                           &workspace, &pub_work);
      munit_assert_int(pub_result, ==, TC_EC_OK);
      TC_EC_execution execution = {
          .random = {fixed_random_fill, &source}, .work = {UINT32_MAX}, .random_attempts = 1};
      TC_EC_result result = TC_ECDSA_sign_digest_external_random(
          curve, (TC_bytes){scalar, width}, (TC_bytes){point, 1 + 2 * width},
          (TC_bytes){digest, h_len}, (TC_buffer){actual, 2 * width}, &ecdsa_ws, &execution);
      if (result != TC_EC_OK || memcmp(actual, expected_sig, 2 * width))
        munit_errorf("NIST ECDSA SigGen %zu: status %d or signature mismatch", count, result);
      ++count;
      continue;
    }
    size_t length = tc_test_hex(fields[2], point, sizeof point);
    munit_assert_size(strlen(fields[2]), ==, 2 * length);
    if (!strcmp(fields[0], "pkv")) {
      munit_assert_size(columns, ==, 4);
      TC_work_budget work = {UINT32_MAX};
      TC_EC_result result =
          TC_EC_validate_public_key(curve, (TC_bytes){point, length}, &workspace, &work);
      munit_assert_true(!strcmp(fields[3], "valid") || !strcmp(fields[3], "invalid"));
      if ((result == TC_EC_OK) != !strcmp(fields[3], "valid"))
        munit_errorf("NIST ECDSA PKV %zu: status %d, expected %s", count, result, fields[3]);
    } else {
      munit_assert_string_equal(fields[0], "keypair");
      munit_assert_size(columns, ==, 4);
      munit_assert_size(length, ==, 1 + 2 * width);
      size_t scalar_length = tc_test_hex(fields[3], scalar, sizeof scalar);
      munit_assert_size(scalar_length, ==, width);
      munit_assert_size(strlen(fields[3]), ==, 2 * scalar_length);
      TC_work_budget work = {UINT32_MAX};
      TC_EC_result result = TC_EC_public_key(curve, (TC_bytes){scalar, width},
                                             (TC_buffer){actual, length}, &workspace, &work);
      if (result != TC_EC_OK || memcmp(actual, point, length))
        munit_errorf("NIST ECDSA KeyPair %zu: status %d or point mismatch", count, result);
    }
    ++count;
  }
  munit_assert_int(ferror(file), ==, 0);
  munit_assert_int(fclose(file), ==, 0);
  tc_test_report_records(count);
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {{"/vectors", vectors, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  MunitSuite suite = {"/nist-ecdsa", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  if (argc == 3 && !strcmp(argv[1], "--vectors")) {
    vector_path = argv[2];
    argc = 1;
  }
  return munit_suite_main(&suite, NULL, argc, argv);
}
