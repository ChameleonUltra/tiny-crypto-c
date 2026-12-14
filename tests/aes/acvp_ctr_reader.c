/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* NIST ACVP AES-CTR-1.0 vector reader for one fixed AES key size. */
#include <tiny_crypto/aes.h>
#include "cavp.h"
#include "munit.h"
#include "test_util.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char* vector_path;

TC_TEST(vectors)
{
  char line[8192];
  uint8_t key[32], iv[16], input[2048], expected[2048];
  size_t count = 0;
  FILE* file;
  if (!vector_path)
    return MUNIT_SKIP;
  file = fopen(vector_path, "r");
  munit_assert_not_null(file);
  while (fgets(line, sizeof line, file)) {
    char *fields[5], *token = strtok(line, " \t\r\n");
    size_t columns = 0;
    while (token) {
      munit_assert_size(columns, <, 5);
      fields[columns++] = token;
      token = strtok(NULL, " \t\r\n");
    }
    munit_assert_size(columns, ==, 5);
    size_t key_len = tc_test_hex(fields[1], key, sizeof key);
    size_t iv_len = tc_test_hex(fields[2], iv, sizeof iv);
    size_t in_len = strcmp(fields[3], "-") == 0 ? 0 : tc_test_hex(fields[3], input, sizeof input);
    size_t out_len =
        strcmp(fields[4], "-") == 0 ? 0 : tc_test_hex(fields[4], expected, sizeof expected);
    munit_assert_size(key_len, ==, TC_AES_KEYLEN);
    munit_assert_size(iv_len, ==, TC_AES_BLOCKLEN);
    munit_assert_size(in_len, ==, out_len);
    struct TC_AES_ctx ctx;
    munit_assert_int(TC_AES_init(&ctx, (TC_bytes){key, key_len}), ==, TC_OK);
    munit_assert_int(TC_AES_set_iv(&ctx, (TC_bytes){iv, iv_len}), ==, TC_OK);
    munit_assert_int(TC_AES_CTR_crypt(&ctx, (TC_buffer){input, in_len}), ==, TC_OK);
    if (in_len && memcmp(input, expected, in_len) != 0)
      munit_errorf("ACVP AES-CTR %s: output mismatch", fields[0]);
    TC_AES_ctx_clear(&ctx);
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
  MunitSuite suite = {"/aes/acvp-ctr", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  if (argc == 3 && !strcmp(argv[1], "--vectors")) {
    vector_path = argv[2];
    argc = 1;
  }
  return munit_suite_main(&suite, NULL, argc, argv);
}
