/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ec.h>
#include <tiny_crypto/der.h>
#include "munit.h"
#include "vector_curve.h"
#include "test_util.h"
#include "cavp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char* path;
static int der;
TC_TEST(vectors)
{
  char line[32768];
  uint8_t key[256], digest[128], signature[8192];
  TC_ECDSA_workspace workspace;
  size_t count = 0;
  FILE* file;
  if (!path)
    return MUNIT_SKIP;
  file = fopen(path, "r");
  munit_assert_not_null(file);
  while (fgets(line, sizeof line, file)) {
    char* fields[6];
    size_t columns = 0;
    char* token = strtok(line, " \t\r\n");
    while (token) {
      munit_assert_size(columns, <, 6);
      fields[columns++] = token;
      token = strtok(NULL, " \t\r\n");
    }
    munit_assert_size(columns, ==, 6);
    const TC_EC_curve curve = vector_curve(fields[0]);
    size_t key_len = tc_test_hex(fields[1], key, sizeof key);
    size_t digest_len = tc_test_hex(fields[2], digest, sizeof digest);
    size_t signature_len =
        strcmp(fields[3], "-") ? tc_test_hex(fields[3], signature, sizeof signature) : 0;
    munit_assert_size(key_len * 2, ==, strlen(fields[1]));
    munit_assert_size(digest_len * 2, ==, strlen(fields[2]));
    if (strcmp(fields[3], "-"))
      munit_assert_size(signature_len * 2, ==, strlen(fields[3]));
    munit_assert_true(!strcmp(fields[4], "valid") || !strcmp(fields[4], "invalid"));
    uint8_t raw[2 * TC_EC_MAX_BYTES];
    const uint8_t* signature_bytes = signature;
    TC_EC_result result = TC_EC_ARGUMENT;
    int decoded = 1;
    if (der) {
      TC_DER_signature_pair pair;
      const size_t width = TC_EC_coordinate_bytes(curve);
      decoded = TC_DER_ecdsa_signature((TC_bytes){signature, signature_len}, &pair) == TC_TLV_OK;
      if (decoded)
        decoded = pair.r.length <= width && pair.s.length <= width;
      if (decoded) {
        /* The verifier takes fixed-width r || s; DER magnitudes borrow the input. */
        memset(raw, 0, sizeof raw);
        memcpy(raw + width - pair.r.length, pair.r.data, pair.r.length);
        memcpy(raw + 2 * width - pair.s.length, pair.s.data, pair.s.length);
        signature_bytes = raw;
        signature_len = 2 * width;
      }
    }
    if (decoded) {
      TC_work_budget work = {UINT32_MAX};
      result =
          TC_ECDSA_verify_digest(curve, (TC_bytes){key, key_len}, (TC_bytes){digest, digest_len},
                                 (TC_bytes){signature_bytes, signature_len}, &workspace, &work);
    }
    if (decoded && result != TC_EC_OK && result != TC_EC_INVALID)
      munit_errorf("ECDSA vector %s: unexpected status %d", fields[5], result);
    if ((result == TC_EC_OK) != !strcmp(fields[4], "valid"))
      munit_errorf("ECDSA vector %s: status %d, expected %s", fields[5], result, fields[4]);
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
  MunitSuite suite = {"/ecdsa", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  if (argc == 3 && (!strcmp(argv[1], "--vectors") || !strcmp(argv[1], "--der-vectors"))) {
    der = !strcmp(argv[1], "--der-vectors");
    path = argv[2];
    argc = 1;
  }
  return munit_suite_main(&suite, NULL, argc, argv);
}
