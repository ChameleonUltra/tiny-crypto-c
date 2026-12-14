/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/rsa.h>
#include "../../src/rsa_padding_internal.h"
#include "munit.h"
#include "test_util.h"
#include "cavp.h"
#include "hash_name.h"
#include <stdio.h>
#include <string.h>

static const char* path;

static TC_status blinding_bytes(void* context, uint8_t* output, size_t length)
{
  (void)context;
  /* Fixed blinding makes corpus runs reproducible. */
  memset(output, 0, length);
  output[length - 1] = 2;
  return TC_OK;
}

static TC_bytes decode(const char* text, uint8_t* output, size_t capacity)
{
  size_t length = strcmp(text, "-") ? tc_test_hex(text, output, capacity) : 0;
  if (strcmp(text, "-"))
    munit_assert_size(length * 2, ==, strlen(text));
  return (TC_bytes){output, length};
}

static TC_status fixed_seed(void* context, uint8_t* output, size_t length)
{
  TC_bytes* seed = context;
  if (length != seed->length)
    return TC_ERROR;
  memcpy(output, seed->data, length);
  seed->length = 0;
  return TC_OK;
}

TC_TEST(encryption)
{
  /* RSA Laboratories PKCS #1 v2.0, oaep-vect.txt, examples 1.1 through 10.6.
   * 1024 and 2048 bits use public encryption. The remaining widths exercise
   * EME-OAEP directly after checking the public API rejects those widths. */
  static const struct {
    const char *modulus, *exponent;
    struct {
      const char *message, *seed, *answer;
    } examples[6];
  } keys[] = {
#include "oaep_pkcs1.inc"
  };
  const TC_RSA_oaep_options options = {TC_HASH_SHA1, TC_HASH_SHA1, {NULL, 0}};
  TC_RSA_word words[TC_RSA_ENCRYPT_WORKSPACE_WORDS(2048)];
  const TC_RSA_workspace workspace = {words, sizeof words / sizeof *words};
  uint8_t modulus[256], exponent[4], input[64], seed[20], expected[256], output[256];
  size_t encrypted = 0, padded = 0;
  munit_assert_size(sizeof keys / sizeof *keys, ==, 10);
  for (size_t i = 0; i < sizeof keys / sizeof *keys; ++i) {
    const TC_RSA_public_key key = {decode(keys[i].modulus, modulus, sizeof modulus),
                                   decode(keys[i].exponent, exponent, sizeof exponent)};
    const size_t width = key.modulus.length;
    const int supported = width == 128 || width == 256;
    for (size_t j = 0; j < 6; ++j) {
      const TC_bytes message = decode(keys[i].examples[j].message, input, sizeof input);
      TC_bytes supplied_seed = decode(keys[i].examples[j].seed, seed, sizeof seed);
      munit_assert_size(supplied_seed.length, ==, sizeof seed);
      munit_assert_size(decode(keys[i].examples[j].answer, expected, sizeof expected).length, ==,
                        width);
      TC_RSA_execution execution = {{fixed_seed, &supplied_seed}, 0, {UINT32_MAX}};
      memset(output, 0xa5, sizeof output);
      const TC_buffer destination = {output, width};
      const TC_RSA_result status =
          TC_RSA_encrypt_oaep(&key, &options, message, destination, &workspace, &execution);
      if (supported) {
        munit_assert_int(status, ==, TC_RSA_OK);
        munit_assert_size(supplied_seed.length, ==, 0);
        ++encrypted;
      } else {
        munit_assert_int(status, ==, TC_RSA_UNSUPPORTED);
        munit_assert_size(supplied_seed.length, ==, sizeof seed);
        for (size_t k = 0; k < sizeof output; ++k)
          munit_assert_uint(output[k], ==, 0xa5);
        TC_hash_context hash;
        uint8_t block[64];
        uint32_t work = UINT32_MAX;
        munit_assert_int(tc_rsa_oaep_encode(&options, destination, message, supplied_seed,
                                            (tc_rsa_hash_scratch){block, &hash}, &work),
                         ==, TC_RSA_OK);
        ++padded;
      }
      if (memcmp(output, expected, width))
        munit_errorf("PKCS #1 OAEP example %u.%u mismatch", (unsigned)i + 1, (unsigned)j + 1);
    }
  }
  munit_assert_size(encrypted, ==, 12);
  munit_assert_size(padded, ==, 48);
  return MUNIT_OK;
}

TC_TEST(vectors)
{
  enum { KEY_BYTES = 512, PAYLOAD_BYTES = 8192, FIELD_COUNT = 12 };
  char line[65536];
  uint8_t components[5][KEY_BYTES], label[PAYLOAD_BYTES], ciphertext[PAYLOAD_BYTES];
  uint8_t expected[PAYLOAD_BYTES], output[KEY_BYTES];
  TC_RSA_word words[TC_RSA_DECRYPT_WORKSPACE_WORDS(4096)];
  size_t count = 0;
  FILE* file = fopen(path, "r");
  munit_assert_not_null(file);
  while (fgets(line, sizeof line, file)) {
    char* fields[FIELD_COUNT];
    size_t columns = 0;
    for (char* token = strtok(line, " \t\r\n"); token; token = strtok(NULL, " \t\r\n")) {
      munit_assert_size(columns, <, FIELD_COUNT);
      fields[columns++] = token;
    }
    munit_assert_size(columns, ==, FIELD_COUNT);
    TC_bytes key_parts[5];
    for (size_t i = 0; i < 5; ++i)
      key_parts[i] = decode(fields[i], components[i], KEY_BYTES);
    TC_RSA_private_key key = {
        {key_parts[0], key_parts[1]}, key_parts[2], key_parts[3], key_parts[4], NULL};
    TC_bytes associated = decode(fields[7], label, sizeof label);
    TC_bytes encrypted = decode(fields[8], ciphertext, sizeof ciphertext);
    TC_bytes message = decode(fields[9], expected, sizeof expected);
    munit_assert_true(!strcmp(fields[10], "valid") || !strcmp(fields[10], "invalid"));
    const int valid = !strcmp(fields[10], "valid");
    TC_RSA_workspace workspace = {
        words,
        TC_RSA_workspace_words(TC_RSA_OPERATION_DECRYPT, (unsigned)(key_parts[0].length * 8))};
    munit_assert_size(workspace.capacity, >, 0);
    memset(words, 0xa5, sizeof words);
    memset(output, 0xa5, sizeof output);
    size_t recovered = SIZE_MAX;
    const TC_RSA_oaep_options options = {hash_algorithm(fields[5]), hash_algorithm(fields[6]),
                                         associated};
    TC_RSA_execution execution = {{blinding_bytes, NULL}, 1, {UINT32_MAX}};
    TC_RSA_result result =
        TC_RSA_decrypt_oaep(&key, &options, encrypted, (TC_buffer){output, sizeof output},
                            &recovered, &workspace, &execution);
    if (result != (valid ? TC_RSA_OK : TC_RSA_INVALID))
      munit_errorf("OAEP vector %s: status %d, expected %s", fields[11], result, fields[10]);
    if (valid) {
      munit_assert_size(recovered, ==, message.length);
      munit_assert_memory_equal(recovered, output, message.data);
    } else
      munit_assert_size(recovered, ==, SIZE_MAX);
    for (size_t i = valid ? recovered : 0; i < sizeof output; ++i)
      munit_assert_uint(output[i], ==, 0xa5);
    const size_t used = workspace.capacity * sizeof *words;
    for (size_t i = 0; i < sizeof words; ++i)
      munit_assert_uint(((uint8_t*)words)[i], ==,
                        encrypted.length != key_parts[0].length || i >= used ? 0xa5 : 0);
    ++count;
  }
  munit_assert_int(ferror(file), ==, 0);
  munit_assert_int(fclose(file), ==, 0);
  tc_test_report_records(count);
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {{"/encrypt", encryption, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  MunitSuite suite = {"/rsa-oaep", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  if (argc == 3 && !strcmp(argv[1], "--vectors")) {
    tests[0].name = "/vectors";
    tests[0].test = vectors;
    path = argv[2];
    argc = 1;
  }
  return munit_suite_main(&suite, NULL, argc, argv);
}
