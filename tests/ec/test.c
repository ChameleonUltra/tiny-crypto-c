/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ec.h>
#if TC_ENABLE_X509_PUBLIC_KEY
#include <tiny_crypto/x509.h>
#endif
#include "munit.h"
#include "vector_curve.h"
#include "cavp.h"
#include "test_util.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

/* Pointer-and-length forms of the EC API with an ample work budget. */
static TC_EC_result ec_public(TC_EC_curve curve, const uint8_t* scalar, size_t scalar_length,
                              uint8_t* output, size_t output_length, TC_EC_workspace* workspace)
{
  TC_work_budget work = {UINT32_MAX};
  return TC_EC_public_key(curve, (TC_bytes){scalar, scalar_length},
                          (TC_buffer){output, output_length}, workspace, &work);
}

static TC_EC_result ec_validate(TC_EC_curve curve, const uint8_t* point, size_t length,
                                TC_EC_workspace* workspace)
{
  TC_work_budget work = {UINT32_MAX};
  return TC_EC_validate_public_key(curve, (TC_bytes){point, length}, workspace, &work);
}

static TC_EC_result ec_dh(TC_EC_curve curve, const uint8_t* scalar, size_t scalar_length,
                          const uint8_t* peer, size_t peer_length, uint8_t* output,
                          size_t output_length, TC_EC_workspace* workspace)
{
  TC_work_budget work = {UINT32_MAX};
  return TC_ECDH(curve, (TC_bytes){scalar, scalar_length}, (TC_bytes){peer, peer_length},
                 (TC_buffer){output, output_length}, workspace, &work);
}

static TC_EC_result ec_generate(TC_EC_curve curve, uint8_t* private_key, size_t private_length,
                                uint8_t* public_key, size_t public_length, TC_random_source random,
                                size_t attempts, TC_EC_workspace* workspace)
{
  TC_EC_execution execution = {random, attempts, {UINT32_MAX}};
  return TC_EC_generate_key_pair(curve, (TC_buffer){private_key, private_length},
                                 (TC_buffer){public_key, public_length}, workspace, &execution);
}

static TC_EC_result ecdsa_verify(TC_EC_curve curve, const uint8_t* public_key, size_t public_length,
                                 const uint8_t* digest, size_t digest_length,
                                 const uint8_t* signature, size_t signature_length,
                                 TC_ECDSA_workspace* workspace)
{
  TC_work_budget work = {UINT32_MAX};
  return TC_ECDSA_verify_digest(curve, (TC_bytes){public_key, public_length},
                                (TC_bytes){digest, digest_length},
                                (TC_bytes){signature, signature_length}, workspace, &work);
}

/* Signs with the public key derived from private_key, or a placeholder when
 * the private key is out of range. */
/* Sign with the public key derived from private_key. A failed derivation
 * leaves an invalid public key, which signing rejects. */
static TC_EC_result ecdsa_sign(TC_EC_curve curve, TC_bytes private_key, TC_bytes digest,
                               TC_buffer signature, TC_EC_execution execution,
                               TC_ECDSA_workspace* workspace)
{
  static uint8_t public_key[1 + 2 * TC_EC_MAX_BYTES];
  const size_t public_length = 1 + 2 * private_key.length;
  TC_EC_workspace key_workspace;
  memset(public_key, 0, sizeof public_key);
  public_key[0] = 4;
  (void)ec_public(curve, private_key.data, private_key.length, public_key, public_length,
                  &key_workspace);
  return TC_ECDSA_sign_digest_external_random(curve, private_key,
                                              (TC_bytes){public_key, public_length}, digest,
                                              signature, workspace, &execution);
}

static const struct {
  TC_EC_curve curve;
  size_t bytes;
  const char *generator, *twice, *order, *minus_one, *negative;
} vectors[] = {
#if TC_EC_ENABLE_P256
    {TC_EC_P256, 32,
     "046B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C2964FE342E2FE1A7F9B8EE7EB4A7C0"
     "F9E162BCE33576B315ECECBB6406837BF51F5",
     "047cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc4766997807775510db8ed040293d9ac69f7"
     "430dbba7dade63ce982299e04b79d227873d1",
     "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
     "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550",
     "046B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296b01cbd1c01e58065711814b583f"
     "061e9d431cca994cea1313449bf97c840ae0a"},
#endif
#if TC_EC_ENABLE_P384
    {TC_EC_P384, 48,
     "04AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E38727"
     "60AB73617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C"
     "90EA0E5F",
     "0408d999057ba3d2d969260045c55b97f089025959a6f434d651d207d19fb96e9e4fe0e86ebe0e64f85b96a9c7529"
     "5df618e80f1fa5b1b3cedb7bfe8dffd6dba74b275d875bc6cc43e904e505f256ab4255ffd43e94d39e22d61501e70"
     "0a940e80",
     "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52"
     "973",
     "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52"
     "972",
     "04AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E38727"
     "60AB7c9e821b569d9d390a26167406d6d23d6070be242d765eb831625ceec4a0f473ef59f4e30e2817e6285bce284"
     "6f15f1a0"},
#endif
};
static char** capture;
static const char* vector_path;

TC_TEST(wycheproof)
{
  static char line[32768];
  /* Leave room for deliberately oversized SubjectPublicKeyInfo encodings. */
  static uint8_t public_key[8192];
  uint8_t scalar[80], expected[TC_EC_MAX_BYTES], output[TC_EC_MAX_BYTES],
      unchanged[TC_EC_MAX_BYTES];
  TC_EC_workspace workspace;
  FILE* file;
  size_t count = 0;
  if (!vector_path)
    return MUNIT_SKIP;
  file = fopen(vector_path, "r");
  munit_assert_not_null(file);
  memset(unchanged, 0xa5, sizeof unchanged);
  while (fgets(line, sizeof line, file)) {
    char* fields[7];
    char* token = strtok(line, " \t\r\n");
    size_t columns = 0, scalar_length, public_length, expected_length, width;
    TC_EC_curve curve;
    TC_EC_result status = TC_EC_ARGUMENT;
    while (token) {
      munit_assert_size(columns, <, 7);
      fields[columns++] = token;
      token = strtok(NULL, " \t\r\n");
    }
    munit_assert_size(columns, ==, 7);
    curve = vector_curve(fields[0]);
    width = TC_EC_coordinate_bytes(curve);
    scalar_length = tc_test_hex(fields[2], scalar, sizeof scalar);
    public_length =
        strcmp(fields[3], "-") ? tc_test_hex(fields[3], public_key, sizeof public_key) : 0;
    expected_length =
        strcmp(fields[4], "-") ? tc_test_hex(fields[4], expected, sizeof expected) : 0;
    munit_assert_size(scalar_length * 2, ==, strlen(fields[2]));
    if (strcmp(fields[3], "-"))
      munit_assert_size(public_length * 2, ==, strlen(fields[3]));
    if (strcmp(fields[4], "-"))
      munit_assert_size(expected_length * 2, ==, strlen(fields[4]));
    munit_assert_true(strcmp(fields[5], "accept") == 0 || strcmp(fields[5], "reject") == 0);
    memset(&workspace, 0, sizeof workspace);
    memcpy(output, unchanged, sizeof output);
    if (strcmp(fields[1], "ecpoint") == 0) {
      status =
          ec_dh(curve, scalar, scalar_length, public_key, public_length, output, width, &workspace);
    }
#if TC_ENABLE_X509_PUBLIC_KEY
    else if (strcmp(fields[1], "asn") == 0) {
      TC_X509_public_key key;
      if (TC_X509_subject_public_key((TC_bytes){public_key, public_length}, &key) == TC_TLV_OK &&
          key.type == TC_KEY_EC && key.curve == curve)
        status = ec_dh(curve, scalar, scalar_length, key.key.data, key.key.length, output, width,
                       &workspace);
    }
#endif
    else
      munit_errorf("Unsupported encoding %s", fields[1]);
    if (strcmp(fields[5], "accept") == 0) {
      if (status != TC_EC_OK)
        munit_errorf("Wycheproof %s: rejected valid input", fields[6]);
      munit_assert_size(expected_length, ==, width);
      munit_assert_memory_equal(width, output, expected);
      munit_assert_memory_equal(sizeof output - width, output + width, unchanged + width);
    } else {
      if (status != TC_EC_INVALID && status != TC_EC_ARGUMENT)
        munit_errorf("Wycheproof %s %s: unexpected status %d", fields[0], fields[6], status);
      munit_assert_memory_equal(sizeof output, output, unchanged);
    }
    munit_assert_true(tc_test_all_zero(&workspace, sizeof workspace));
    ++count;
  }
  munit_assert_int(ferror(file), ==, 0);
  fclose(file);
  tc_test_report_records(count);
  return MUNIT_OK;
}

TC_TEST(signature_answers)
{
  TC_ECDSA_workspace workspace;
  uint8_t point[97], signature[96], order[48], complement[48], digest[48];
  for (size_t v = 0; v < sizeof vectors / sizeof vectors[0]; ++v) {
    size_t n = vectors[v].bytes;
    unsigned borrow = 0;
    munit_assert_size(tc_test_hex(vectors[v].generator, point, sizeof point), ==, 1 + 2 * n);
    munit_assert_size(tc_test_hex(vectors[v].order, order, sizeof order), ==, n);
    /* d = k = 1 and z = 0 gives Q = G and r = s = Gx for these curves. */
    memcpy(signature, point + 1, n);
    memcpy(signature + n, point + 1, n);
    memset(digest, 0, sizeof digest);
    munit_assert_int(
        ecdsa_verify(vectors[v].curve, point, 1 + 2 * n, digest, n, signature, 2 * n, &workspace),
        ==, TC_EC_OK);
    munit_assert_true(tc_test_all_zero(&workspace, sizeof workspace));
    for (size_t i = n; i > 0; --i) {
      unsigned subtrahend = signature[i - 1] + borrow;
      complement[i - 1] = (uint8_t)(order[i - 1] - subtrahend);
      borrow = order[i - 1] < subtrahend;
    }
    munit_assert_uint(borrow, ==, 0);
    /* Replacing s with n-s preserves an ECDSA signature. */
    memcpy(signature + n, complement, n);
    munit_assert_int(
        ecdsa_verify(vectors[v].curve, point, 1 + 2 * n, digest, n, signature, 2 * n, &workspace),
        ==, TC_EC_OK);
    memcpy(signature + n, signature, n);
    /* z = n-r makes u1*G + u2*Q the point at infinity. */
    munit_assert_int(ecdsa_verify(vectors[v].curve, point, 1 + 2 * n, complement, n, signature,
                                  2 * n, &workspace),
                     ==, TC_EC_INVALID);
    memcpy(signature + n, order, n);
    munit_assert_int(
        ecdsa_verify(vectors[v].curve, point, 1 + 2 * n, digest, n, signature, 2 * n, &workspace),
        ==, TC_EC_INVALID);
    memcpy(signature + n, signature, n);
    memcpy(signature, order, n);
    munit_assert_int(
        ecdsa_verify(vectors[v].curve, point, 1 + 2 * n, digest, n, signature, 2 * n, &workspace),
        ==, TC_EC_INVALID);
    munit_assert_true(tc_test_all_zero(&workspace, sizeof workspace));
  }
  return MUNIT_OK;
}

TC_TEST(known_answers)
{
  TC_EC_workspace w;
  uint8_t scalar[48] = {0}, point[97], expected[97], generator[97], shared[48];
  size_t i, n;
  for (i = 0; i < sizeof vectors / sizeof vectors[0]; ++i) {
    n = vectors[i].bytes;
    memset(scalar, 0, sizeof scalar);
    scalar[n - 1] = 1;
    munit_assert_size(tc_test_hex(vectors[i].generator, generator, sizeof generator), ==,
                      1 + 2 * n);
    munit_assert_int(ec_public(vectors[i].curve, scalar, n, point, 1 + 2 * n, &w), ==, TC_OK);
    munit_assert_memory_equal(1 + 2 * n, point, generator);
    munit_assert_true(tc_test_all_zero(&w, sizeof w));
    scalar[n - 1] = 2;
    munit_assert_size(tc_test_hex(vectors[i].twice, expected, sizeof expected), ==, 1 + 2 * n);
    munit_assert_int(ec_public(vectors[i].curve, scalar, n, point, 1 + 2 * n, &w), ==, TC_OK);
    munit_assert_memory_equal(1 + 2 * n, point, expected);
    munit_assert_int(ec_dh(vectors[i].curve, scalar, n, generator, 1 + 2 * n, shared, n, &w), ==,
                     TC_OK);
    munit_assert_memory_equal(n, shared, expected + 1);
    munit_assert_true(tc_test_all_zero(&w, sizeof w));
    munit_assert_size(tc_test_hex(vectors[i].minus_one, scalar, sizeof scalar), ==, n);
    munit_assert_size(tc_test_hex(vectors[i].negative, expected, sizeof expected), ==, 1 + 2 * n);
    munit_assert_int(ec_public(vectors[i].curve, scalar, n, point, 1 + 2 * n, &w), ==, TC_OK);
    munit_assert_memory_equal(1 + 2 * n, point, expected);
    munit_assert_int(ec_validate(vectors[i].curve, point, 1 + 2 * n, &w), ==, TC_EC_OK);
  }
  return MUNIT_OK;
}

TC_TEST(rejected_inputs)
{
  TC_EC_workspace w;
  uint8_t scalar[48] = {0}, point[97], output[97], saved[97];
  size_t i, n, length;
  memset(output, 0xa5, sizeof output);
  memcpy(saved, output, sizeof saved);
#if !TC_EC_ENABLE_P256
  munit_assert_int(ec_public(TC_EC_P256, scalar, 32, output, 65, &w), ==, TC_EC_UNSUPPORTED);
#endif
#if !TC_EC_ENABLE_P384
  munit_assert_int(ec_public(TC_EC_P384, scalar, 48, output, 97, &w), ==, TC_EC_UNSUPPORTED);
#endif
  for (i = 0; i < sizeof vectors / sizeof vectors[0]; ++i) {
    n = vectors[i].bytes;
    memset(scalar, 0, sizeof scalar);
    munit_assert_int(ec_public(vectors[i].curve, scalar, n, output, 1 + 2 * n, &w), ==,
                     TC_EC_INVALID);
    munit_assert_true(tc_test_all_zero(&w, sizeof w));
    munit_assert_size(tc_test_hex(vectors[i].order, scalar, sizeof scalar), ==, n);
    munit_assert_int(ec_public(vectors[i].curve, scalar, n, output, 1 + 2 * n, &w), ==,
                     TC_EC_INVALID);
    memset(scalar, 0xff, sizeof scalar);
    munit_assert_int(ec_public(vectors[i].curve, scalar, n, output, 1 + 2 * n, &w), ==,
                     TC_EC_INVALID);
    memset(scalar, 0, sizeof scalar);
    scalar[n - 1] = 1;
    munit_assert_size(tc_test_hex(vectors[i].generator, point, sizeof point), ==, 1 + 2 * n);
    for (length = 0; length < 1 + 2 * n; ++length)
      munit_assert_int(ec_validate(vectors[i].curve, point, length, &w), ==, TC_EC_INVALID);
    point[0] = 2;
    munit_assert_int(ec_dh(vectors[i].curve, scalar, n, point, 1 + 2 * n, output, n, &w), ==,
                     TC_EC_INVALID);
    point[0] = 4;
    point[n] ^= 1;
    munit_assert_int(ec_dh(vectors[i].curve, scalar, n, point, 1 + 2 * n, output, n, &w), ==,
                     TC_EC_INVALID);
    memset(point + 1, 0xff, n);
    munit_assert_int(ec_dh(vectors[i].curve, scalar, n, point, 1 + 2 * n, output, n, &w), ==,
                     TC_EC_INVALID);
    memset(point + 1, 0, 2 * n);
    munit_assert_int(ec_validate(vectors[i].curve, point, 1 + 2 * n, &w), ==, TC_EC_INVALID);
    munit_assert_int(ec_public(vectors[i].curve, scalar, n, scalar, n, &w), ==, TC_EC_ARGUMENT);
    munit_assert_int(ec_public(vectors[i].curve, scalar, n, (uint8_t*)&w, 1 + 2 * n, &w), ==,
                     TC_EC_ARGUMENT);
    munit_assert_int(ec_public(vectors[i].curve, scalar, n, output, 1 + 2 * n, NULL), ==,
                     TC_EC_ARGUMENT);
    munit_assert_int(ec_public((TC_EC_curve)0, scalar, n, output, 1 + 2 * n, &w), ==,
                     TC_EC_UNSUPPORTED);
    munit_assert_memory_equal(sizeof output, output, saved);
  }
  return MUNIT_OK;
}

TC_TEST(captured_answer)
{
  TC_EC_workspace w;
  uint8_t scalar[TC_EC_MAX_BYTES], peer[1 + 2 * TC_EC_MAX_BYTES], expected[sizeof peer],
      point[sizeof peer], z[TC_EC_MAX_BYTES], shared[TC_EC_MAX_BYTES];
  if (!capture)
    return MUNIT_SKIP;
  const TC_EC_curve curve = vector_curve(capture[0]);
  const size_t n = TC_EC_coordinate_bytes(curve);
  munit_assert_size(tc_test_hex(capture[1], scalar, sizeof scalar), ==, n);
  munit_assert_size(tc_test_hex(capture[2], expected, sizeof expected), ==, 1 + 2 * n);
  munit_assert_size(tc_test_hex(capture[3], peer, sizeof peer), ==, 1 + 2 * n);
  munit_assert_size(tc_test_hex(capture[4], z, sizeof z), ==, n);
  munit_assert_int(ec_public(curve, scalar, n, point, 1 + 2 * n, &w), ==, TC_EC_OK);
  munit_assert_memory_equal(1 + 2 * n, point, expected);
  munit_assert_int(ec_dh(curve, scalar, n, peer, 1 + 2 * n, shared, n, &w), ==, TC_EC_OK);
  munit_assert_memory_equal(n, shared, z);
  munit_assert_true(tc_test_all_zero(&w, sizeof w));
  return MUNIT_OK;
}

typedef struct {
  unsigned calls, invalid_first;
  int fail;
} SignRandom;

static TC_status sign_nonce(void* context, uint8_t* output, size_t length)
{
  SignRandom* source = context;
  if (source->fail)
    return TC_ERROR;
  memset(output, 0, length);
  if (!source->invalid_first || source->calls)
    output[length - 1] = 1;
  ++source->calls;
  return TC_OK;
}

static TC_status fixed_nonce(void* context, uint8_t* output, size_t length)
{
  const TC_bytes* value = context;
  if (value->length != length)
    return TC_ERROR;
  memcpy(output, value->data, length);
  return TC_OK;
}

TC_TEST(generation_answers)
{
  TC_EC_workspace workspace;
  uint8_t private_key[TC_EC_MAX_BYTES], public_key[1 + 2 * TC_EC_MAX_BYTES];
  uint8_t expected[1 + 2 * TC_EC_MAX_BYTES];
  SignRandom random;
  TC_random_source source = {sign_nonce, &random};
  size_t i, j;
  for (i = 0; i < sizeof vectors / sizeof vectors[0]; ++i) {
    size_t n = vectors[i].bytes;
    munit_assert_size(tc_test_hex(vectors[i].generator, expected, sizeof expected), ==, 1 + 2 * n);
    memset(private_key, 0xa5, sizeof private_key);
    memset(public_key, 0xa5, sizeof public_key);
    random = (SignRandom){0, 1, 0};
    munit_assert_int(
        ec_generate(vectors[i].curve, private_key, n, public_key, 1 + 2 * n, source, 2, &workspace),
        ==, TC_EC_OK);
    munit_assert_uint(random.calls, ==, 2);
    for (j = 0; j < n - 1; ++j)
      munit_assert_uint(private_key[j], ==, 0);
    munit_assert_uint(private_key[n - 1], ==, 1);
    munit_assert_memory_equal(1 + 2 * n, public_key, expected);
    munit_assert_true(tc_test_all_zero(&workspace, sizeof workspace));

    memset(private_key, 0xa5, sizeof private_key);
    memset(public_key, 0xa5, sizeof public_key);
    random = (SignRandom){0, 1, 0};
    munit_assert_int(
        ec_generate(vectors[i].curve, private_key, n, public_key, 1 + 2 * n, source, 1, &workspace),
        ==, TC_EC_LIMIT);
    for (j = 0; j < sizeof private_key; ++j)
      munit_assert_uint(private_key[j], ==, 0xa5);
    for (j = 0; j < sizeof public_key; ++j)
      munit_assert_uint(public_key[j], ==, 0xa5);
    random = (SignRandom){0, 0, 1};
    munit_assert_int(
        ec_generate(vectors[i].curve, private_key, n, public_key, 1 + 2 * n, source, 2, &workspace),
        ==, TC_EC_ERROR);
    for (j = 0; j < sizeof private_key; ++j)
      munit_assert_uint(private_key[j], ==, 0xa5);
    for (j = 0; j < sizeof public_key; ++j)
      munit_assert_uint(public_key[j], ==, 0xa5);
  }
  return MUNIT_OK;
}

TC_TEST(signing_rfc6979)
{
  /* RFC 6979 A.2.5 and A.2.6, SHA-256/P-256 and SHA-384/P-384, "sample".
   * The API takes the nonce from injected randomness, so these answers check
   * the ECDSA operation with the RFC 6979 nonces supplied directly. */
  static const struct {
    TC_EC_curve curve;
    size_t bytes;
    const char *private_key, *digest, *nonce, *signature;
  } answers[] = {
#if TC_EC_ENABLE_P256
      {TC_EC_P256, 32, "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721",
       "AF2BDBE1AA9B6EC1E2ADE1D694F41FC71A831D0268E9891562113D8A62ADD1BF",
       "A6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60",
       "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"
       "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8"},
#endif
#if TC_EC_ENABLE_P384
      {TC_EC_P384, 48,
       "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D8"
       "96D5724E4C70A825F872C9EA60D2EDF5",
       "9A9083505BC92276AEC4BE312696EF7BF3BF603F4BBD381196A029F340585312"
       "313BCA4A9B5B890EFEE42C77B1EE25FE",
       "94ED910D1A099DAD3254E9242AE85ABDE4BA15168EAF0CA87A555FD56D10FBCA"
       "2907E3E83BA95368623B8C4686915CF9",
       "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C"
       "81A648152E44ACF96E36DD1E80FABE46"
       "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94F"
       "A329C145786E679E7B82C71A38628AC8"},
#endif
  };
  TC_ECDSA_workspace workspace;
  uint8_t private_key[48], digest[48], nonce[48], signature[96], expected[96];
  size_t i;
  for (i = 0; i < sizeof answers / sizeof answers[0]; ++i) {
    size_t n = answers[i].bytes;
    TC_bytes fixed = {nonce, n};
    TC_random_source random = {fixed_nonce, &fixed};
    munit_assert_size(tc_test_hex(answers[i].private_key, private_key, sizeof private_key), ==, n);
    munit_assert_size(tc_test_hex(answers[i].digest, digest, sizeof digest), ==, n);
    munit_assert_size(tc_test_hex(answers[i].nonce, nonce, sizeof nonce), ==, n);
    munit_assert_size(tc_test_hex(answers[i].signature, expected, sizeof expected), ==, 2 * n);
    munit_assert_int(ecdsa_sign(answers[i].curve, (TC_bytes){private_key, n}, (TC_bytes){digest, n},
                                (TC_buffer){signature, 2 * n},
                                (TC_EC_execution){random, 1, {UINT32_MAX}}, &workspace),
                     ==, TC_EC_OK);
    munit_assert_memory_equal(2 * n, signature, expected);
    munit_assert_true(tc_test_all_zero(&workspace, sizeof workspace));
  }
  return MUNIT_OK;
}

TC_TEST(signing_rejects_invalid_keys_and_aliasing)
{
#if TC_EC_ENABLE_P256
  TC_ECDSA_workspace workspace;
  uint8_t key[32] = {0}, digest[32] = {1}, signature[64], overlapping[64] = {0};
  SignRandom random = {0, 0, 0};
  TC_random_source source = {sign_nonce, &random};
  memset(signature, 0xa5, sizeof signature);
  munit_assert_int(ecdsa_sign(TC_EC_P256, (TC_bytes){key, 32}, (TC_bytes){digest, 32},
                              (TC_buffer){signature, 64},
                              (TC_EC_execution){source, 1, {UINT32_MAX}}, &workspace),
                   ==, TC_EC_INVALID);
  munit_assert_true(tc_test_all_zero(&workspace, sizeof workspace));
  munit_assert_uint(random.calls, ==, 0);
  munit_assert_size(tc_test_hex("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
                                key, sizeof key),
                    ==, 32);
  munit_assert_int(ecdsa_sign(TC_EC_P256, (TC_bytes){key, 32}, (TC_bytes){digest, 32},
                              (TC_buffer){signature, 64},
                              (TC_EC_execution){source, 1, {UINT32_MAX}}, &workspace),
                   ==, TC_EC_INVALID);
  munit_assert_true(tc_test_all_zero(&workspace, sizeof workspace));
  munit_assert_uint(random.calls, ==, 0);
  for (size_t i = 0; i < sizeof signature; ++i)
    munit_assert_uint(signature[i], ==, 0xa5);
  overlapping[31] = 1;
  munit_assert_int(ecdsa_sign(TC_EC_P256, (TC_bytes){overlapping, 32}, (TC_bytes){digest, 32},
                              (TC_buffer){overlapping, 64},
                              (TC_EC_execution){source, 1, {UINT32_MAX}}, &workspace),
                   ==, TC_EC_ARGUMENT);
  munit_assert_uint(overlapping[31], ==, 1);
  munit_assert_uint(random.calls, ==, 0);
  munit_assert_int(ecdsa_sign(TC_EC_P256, (TC_bytes){overlapping, 32}, (TC_bytes){overlapping, 32},
                              (TC_buffer){signature, 64},
                              (TC_EC_execution){source, 1, {UINT32_MAX}}, &workspace),
                   ==, TC_EC_ARGUMENT);
  munit_assert_uint(random.calls, ==, 0);
  munit_assert_int(ecdsa_sign(TC_EC_P256, (TC_bytes){overlapping, 32}, (TC_bytes){digest, 32},
                              (TC_buffer){signature, 64},
                              (TC_EC_execution){source, 0, {UINT32_MAX}}, &workspace),
                   ==, TC_EC_LIMIT);
  munit_assert_uint(random.calls, ==, 0);
#else
#endif
  return MUNIT_OK;
}

TC_TEST(signing_answers)
{
  static const char* signatures[] = {
#if TC_EC_ENABLE_P256
      "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296"
      "1A43ADD58BC7B108DB6AC8BBF89860B9D49F9FD5EFBD1E3162F8AC0D3EE36F04",
#endif
#if TC_EC_ENABLE_P384
      "AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E387276"
      "0AB7"
      "45184D731A5427AE3D76855019B79CF061DC9BA1D764D3AA29341E51CE754F6B2E24AEF612000B004C4C7145579F"
      "0742",
#endif
  };
  TC_ECDSA_workspace workspace;
  TC_EC_workspace key_workspace;
  uint8_t private_key[48] = {0}, digest[48], signature[96], expected[96], public_key[97];
  SignRandom random;
  TC_random_source source = {sign_nonce, &random};
  size_t i, n;
  for (i = 0; i < sizeof vectors / sizeof vectors[0]; ++i) {
    n = vectors[i].bytes;
    memset(private_key, 0, sizeof private_key);
    private_key[n - 1] = 1;
    if (n == 48) {
      munit_assert_size(tc_test_hex("9A9083505BC92276AEC4BE312696EF7BF3BF603F4BBD381196A029F"
                                    "340585312313BCA4A9B5B890EFEE42C77B1EE25FE",
                                    digest, sizeof digest),
                        ==, 48);
    } else {
      munit_assert_size(
          tc_test_hex("AF2BDBE1AA9B6EC1E2ADE1D694F41FC71A831D0268E9891562113D8A62ADD1BF", digest,
                      sizeof digest),
          ==, 32);
    }
    munit_assert_size(tc_test_hex(signatures[i], expected, sizeof expected), ==, 2 * n);
    memset(signature, 0xa5, sizeof signature);
    random = (SignRandom){0, 1, 0};
    munit_assert_int(ecdsa_sign(vectors[i].curve, (TC_bytes){private_key, n},
                                (TC_bytes){digest, n == 48 ? 48 : 32},
                                (TC_buffer){signature, 2 * n},
                                (TC_EC_execution){source, 2, {UINT32_MAX}}, &workspace),
                     ==, TC_EC_OK);
    munit_assert_uint(random.calls, ==, 2);
    munit_assert_memory_equal(2 * n, signature, expected);
    munit_assert_true(tc_test_all_zero(&workspace, sizeof workspace));
    munit_assert_int(
        ec_public(vectors[i].curve, private_key, n, public_key, 1 + 2 * n, &key_workspace), ==,
        TC_EC_OK);
    munit_assert_int(ecdsa_verify(vectors[i].curve, public_key, 1 + 2 * n, digest,
                                  n == 48 ? 48 : 32, signature, 2 * n, &workspace),
                     ==, TC_EC_OK);

    memset(signature, 0xa5, sizeof signature);
    random = (SignRandom){0, 1, 0};
    munit_assert_int(ecdsa_sign(vectors[i].curve, (TC_bytes){private_key, n},
                                (TC_bytes){digest, n == 48 ? 48 : 32},
                                (TC_buffer){signature, 2 * n},
                                (TC_EC_execution){source, 1, {UINT32_MAX}}, &workspace),
                     ==, TC_EC_LIMIT);
    munit_assert_uint(random.calls, ==, 1);
    for (size_t j = 0; j < sizeof signature; ++j)
      munit_assert_uint(signature[j], ==, 0xa5);
    munit_assert_true(tc_test_all_zero(&workspace, sizeof workspace));
    random = (SignRandom){0, 0, 1};
    munit_assert_int(ecdsa_sign(vectors[i].curve, (TC_bytes){private_key, n},
                                (TC_bytes){digest, n == 48 ? 48 : 32},
                                (TC_buffer){signature, 2 * n},
                                (TC_EC_execution){source, 2, {UINT32_MAX}}, &workspace),
                     ==, TC_EC_ERROR);
    for (size_t j = 0; j < sizeof signature; ++j)
      munit_assert_uint(signature[j], ==, 0xa5);
    munit_assert_true(tc_test_all_zero(&workspace, sizeof workspace));
  }
#if TC_EC_ENABLE_P192
  {
    static const char* answer = "188DA80EB03090F67CBF20EB43A18800F4FF0AFD82FF1012"
                                "C7B983F05ACBFFB85F6D02C1D895A7C80F8227FFEBE89927";
    memset(private_key, 0, sizeof private_key);
    private_key[23] = 1;
    munit_assert_size(
        tc_test_hex("AF2BDBE1AA9B6EC1E2ADE1D694F41FC71A831D0268E9891562113D8A62ADD1BF", digest,
                    sizeof digest),
        ==, 32);
    munit_assert_size(tc_test_hex(answer, expected, sizeof expected), ==, 48);
    random = (SignRandom){0, 0, 0};
    munit_assert_int(ecdsa_sign(TC_EC_P192, (TC_bytes){private_key, 24}, (TC_bytes){digest, 32},
                                (TC_buffer){signature, 48},
                                (TC_EC_execution){source, 1, {UINT32_MAX}}, &workspace),
                     ==, TC_EC_OK);
    munit_assert_memory_equal(48, signature, expected);
    munit_assert_true(tc_test_all_zero(&workspace, sizeof workspace));
    munit_assert_int(ec_public(TC_EC_P192, private_key, 24, public_key, 49, &key_workspace), ==,
                     TC_EC_OK);
    munit_assert_int(
        ecdsa_verify(TC_EC_P192, public_key, 49, digest, 32, signature, 48, &workspace), ==,
        TC_EC_OK);
  }
#endif
  return MUNIT_OK;
}

TC_TEST(coordinate_bytes)
{
  munit_assert_size(TC_EC_coordinate_bytes(TC_EC_P192), ==, TC_EC_ENABLE_P192 ? 24 : 0);
  munit_assert_size(TC_EC_coordinate_bytes(TC_EC_P256), ==, TC_EC_ENABLE_P256 ? 32 : 0);
  munit_assert_size(TC_EC_coordinate_bytes(TC_EC_P384), ==, TC_EC_ENABLE_P384 ? 48 : 0);
  munit_assert_size(TC_EC_coordinate_bytes(TC_EC_P521), ==, TC_EC_ENABLE_P521 ? 66 : 0);
  munit_assert_size(TC_EC_coordinate_bytes(TC_EC_BRAINPOOL_P256), ==,
                    TC_EC_ENABLE_BRAINPOOL_P256 ? 32 : 0);
  munit_assert_size(TC_EC_coordinate_bytes(TC_EC_BRAINPOOL_P384), ==,
                    TC_EC_ENABLE_BRAINPOOL_P384 ? 48 : 0);
  munit_assert_size(TC_EC_coordinate_bytes(TC_EC_BRAINPOOL_P512), ==,
                    TC_EC_ENABLE_BRAINPOOL_P512 ? 64 : 0);
  munit_assert_size(TC_EC_coordinate_bytes((TC_EC_curve)0), ==, 0);
  munit_assert_size(TC_EC_coordinate_bytes((TC_EC_curve)99), ==, 0);
  for (size_t i = 0; i < sizeof vectors / sizeof vectors[0]; ++i) {
    munit_assert_size(TC_EC_coordinate_bytes(vectors[i].curve), ==, vectors[i].bytes);
    munit_assert_size(TC_EC_coordinate_bytes(vectors[i].curve), <=, TC_EC_MAX_BYTES);
    munit_assert_uint32(TC_EC_operation_work(vectors[i].curve, TC_EC_OPERATION_PUBLIC_KEY), ==,
                        16u * (uint32_t)vectors[i].bytes);
  }
  return MUNIT_OK;
}

/* The published generator is scalar 1 times G. This exercises parameter
 * selection, public derivation, validation, and ECDH without relying on a
 * second implementation. Brainpool values are from RFC 5639 section 3;
 * P-521 is from NIST SP 800-186. */
TC_TEST(standard_generators)
{
#if !(TC_EC_ENABLE_P521 || TC_EC_ENABLE_BRAINPOOL_P256 || TC_EC_ENABLE_BRAINPOOL_P384 ||           \
      TC_EC_ENABLE_BRAINPOOL_P512)
  return MUNIT_OK;
#else
  static const struct {
    TC_EC_curve curve;
    size_t bytes;
    unsigned bits;
    const char* point;
  } answers[] = {
#if TC_EC_ENABLE_P521
      {TC_EC_P521, 66, 521,
       "0400C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC"
       "127A"
       "2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B4468"
       "17AF"
       "BD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650"},
#endif
#if TC_EC_ENABLE_BRAINPOOL_P256
      {TC_EC_BRAINPOOL_P256, 32, 256,
       "048BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262547EF835C3DAC4FD97F8461A1"
       "461"
       "1DC9C27745132DED8E545C1D54C72F046997"},
#endif
#if TC_EC_ENABLE_BRAINPOOL_P384
      {TC_EC_BRAINPOOL_P384, 48, 384,
       "041D1C64F068CF45FFA2A63A81B7C13F6B8847A3E77EF14FE3DB7FCAFE0CBD10E8E826E03436D646AAEF87B2E24"
       "7D"
       "4AF1E8ABE1D7520F9C2A45CB1EB8E95CFD55262B70B29FEEC5864E19C054FF99129280E46462177918111428203"
       "4126"
       "3C5315"},
#endif
#if TC_EC_ENABLE_BRAINPOOL_P512
      {TC_EC_BRAINPOOL_P512, 64, 512,
       "0481AEE4BDD82ED9645A21322E9C4C6A9385ED9F70B5D916C1B43B62EEF4D0098EFF3B1F78E2D0D48D50D1687B9"
       "3B"
       "97D5F7C6D5047406A5E688B352209BCB9F8227DDE385D566332ECC0EABFA9CF7822FDF209F70024A57B1AA000C5"
       "5B88"
       "1F8111B2DCDE494A5F485E5BCA4BD88A2763AED1CA2B2FA8F0540678CD1E0F3AD80892"},
#endif
  };
  TC_EC_workspace workspace;
  uint8_t scalar[TC_EC_MAX_BYTES] = {0};
  uint8_t expected[1 + 2 * TC_EC_MAX_BYTES], actual[1 + 2 * TC_EC_MAX_BYTES];
  uint8_t shared[TC_EC_MAX_BYTES];
  for (size_t i = 0; i < sizeof answers / sizeof answers[0]; ++i) {
    const size_t bytes = answers[i].bytes;
    memset(scalar, 0, sizeof scalar);
    scalar[bytes - 1] = 1;
    munit_assert_size(tc_test_hex(answers[i].point, expected, sizeof expected), ==, 1 + 2 * bytes);
    munit_assert_int(ec_validate(answers[i].curve, expected, 1 + 2 * bytes, &workspace), ==,
                     TC_EC_OK);
    munit_assert_int(ec_public(answers[i].curve, scalar, bytes, actual, sizeof actual, &workspace),
                     ==, TC_EC_OK);
    if (memcmp(actual, expected, 1 + 2 * bytes) != 0)
      munit_logf(MUNIT_LOG_ERROR, "published generator mismatch for curve %u",
                 (unsigned)answers[i].curve);
    munit_assert_memory_equal(1 + 2 * bytes, actual, expected);
    munit_assert_int(ec_dh(answers[i].curve, scalar, bytes, expected, 1 + 2 * bytes, shared,
                           sizeof shared, &workspace),
                     ==, TC_EC_OK);
    munit_assert_memory_equal(bytes, shared, expected + 1);
    munit_assert_uint32(TC_EC_operation_work(answers[i].curve, TC_EC_OPERATION_PUBLIC_KEY), ==,
                        2u * answers[i].bits);
  }
#if TC_EC_ENABLE_P521
  expected[1] |= 0x80;
  munit_assert_int(ec_validate(TC_EC_P521, expected, 133, &workspace), ==, TC_EC_INVALID);
#endif
  return MUNIT_OK;
#endif
}

/* RFC 7027 Appendix A supplies independent private keys, public points, and
 * shared x-coordinates for the three Brainpool curves. */
TC_TEST(rfc7027_ecdh)
{
#if !(TC_EC_ENABLE_BRAINPOOL_P256 || TC_EC_ENABLE_BRAINPOOL_P384 || TC_EC_ENABLE_BRAINPOOL_P512)
  return MUNIT_OK;
#else
  static const struct {
    TC_EC_curve curve;
    size_t bytes;
    const char *private_a, *public_a, *public_b, *shared_x;
  } answers[] = {
#if TC_EC_ENABLE_BRAINPOOL_P256
      {TC_EC_BRAINPOOL_P256, 32, "81DB1EE100150FF2EA338D708271BE38300CB54241D79950F77B063039804F1D",
       "0444106E913F92BC02A1705D9953A8414DB95E1AAA49E81D9E85F929A8E3100BE58AB4846F11CACCB73CE49CBDD"
       "120"
       "F5A900A69FD32C272223F789EF10EB089BDC",
       "048D2D688C6CF93E1160AD04CC4429117DC2C41825E1E9FCA0ADDD34E6F1B39F7B990C57520812BE512641E4703"
       "483"
       "2106BC7D3E8DD0E4C7F1136D7006547CEC6A",
       "89AFC39D41D3B327814B80940B042590F96556EC91E6AE7939BCE31F3A18BF2B"},
#endif
#if TC_EC_ENABLE_BRAINPOOL_P384
      {TC_EC_BRAINPOOL_P384, 48,
       "1E20F5E048A5886F1F157C74E91BDE2B98C8B52D58E5003D57053FC4B0BD65D6F15EB5D1EE1610DF87079514362"
       "7D042",
       "0468B665DD91C195800650CDD363C625F4E742E8134667B767B1B476793588F885AB698C852D4A6E77A252D6380"
       "FCAF"
       "06855BC91A39C9EC01DEE36017B7D673A931236D2F1F5C83942D049E3FA20607493E0D038FF2FD30C2AB67D15C8"
       "5F7FAA59",
       "044D44326F269A597A5B58BBA565DA5556ED7FD9A8A9EB76C25F46DB69D19DC8CE6AD18E404B15738B2086DF37E"
       "71D1"
       "EB462D692136DE56CBE93BF5FA3188EF58BC8A3A0EC6C1E151A21038A42E9185329B5B275903D192F8D4E1F32FE"
       "9CC78C48",
       "0BD9D3A7EA0B3D519D09D8E48D0785FB744A6B355E6304BC51C229FBBCE239BBADF6403715C35D4FB2A5444F575"
       "D4F42"},
#endif
#if TC_EC_ENABLE_BRAINPOOL_P512
      {TC_EC_BRAINPOOL_P512, 64,
       "16302FF0DBBB5A8D733DAB7141C1B45ACBC8715939677F6A56850A38BD87BD59B09E80279609FF333EB9D4C0612"
       "31FB26"
       "F92EEB04982A5F1D1764CAD57665422",
       "040A420517E406AAC0ACDCE90FCD71487718D3B953EFD7FBEC5F7F27E28C6149999397E91E029E06457DB2D3E64"
       "0668B"
       "392C2A7E737A7F0BF04436D11640FD09FD72E6882E8DB28AAD36237CD25D580DB23783961C8DC52DFA2EC138AD4"
       "72A0FCEF"
       "3887CF62B623B2A87DE5C588301EA3E5FC269B373B60724F5E82A6AD147FDE7",
       "049D45F66DE5D67E2E6DB6E93A59CE0BB48106097FF78A081DE781CDB31FCE8CCBAAEA8DD4320C4119F1E9CD437"
       "A2EAB"
       "3731FA9668AB268D871DEDA55A5473199F2FDC313095BCDD5FB3A91636F07A959C8E86B5636A1E930E8396049CB"
       "481961D3"
       "65CC11453A06C719835475B12CB52FC3C383BCE35E27EF194512B71876285FA",
       "A7927098655F1F9976FA50A9D566865DC530331846381C87256BAF3226244B76D36403C024D7BBF0AA0803EAFF4"
       "05D3D"
       "24F11A9B5C0BEF679FE1454B21C4CD1F"},
#endif
  };
  TC_EC_workspace workspace;
  uint8_t private_a[TC_EC_MAX_BYTES], public_a[1 + 2 * TC_EC_MAX_BYTES];
  uint8_t public_b[1 + 2 * TC_EC_MAX_BYTES], expected[TC_EC_MAX_BYTES];
  uint8_t actual[1 + 2 * TC_EC_MAX_BYTES];
  for (size_t i = 0; i < sizeof answers / sizeof answers[0]; ++i) {
    const size_t n = answers[i].bytes;
    munit_assert_size(tc_test_hex(answers[i].private_a, private_a, sizeof private_a), ==, n);
    munit_assert_size(tc_test_hex(answers[i].public_a, public_a, sizeof public_a), ==, 1 + 2 * n);
    munit_assert_size(tc_test_hex(answers[i].public_b, public_b, sizeof public_b), ==, 1 + 2 * n);
    munit_assert_size(tc_test_hex(answers[i].shared_x, expected, sizeof expected), ==, n);
    munit_assert_int(ec_public(answers[i].curve, private_a, n, actual, sizeof actual, &workspace),
                     ==, TC_EC_OK);
    munit_assert_memory_equal(1 + 2 * n, actual, public_a);
    munit_assert_int(ec_dh(answers[i].curve, private_a, n, public_b, 1 + 2 * n, actual,
                           sizeof actual, &workspace),
                     ==, TC_EC_OK);
    munit_assert_memory_equal(n, actual, expected);
  }
  return MUNIT_OK;
#endif
}

/* NIST P-521 scalar 2 crosses the 64-byte boundary and forces point doubling. */
TC_TEST(p521_scalar_two)
{
#if !TC_EC_ENABLE_P521
  return MUNIT_OK;
#else
  static const char expected_hex[] =
      "0400433C219024277E7E682FCB288148C282747403279B1CCC06352C6E5505D769BE97B3B204DA6EF55507AA104A"
      "3A35C"
      "5AF41CF2FA364D60FD967F43E3933BA6D783D00F4BB8CC7F86DB26700A7F3ECEEEED3F0B5C6B5107C4DA97740AB2"
      "1A2"
      "9906C42DBBB3E377DE9F251F6B93937FA99A3248F4EAFCBE95EDC0F4F71BE356D661F41B02";
  TC_EC_workspace workspace;
  uint8_t scalar[66] = {0}, expected[133], actual[133];
  scalar[65] = 2;
  munit_assert_size(tc_test_hex(expected_hex, expected, sizeof expected), ==, sizeof expected);
  munit_assert_int(ec_public(TC_EC_P521, scalar, sizeof scalar, actual, sizeof actual, &workspace),
                   ==, TC_EC_OK);
  munit_assert_memory_equal(sizeof actual, actual, expected);
  return MUNIT_OK;
#endif
}

/* Valid P1363 signatures from the vendored Project Wycheproof corpus. The
 * source files and their license are recorded under tests/vectors/wycheproof. */
TC_TEST(extended_ecdsa_verify)
{
#if !(TC_EC_ENABLE_P521 || TC_EC_ENABLE_BRAINPOOL_P256 || TC_EC_ENABLE_BRAINPOOL_P384 ||           \
      TC_EC_ENABLE_BRAINPOOL_P512)
  return MUNIT_OK;
#else
  static const struct {
    TC_EC_curve curve;
    size_t bytes;
    const char *public_key, *digest, *signature;
  } answers[] = {
#if TC_EC_ENABLE_BRAINPOOL_P256
      {TC_EC_BRAINPOOL_P256, 32,
       "04019a2d9637743a63ddaefdbca0ee229a163b809b9b145e5313bbeb8defeab9d6548caf89bf5ba494994041456"
       "5123433"
       "6401b9b2843a579ed152e090f11b9e59",
       "bb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023",
       "0a5f8c70ba2d0842d5d0f841f160ad15195769a8159bfe692634d73d469d111f426e857aad3ff7aa96e4d200c03"
       "b45f1"
       "846a36d089ee3917768ca1a0d6d4da6e"},
#endif
#if TC_EC_ENABLE_BRAINPOOL_P384
      {TC_EC_BRAINPOOL_P384, 48,
       "04192ed5ce547d2336911d3f6cecba227f08df077f6242a9147a914e854e6e32d325fd23ccc42921dc4a7e4c2eb"
       "71defd"
       "3631e69079ba982e7a1cad0a39eff47fc6d6e3a280d081286b624886ba1f3069671ec1a29986d84fb79736d2799"
       "e6fc21",
       "f9b127f0d81ebcd17b7ba0ea131c660d340b05ce557c82160e0f793de07d38179023942871acb7002dfafdfffc8"
       "deace",
       "0e8e114a1c351405560bf8d47b166bfe957087a8003b353433b6144f7ee7d6f79c8dd14ef229fa7a2f2782bf337"
       "08b91"
       "83aa7ba485dc060df9922f9ccc5da29adb75d44671d18bad0636d2e09c5e2f95e892a79b9fd3b37e1f798b157b5"
       "67a24"},
#endif
#if TC_EC_ENABLE_BRAINPOOL_P512
      {TC_EC_BRAINPOOL_P512, 64,
       "0467cea1bedf84cbdcba69a05bb2ce3a2d1c9d911d236c480929a16ad697b45a6ca127079fe8d7868671e28ef33"
       "bdf931"
       "9e2e51c84b190ac5c91b51baf0a980ba500a7e79006194b5378f65cbe625ef2c47c64e56040d873b995b5b1ebaa"
       "4a6ce"
       "971da164391ff619af3bcfc71c5e1ad27ee0e859c2943e2de8ef7c43d3c976e9b",
       "43f800fbeaf9238c58af795bcdad04bc49cd850c394d3382953356b023210281757b30e19218a37cbd612086fbc"
       "158caa"
       "8b4e1acb2ec00837e5d941f342fb3cc",
       "0bd2593447cc6c02caf99d60418dd42e9a194c910e6755ed0c7059acac656b04ccfe1e8348462ee43066823aee2"
       "fed7c"
       "a012e9890dfb69866d7ae88b6506f9c744b42304e693796618d090dbcb2a2551c3cb78534611e61fd9d1a5c0938"
       "b5b8e"
       "c6ed53d2d28999eabbd8e7792d167fcf582492403a6a0f7cc94c73a28fb76b71"},
#endif
#if TC_EC_ENABLE_P521
      {TC_EC_P521, 66,
       "04005c6457ec088d532f482093965ae53ccd07e556ed59e2af945cd8c7a95c1c644f8a56a8a8a3cd77392ddd861"
       "e8a924"
       "dac99c69069093bd52a52fa6c56004a074508007878d6d42e4b4dd1e9c0696cb3e19f63033c3db4e60d473259b3"
       "ebe079"
       "aaf0a986ee6177f8217a78c68b813f7e149a4e56fd9562c07fed3d895942d7d101cb83f6",
       "43f800fbeaf9238c58af795bcdad04bc49cd850c394d3382953356b023210281757b30e19218a37cbd612086fbc"
       "158caa"
       "8b4e1acb2ec00837e5d941f342fb3cc",
       "004e4223ee43e8cb89de3b1339ffc279e582f82c7ab0f71bbde43dbe374ac75ffbef29acdf8e70750b9a04f66fd"
       "a48351"
       "de7bbfd515720b0ec5cd736f9b73bdf864501d74a2f6d95be8d4cb64f02d16d6b785a1246b4ebd206dc596818bb"
       "95325"
       "3245f5a27a24a1aae1e218fdccd8cd7d4990b666d4bf4902b84fdad123f941fe906d948"},
#endif
  };
  TC_ECDSA_workspace workspace;
  uint8_t public_key[1 + 2 * TC_EC_MAX_BYTES];
  uint8_t digest[64], signature[2 * TC_EC_MAX_BYTES];
  for (size_t i = 0; i < sizeof answers / sizeof answers[0]; ++i) {
    const size_t n = answers[i].bytes;
    const size_t digest_length = answers[i].curve == TC_EC_BRAINPOOL_P256   ? 32
                                 : answers[i].curve == TC_EC_BRAINPOOL_P384 ? 48
                                                                            : 64;
    munit_assert_size(tc_test_hex(answers[i].public_key, public_key, sizeof public_key), ==,
                      1 + 2 * n);
    munit_assert_size(tc_test_hex(answers[i].digest, digest, sizeof digest), ==, digest_length);
    munit_assert_size(tc_test_hex(answers[i].signature, signature, sizeof signature), ==, 2 * n);
    const TC_EC_result valid = ecdsa_verify(answers[i].curve, public_key, 1 + 2 * n, digest,
                                            digest_length, signature, 2 * n, &workspace);
    if (valid != TC_EC_OK)
      munit_logf(MUNIT_LOG_ERROR, "Wycheproof signature rejected for curve %u",
                 (unsigned)answers[i].curve);
    munit_assert_int(valid, ==, TC_EC_OK);
    signature[0] ^= 1;
    munit_assert_int(ecdsa_verify(answers[i].curve, public_key, 1 + 2 * n, digest, digest_length,
                                  signature, 2 * n, &workspace),
                     ==, TC_EC_INVALID);
  }
  return MUNIT_OK;
#endif
}

/* A short caller output buffer returns LIMIT before any work, RNG request or
 * output write. Received data of the wrong length returns INVALID. */
TC_TEST(short_output_and_lengths)
{
  TC_EC_workspace workspace;
  TC_ECDSA_workspace signature_workspace;
  uint8_t scalar[TC_EC_MAX_BYTES], point[1 + 2 * TC_EC_MAX_BYTES];
  uint8_t output[1 + 2 * TC_EC_MAX_BYTES], digest[TC_EC_MAX_BYTES] = {1};
  uint8_t signature[2 * TC_EC_MAX_BYTES] = {0}, generated[TC_EC_MAX_BYTES];
  SignRandom random = {0, 0, 0};
  TC_random_source source = {sign_nonce, &random};
  for (size_t i = 0; i < sizeof vectors / sizeof vectors[0]; ++i) {
    const TC_EC_curve curve = vectors[i].curve;
    const size_t n = vectors[i].bytes;
    TC_work_budget work = {UINT32_MAX};
    memset(scalar, 0, sizeof scalar);
    scalar[n - 1] = 1;
    munit_assert_size(tc_test_hex(vectors[i].generator, point, sizeof point), ==, 1 + 2 * n);
    memset(output, 0xa5, sizeof output);
    memset(&workspace, 0x5a, sizeof workspace);
    memset(&signature_workspace, 0x5a, sizeof signature_workspace);

    munit_assert_int(TC_EC_public_key(curve, (TC_bytes){scalar, n}, (TC_buffer){output, 2 * n},
                                      &workspace, &work),
                     ==, TC_EC_LIMIT);
    munit_assert_int(TC_ECDH(curve, (TC_bytes){scalar, n}, (TC_bytes){point, 1 + 2 * n},
                             (TC_buffer){output, n - 1}, &workspace, &work),
                     ==, TC_EC_LIMIT);
    TC_EC_execution execution = {source, 4, {UINT32_MAX}};
    memset(generated, 0xa5, sizeof generated);
    munit_assert_int(TC_EC_generate_key_pair(curve, (TC_buffer){generated, n - 1},
                                             (TC_buffer){output, 1 + 2 * n}, &workspace,
                                             &execution),
                     ==, TC_EC_LIMIT);
    munit_assert_int(TC_EC_generate_key_pair(curve, (TC_buffer){generated, n},
                                             (TC_buffer){output, 2 * n}, &workspace, &execution),
                     ==, TC_EC_LIMIT);
    for (size_t j = 0; j < sizeof generated; ++j)
      munit_assert_uint(generated[j], ==, 0xa5);
    munit_assert_int(TC_ECDSA_sign_digest_external_random(
                         curve, (TC_bytes){scalar, n}, (TC_bytes){point, 1 + 2 * n},
                         (TC_bytes){digest, n}, (TC_buffer){output, 2 * n - 1},
                         &signature_workspace, &execution),
                     ==, TC_EC_LIMIT);
    munit_assert_uint32(work.remaining, ==, UINT32_MAX);
    munit_assert_uint32(execution.work.remaining, ==, UINT32_MAX);
    munit_assert_uint(random.calls, ==, 0);
    for (size_t j = 0; j < sizeof output; ++j)
      munit_assert_uint(output[j], ==, 0xa5);

    /* Wrong-length keys and signatures are bad data. */
    munit_assert_int(TC_EC_public_key(curve, (TC_bytes){scalar, n - 1},
                                      (TC_buffer){output, sizeof output}, &workspace, &work),
                     ==, TC_EC_INVALID);
    munit_assert_int(TC_EC_validate_public_key(curve, (TC_bytes){point, 2 * n}, &workspace, &work),
                     ==, TC_EC_INVALID);
    munit_assert_int(TC_ECDH(curve, (TC_bytes){scalar, n}, (TC_bytes){point, 2 * n},
                             (TC_buffer){output, n}, &workspace, &work),
                     ==, TC_EC_INVALID);
    munit_assert_int(TC_ECDSA_verify_digest(curve, (TC_bytes){point, 1 + 2 * n},
                                            (TC_bytes){digest, n}, (TC_bytes){signature, 2 * n - 1},
                                            &signature_workspace, &work),
                     ==, TC_EC_INVALID);
    munit_assert_int(
        TC_ECDSA_sign_digest_external_random(curve, (TC_bytes){scalar, n}, (TC_bytes){point, 2 * n},
                                             (TC_bytes){digest, n}, (TC_buffer){output, 2 * n},
                                             &signature_workspace, &execution),
        ==, TC_EC_INVALID);
    /* Invalid data is reported before a short output buffer. */
    munit_assert_int(TC_ECDH(curve, (TC_bytes){scalar, n}, (TC_bytes){point, 2 * n},
                             (TC_buffer){output, n - 1}, &workspace, &work),
                     ==, TC_EC_INVALID);
    munit_assert_uint32(work.remaining, ==, UINT32_MAX);
    munit_assert_uint(random.calls, ==, 0);
    for (size_t j = 0; j < sizeof output; ++j)
      munit_assert_uint(output[j], ==, 0xa5);
    /* Checks before arithmetic leave both workspaces untouched. */
    for (size_t j = 0; j < sizeof workspace; ++j)
      munit_assert_uint(((const uint8_t*)&workspace)[j], ==, 0x5a);
    for (size_t j = 0; j < sizeof signature_workspace; ++j)
      munit_assert_uint(((const uint8_t*)&signature_workspace)[j], ==, 0x5a);

    /* NULL pointers are argument errors, reported before curve and length. */
    munit_assert_int(TC_ECDSA_verify_digest(curve, (TC_bytes){point, 1 + 2 * n},
                                            (TC_bytes){NULL, n}, (TC_bytes){signature, 1},
                                            &signature_workspace, &work),
                     ==, TC_EC_ARGUMENT);
    munit_assert_int(TC_EC_public_key((TC_EC_curve)0, (TC_bytes){NULL, 0},
                                      (TC_buffer){output, sizeof output}, &workspace, &work),
                     ==, TC_EC_ARGUMENT);
    munit_assert_int(TC_EC_public_key((TC_EC_curve)0, (TC_bytes){scalar, 1}, (TC_buffer){output, 1},
                                      &workspace, &work),
                     ==, TC_EC_UNSUPPORTED);
  }
  return MUNIT_OK;
}

/* Signing checks its first attempt's work and a nonzero attempt count before
 * any arithmetic. A short budget or zero attempts returns LIMIT with the
 * workspace, work, RNG and output unchanged. */
TC_TEST(sign_budget_preflight)
{
  TC_ECDSA_workspace workspace;
  uint8_t scalar[TC_EC_MAX_BYTES], point[1 + 2 * TC_EC_MAX_BYTES];
  uint8_t digest[TC_EC_MAX_BYTES] = {1}, output[2 * TC_EC_MAX_BYTES];
  SignRandom random = {0, 0, 0};
  const TC_random_source source = {sign_nonce, &random};
  for (size_t i = 0; i < sizeof vectors / sizeof vectors[0]; ++i) {
    const TC_EC_curve curve = vectors[i].curve;
    const size_t n = vectors[i].bytes;
    const uint32_t cost = TC_EC_operation_work(curve, TC_EC_OPERATION_SIGN);
    memset(scalar, 0, sizeof scalar);
    scalar[n - 1] = 1;
    munit_assert_size(tc_test_hex(vectors[i].generator, point, sizeof point), ==, 1 + 2 * n);
    const TC_EC_execution cases[] = {{source, 4, {cost - 1}}, {source, 0, {UINT32_MAX}}};
    for (size_t c = 0; c < sizeof cases / sizeof cases[0]; ++c) {
      TC_EC_execution execution = cases[c];
      memset(&workspace, 0x5a, sizeof workspace);
      memset(output, 0xa5, sizeof output);
      munit_assert_int(
          TC_ECDSA_sign_digest_external_random(curve, (TC_bytes){scalar, n},
                                               (TC_bytes){point, 1 + 2 * n}, (TC_bytes){digest, n},
                                               (TC_buffer){output, 2 * n}, &workspace, &execution),
          ==, TC_EC_LIMIT);
      munit_assert_uint32(execution.work.remaining, ==, cases[c].work.remaining);
      munit_assert_uint(random.calls, ==, 0);
      for (size_t j = 0; j < sizeof workspace; ++j)
        munit_assert_uint(((const uint8_t*)&workspace)[j], ==, 0x5a);
      for (size_t j = 0; j < sizeof output; ++j)
        munit_assert_uint(output[j], ==, 0xa5);
    }
  }
  return MUNIT_OK;
}

/* A span whose address range wraps is a caller error, found before any read. */
TC_TEST(wrapping_spans)
{
#if TC_EC_ENABLE_P256
  TC_EC_workspace workspace;
  TC_work_budget work = {UINT32_MAX};
  uint8_t scalar[32] = {0}, output[65];
  scalar[31] = 1;
  const uint8_t* wrapping = (const uint8_t*)(UINTPTR_MAX - 15u);
  munit_assert_int(TC_EC_public_key(TC_EC_P256, (TC_bytes){wrapping, 32},
                                    (TC_buffer){output, sizeof output}, &workspace, &work),
                   ==, TC_EC_ARGUMENT);
  munit_assert_int(TC_EC_public_key(TC_EC_P256, (TC_bytes){scalar, 32},
                                    (TC_buffer){(uint8_t*)wrapping, sizeof output}, &workspace,
                                    &work),
                   ==, TC_EC_ARGUMENT);
  TC_ECDSA_workspace verification;
  TC_work_budget empty = {0};
  /* Span checks precede the work charge, even on a depleted budget. */
  munit_assert_int(TC_ECDSA_verify_digest(TC_EC_P256, (TC_bytes){output, sizeof output},
                                          (TC_bytes){wrapping, 32}, (TC_bytes){output, 64},
                                          &verification, &empty),
                   ==, TC_EC_ARGUMENT);
  munit_assert_uint(work.remaining, ==, UINT32_MAX);
#endif
  return MUNIT_OK;
}

/* The work counter is written during the call, so a peer or signer public
 * key that contains it is an argument error with the key bytes unchanged. */
TC_TEST(work_overlaps_public_key)
{
  TC_EC_workspace workspace;
  TC_ECDSA_workspace signature_workspace;
  uint8_t scalar[TC_EC_MAX_BYTES], output[2 * TC_EC_MAX_BYTES], digest[TC_EC_MAX_BYTES] = {1};
  union {
    uint8_t bytes[1 + 2 * TC_EC_MAX_BYTES];
    TC_work_budget work;
    TC_EC_execution execution;
  } shared;
  uint8_t before[sizeof shared];
  SignRandom random = {0, 0, 0};
  for (size_t i = 0; i < sizeof vectors / sizeof vectors[0]; ++i) {
    const TC_EC_curve curve = vectors[i].curve;
    const size_t n = vectors[i].bytes;
    memset(scalar, 0, sizeof scalar);
    scalar[n - 1] = 1;
    memset(&shared, 0, sizeof shared);
    munit_assert_size(tc_test_hex(vectors[i].generator, shared.bytes, sizeof shared.bytes), ==,
                      1 + 2 * n);
    memcpy(before, &shared, sizeof shared);
    munit_assert_int(TC_ECDH(curve, (TC_bytes){scalar, n}, (TC_bytes){shared.bytes, 1 + 2 * n},
                             (TC_buffer){output, n}, &workspace, &shared.work),
                     ==, TC_EC_ARGUMENT);
    munit_assert_memory_equal(sizeof shared, &shared, before);
    munit_assert_int(TC_EC_validate_public_key(curve, (TC_bytes){shared.bytes, 1 + 2 * n},
                                               &workspace, &shared.work),
                     ==, TC_EC_ARGUMENT);
    munit_assert_memory_equal(sizeof shared, &shared, before);
    {
      const TC_ECDSA_sign_options options = {curve == TC_EC_P256 ? TC_HASH_SHA256 : TC_HASH_SHA384,
                                             1};
      munit_assert_int(TC_ECDSA_sign_digest(curve, &options, (TC_bytes){scalar, n},
                                            (TC_bytes){shared.bytes, 1 + 2 * n},
                                            (TC_bytes){digest, n}, (TC_buffer){output, 2 * n},
                                            &signature_workspace, &shared.work),
                       ==, TC_EC_ARGUMENT);
      munit_assert_memory_equal(sizeof shared, &shared, before);
    }
    munit_assert_int(TC_ECDSA_verify_digest(curve, (TC_bytes){shared.bytes, 1 + 2 * n},
                                            (TC_bytes){digest, n}, (TC_bytes){output, 2 * n},
                                            &signature_workspace, &shared.work),
                     ==, TC_EC_ARGUMENT);
    munit_assert_memory_equal(sizeof shared, &shared, before);
    shared.execution.random = (TC_random_source){sign_nonce, &random};
    shared.execution.random_attempts = 1;
    shared.execution.work.remaining = UINT32_MAX;
    memcpy(before, &shared, sizeof shared);
    munit_assert_int(TC_ECDSA_sign_digest_external_random(
                         curve, (TC_bytes){scalar, n}, (TC_bytes){shared.bytes, 1 + 2 * n},
                         (TC_bytes){digest, n}, (TC_buffer){output, 2 * n}, &signature_workspace,
                         &shared.execution),
                     ==, TC_EC_ARGUMENT);
    munit_assert_memory_equal(sizeof shared, &shared, before);
    munit_assert_uint(random.calls, ==, 0);
  }
  return MUNIT_OK;
}

static MunitTest tests[] = {
    {"/wycheproof", wycheproof, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/known-answers", known_answers, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/signature-answers", signature_answers, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/signing-answers", signing_answers, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/signing-rfc6979", signing_rfc6979, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/signing-invalid", signing_rejects_invalid_keys_and_aliasing, NULL, NULL,
     MUNIT_TEST_OPTION_NONE, NULL},
    {"/generation-answers", generation_answers, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/rejected-inputs", rejected_inputs, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/coordinate-bytes", coordinate_bytes, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/standard-generators", standard_generators, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/rfc7027-ecdh", rfc7027_ecdh, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/p521-scalar-two", p521_scalar_two, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/extended-ecdsa-verify", extended_ecdsa_verify, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/short-output", short_output_and_lengths, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/sign-budget-preflight", sign_budget_preflight, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/wrapping-spans", wrapping_spans, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {"/work-overlaps-public-key", work_overlaps_public_key, NULL, NULL, MUNIT_TEST_OPTION_NONE,
     NULL},
    {"/captured-answer", captured_answer, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
    {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
static const MunitSuite suite = {"/ec", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
int main(int argc, char* argv[])
{
  if (argc == 3 && strcmp(argv[1], "--vectors") == 0) {
    char* args[] = {argv[0], (char*)"/ec/wycheproof", NULL};
    vector_path = argv[2];
    return munit_suite_main(&suite, NULL, 2, args);
  }
  if (argc == 7 && strcmp(argv[1], "--capture") == 0) {
    char* args[] = {argv[0], (char*)"/ec/captured-answer", NULL};
    capture = argv + 2;
    return munit_suite_main(&suite, NULL, 2, args);
  }
  return munit_suite_main(&suite, NULL, argc, argv);
}
