/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/hash.h>
#include <tiny_crypto/piv_card.h>
#include <tiny_crypto/piv_certificate.h>
#include <tiny_crypto/piv_chuid.h>
#include <tiny_crypto/piv_cms.h>
#include <tiny_crypto/piv_key_proof.h>
#include <tiny_crypto/piv_printed.h>
#include <tiny_crypto/piv_security.h>
#include <tiny_crypto/twic_ccl.h>
#include <tiny_crypto/twic_tpk.h>
#include <tiny_crypto/x509_crypto.h>
#include <tiny_crypto/x509_crl.h>
#include "scripted_transport.h"
#include "test_util.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
  const char* directory;
  int legacy;
  const tc_script_step* steps;
  size_t count;
  const tc_script_step* piv;
  size_t piv_count;
} capture;

static const capture cards[] = {
#include "scqtl.inc"
};

static TC_bytes read_fixture(const char* directory, const char* file, uint8_t* out, size_t capacity)
{
  char path[160];
  const int size = snprintf(path, sizeof path, "%s/%s", directory, file);
  munit_assert_int(size, >, 0);
  munit_assert_size((size_t)size, <, sizeof path);
  FILE* input = fopen(path, "rb");
  munit_assert_not_null(input);
  const size_t length = fread(out, 1, capacity, input);
  munit_assert_size(length, >, 0);
  munit_assert_int(fgetc(input), ==, EOF);
  munit_assert_int(ferror(input), ==, 0);
  munit_assert_int(fclose(input), ==, 0);
  return (TC_bytes){out, length};
}

static const TC_TLV_limits limits = {65536, 65536, 4096, 32};
static const TC_X509_time replay_at = {2026, 12, 8, 12, 0, 0};

static TC_bytes fixture_value(TC_bytes encoded, uint8_t tag)
{
  TC_TLV_element element;
  munit_assert_int(TC_TLV_read(encoded, TC_TLV_ISO7816, &limits, &element), ==, TC_TLV_OK);
  munit_assert_size(element.encoded.length, ==, encoded.length);
  munit_assert_size(element.header.tag_length, ==, 1);
  munit_assert_uint8(element.header.tag[0], ==, tag);
  return element.value;
}

static TC_X509_signature_provider native_provider(void)
{
  static TC_ECDSA_workspace ec;
  static TC_RSA_word words[TC_RSA_VERIFY_WORKSPACE_WORDS(4096)];
  static const TC_RSA_workspace rsa = {words, sizeof words / sizeof *words};
  static const TC_X509_native_workspace native = {&ec, &rsa, TC_X509_NATIVE_DEFAULT_SIGNATURE_WORK};
  return TC_X509_native_provider(&native);
}

static TC_X509_certificate read_certificate(TC_bytes der)
{
  TC_TLV_frame frames[32];
  TC_bytes oids[64];
  const TC_X509_workspace workspace = {{frames, 32}, oids, 64};
  TC_X509_certificate cert;
  munit_assert_int(TC_X509_read(der, &limits, &workspace, &cert), ==, TC_TLV_OK);
  return cert;
}

static TC_PIV_CHUID read_twic_chuid(TC_bytes encoded)
{
  TC_PIV_CHUID chuid;
  munit_assert_int(
      TC_PIV_CHUID_read(encoded, TC_PIV_CHUID_CONTAINER, TC_CHUID_PROFILE_TWIC_SIGNED, &chuid), ==,
      TC_TLV_OK);
  return chuid;
}

#include "scqtl_signatures.h"

/* Replay the recording's challenge once. This source is confined to the test. */
static TC_status replay_random(void* context, uint8_t* out, size_t length)
{
  TC_bytes* recorded = context;
  if (length != recorded->length)
    return TC_ERROR;
  memcpy(out, recorded->data, length);
  recorded->length = 0;
  return TC_OK;
}

static TC_bytes decode_certificate(TC_bytes encoded, TC_PIV_certificate_profile profile,
                                   TC_buffer decoded)
{
  static TC_GZIP_workspace gzip;
  TC_PIV_certificate container;
  size_t work = 1000000;
  munit_assert_int(TC_PIV_certificate_decode(encoded, profile, decoded.capacity, &gzip, &work,
                                             decoded, &container),
                   ==, TC_TLV_OK);
  return container.certificate;
}

static void prove(const capture* card, TC_PIV_link* link, TC_bytes encoded)
{
  const TC_X509_signature_provider provider = native_provider();
  uint8_t decoded[8192], seed[127];
  const TC_bytes der =
      decode_certificate(encoded, TC_PIV_CERTIFICATE_TWIC, (TC_buffer){decoded, sizeof decoded});
  const TC_X509_certificate cert = read_certificate(der);
  TC_bytes random = read_fixture(card->directory, "twic-9e-random.bin", seed, sizeof seed);
  munit_assert_size(random.length, ==, sizeof seed);
  const TC_TWIC_nexgen_proof_request request = {&cert, TC_TWIC_NEXGEN_PROOF_TWIC_APPLICATION,
                                                cert.public_key.bits == 384
                                                    ? TC_TWIC_NEXGEN_PROOF_ECDSA_P384
                                                    : TC_TWIC_NEXGEN_PROOF_RSA_2048_PKCS1_V15};
  TC_PIV_key_proof_workspace proof;
  TC_work_budget budget = {1000000};
  const TC_PIV_result expected =
      strncmp(card->directory, "TC-09-", 6) == 0 ? TC_PIV_INVALID : TC_PIV_OK;
  munit_assert_int(TC_TWIC_nexgen_key_prove(link, &request,
                                            (TC_random_source){replay_random, &random}, &provider,
                                            &proof, &budget),
                   ==, expected);
  munit_assert_size(random.length, ==, 0);
}

#include "scqtl_piv.h"
#include "scqtl_paths.h"

static TC_bytes replay_twic(const capture* card, TC_buffer response)
{
  munit_logf(MUNIT_LOG_INFO, "%s", card->directory);
  tc_script script;
  tc_script_init(&script, card->steps, card->count);
  TC_PIV_link link;
  const TC_PIV_link_options options = {{TC_APDU_SHORT, 0, 512, 0, 0}, TC_PIV_CONTACT, 0};
  uint8_t scratch[512], selection[512], saved[8192];
  munit_assert_int(TC_PIV_link_init(&link, tc_script_transport(&script), &options,
                                    (TC_buffer){scratch, sizeof scratch}),
                   ==, TC_PIV_OK);
  TC_PIV_application app;
  munit_assert_int(TC_PIV_select(&link, TC_PIV_APPLICATION_TWIC, 0,
                                 (TC_buffer){selection, sizeof selection}, &app),
                   ==, TC_PIV_OK);
  munit_assert_int(app.profile, ==, card->legacy ? TC_TWIC_LEGACY_CARD : TC_TWIC_NEXGEN_CARD);
  const uint8_t tag[] = {0x5f, 0xc1, card->legacy ? 2 : 1};
  TC_PIV_data_object object;
  const TC_PIV_result read = TC_PIV_get_data(&link, (TC_bytes){tag, sizeof tag}, response, &object);
  if (strcmp(card->directory, "PR-01-le-ff") == 0) {
    /* The diagnostic asks for 255 bytes. This transport expects the exact recorded Le. */
    munit_assert_int(read, ==, TC_PIV_ERROR);
    munit_assert_size(script.mismatch, ==, 3);
    munit_assert_size(script.sent_length[2], ==, 5);
    munit_assert_uint8(script.sent[2][4], ==, 0);
  } else {
    munit_assert_int(read, ==, TC_PIV_OK);
    const TC_bytes expected =
        read_fixture(card->directory, card->legacy ? "signed-chuid.bin" : "card-auth-cert.bin",
                     saved, sizeof saved);
    munit_assert_size(object.encoded.length, ==, expected.length);
    munit_assert_memory_equal(expected.length, object.encoded.data, expected.data);
    if (!card->legacy)
      prove(card, &link, object.encoded);
    munit_assert_size(script.mismatch, ==, 0);
    munit_assert_size(script.next, ==, card->count);
  }
  TC_PIV_link_clear(&link);
  return read == TC_PIV_OK && !card->legacy ? object.encoded : (TC_bytes){0};
}

TC_TEST(replay)
{
  uint8_t response[8192];
  for (size_t i = 0; i < sizeof cards / sizeof *cards; ++i) {
    replay_twic(&cards[i], (TC_buffer){response, sizeof response});
  }
  return MUNIT_OK;
}

static TC_bytes identifier(const char* directory, uint8_t* buffer)
{
  const TC_bytes encoded = read_fixture(directory, "signed-chuid.bin", buffer, 8192);
  const TC_PIV_CHUID chuid = read_twic_chuid(encoded);
  munit_assert_size(chuid.fascn.length, ==, TC_TWIC_CCL_FASCN_BYTES);
  return chuid.fascn;
}

static void check_list(const char* directory, const char* csv_name, const char* index_name,
                       const TC_bytes* probes, const int* expected, size_t count)
{
  uint8_t csv_data[512], index_data[128];
  const TC_bytes csv = read_fixture(directory, csv_name, csv_data, sizeof csv_data);
  const TC_bytes image = read_fixture(directory, index_name, index_data, sizeof index_data);
  TC_TWIC_CCL_index index;
  munit_assert_int(TC_TWIC_CCL_index_from_memory(&image, 16, &index), ==, TC_TWIC_CCL_OK);
  for (size_t i = 0; i < count; ++i) {
    int listed = -1, packed = -1;
    munit_assert_int(TC_TWIC_CCL_contains(csv, probes[i], 16, &listed), ==, TC_TWIC_CCL_OK);
    munit_assert_int(TC_TWIC_CCL_index_contains(&index, probes[i], 16, &packed), ==,
                     TC_TWIC_CCL_OK);
    munit_assert_int(listed, ==, expected[i]);
    munit_assert_int(packed, ==, expected[i]);
  }
}

static TC_PIV_certificate_identity nexgen_identity(TC_bytes der)
{
  const TC_PIV_certificate_identity_request request = {der, {0}, TC_TWIC_NEXGEN_CARD, 0x9e};
  TC_TLV_frame frames[32];
  TC_bytes oids[64];
  const TC_X509_workspace workspace = {{frames, 32}, oids, 64};
  TC_PIV_certificate_identity identity;
  size_t work = 1000000;
  munit_assert_int(
      TC_PIV_certificate_identity_read(&request, &limits, &workspace, &work, &identity), ==,
      TC_TLV_OK);
  return identity;
}

TC_TEST(cancellation)
{
  uint8_t data[3][8192], raw[8192], decoded[8192];
  const TC_bytes encoded =
      read_fixture("TC-24-all-9e-le-00", "card-auth-cert.bin", raw, sizeof raw);
  const TC_bytes der =
      decode_certificate(encoded, TC_PIV_CERTIFICATE_TWIC, (TC_buffer){decoded, sizeof decoded});
  const TC_PIV_certificate_identity identity = nexgen_identity(der);
  const TC_bytes probes[] = {identifier("TC-01-all-9e-le-00", data[0]),
                             identifier("TC-21-all-9e-le-00", data[1]),
                             identifier("TC-24-all-9e-le-00", data[2]), identity.identifiers.fascn};
  munit_assert_size(probes[3].length, ==, TC_TWIC_CCL_FASCN_BYTES);
  munit_assert_memory_equal(probes[3].length, probes[1].data, probes[3].data);
  check_list("synthetic-ccl", "tc21-chuid-tc24-9e.csv", "tc21-chuid-tc24-9e.bin", probes,
             (int[]){0, 1, 0, 1}, 4);
  check_list("synthetic-ccl", "tc24-chuid-only.csv", "tc24-chuid-only.bin", probes,
             (int[]){0, 0, 1, 0}, 4);
  check_list("synthetic-ccl", "both-identifiers.csv", "both-identifiers.bin", probes,
             (int[]){0, 1, 1, 1}, 4);
  return MUNIT_OK;
}

#include "scqtl_revocation.h"
#include "scqtl_pmo.h"

TC_TEST(pmo_cancelled)
{
  uint8_t data[2][8192];
  const TC_bytes probes[] = {identifier("TC-01-all-9e-le-00", data[0]),
                             identifier("TC-23-all-9e-le-00", data[1])};
  check_list("../pmo", "tc23.csv", "tc23.bin", probes, (int[]){0, 1}, 2);
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  const int pmo = argc == 2 && strcmp(argv[1], "--pmo") == 0;
  MunitTest tests[] = {{"/replay", replay, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {"/ccl", cancellation, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {"/dated-lists", dated_lists, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {"/crls", captured_crls, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {"/signatures", signatures, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {"/paths", paths, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {"/piv", piv_replay, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  MunitTest pmo_tests[] = {
      {"/TC-01/Dual mode", pmo_dual_mode, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/TC-40/NEXGEN only", pmo_nexgen_only, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/TC-23/Card Cancelled", pmo_cancelled, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/TC-39/Golden SHA-1", pmo_golden_sha1, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/Golden face metadata", pmo_face_metadata, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  MunitSuite profiles[] = {{"/pmo", pmo_tests, NULL, 1, MUNIT_SUITE_OPTION_NONE}, {0}};
  const MunitSuite suite = {"/twic/scqtl", tests, pmo ? profiles : NULL, 1,
                            MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, pmo ? 1 : argc, argv);
}
