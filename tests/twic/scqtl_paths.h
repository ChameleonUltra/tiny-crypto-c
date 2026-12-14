/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/x509_path.h>

typedef enum {
  PATH_OK,
  ISSUER_ABSENT,
  LEAF_EXPIRED,
  BAD_LEAF_SIGNATURE,
  PATH_RESULTS
} path_expectation;

typedef struct {
  TC_X509_store_array store;
  TC_X509_store_source source;
  TC_X509_path_workspace workspace;
  size_t counts[PATH_RESULTS];
} path_checks;

/* RFC 5280 section 6.1.3(a). Path rejection alone cannot distinguish
 * a missing issuer from an expired leaf or an invalid signature. */
static void check_path_failure(TC_bytes der, const path_checks* checks, path_expectation expected)
{
  const TC_X509_certificate leaf = read_certificate(der);
  int order, valid;
  munit_assert_int(TC_X509_valid_at(&leaf, &replay_at, &valid), ==, TC_TLV_OK);
  munit_assert_int(valid, ==, expected != LEAF_EXPIRED);
  munit_assert_int(TC_X509_time_compare(&leaf.not_after, &replay_at, &order), ==, TC_TLV_OK);
  munit_assert_int(order < 0, ==, expected == LEAF_EXPIRED);
  size_t work = 1000000;
  const TC_X509_signature_provider provider = native_provider();
  size_t matches = 0;
  for (size_t i = 0; i < checks->store.candidate_count; ++i) {
    const TC_X509_certificate issuer = read_certificate(checks->store.candidates[i]);
    int matched;
    munit_assert_int(TC_X509_name_equal(leaf.issuer, issuer.subject, &limits,
                                        &checks->workspace.names, &work, &matched),
                     ==, TC_TLV_OK);
    if (matched) {
      ++matches;
      munit_assert_int(TC_X509_signature_verify(&leaf, &issuer.public_key, &provider, &work), ==,
                       expected == BAD_LEAF_SIGNATURE ? TC_X509_SIGNATURE_INVALID
                                                      : TC_X509_SIGNATURE_VALID);
    }
  }
  munit_assert_size(matches, ==, expected == ISSUER_ABSENT ? 0 : 1);
}

static void check_path(TC_bytes der, path_checks* checks, path_expectation expected, size_t root)
{
  const TC_X509_path_options options = {.at = replay_at,
                                        .parsing = limits,
                                        .max_certificates = 3,
                                        .max_input = 16384,
                                        .max_work = 2000000,
                                        .signatures = native_provider()};
  TC_bytes chain[3];
  TC_X509_search_frame frames[3];
  const TC_X509_search_workspace search = {chain, frames, 3};
  TC_X509_search_report report;
  const TC_X509_path_status status =
      TC_X509_path_build(der, &checks->source, &options, &checks->workspace, &search, &report);
  ++checks->counts[expected];
  if (expected != PATH_OK) {
    munit_assert_int(status, ==, TC_X509_PATH_INVALID);
    check_path_failure(der, checks, expected);
    return;
  }
  munit_assert_int(status, ==, TC_X509_PATH_VALID);
  munit_assert_size(report.count, ==, 2);
  munit_assert_size(report.anchor_index, ==, root);
  munit_assert_size(report.path[0].length, ==, checks->store.candidates[root].length);
  munit_assert_memory_equal(report.path[0].length, report.path[0].data,
                            checks->store.candidates[root].data);
  munit_assert_size(report.path[1].length, ==, der.length);
  munit_assert_memory_equal(der.length, report.path[1].data, der.data);
}

static void check_card_paths(const capture* card, path_checks* checks)
{
  const char* dir = card->directory;
  size_t root = 2;
  if (card->legacy || strncmp(dir, "TC-40-", 6) == 0)
    root = 0;
  else if (strncmp(dir, "TC-39-", 6) == 0)
    root = 1;
  path_expectation signer = PATH_OK, key = PATH_OK;
  if (strncmp(dir, "TC-05-", 6) == 0)
    signer = ISSUER_ABSENT;
  if (strncmp(dir, "TC-10-", 6) == 0)
    key = ISSUER_ABSENT;
  if (strncmp(dir, "TC-11-", 6) == 0)
    key = LEAF_EXPIRED;
  if (strncmp(dir, "TC-25-", 6) == 0)
    key = BAD_LEAF_SIGNATURE;
  if (strncmp(dir, "TC-26-", 6) == 0)
    signer = BAD_LEAF_SIGNATURE;

  uint8_t bytes[4096], decoded[4096];
  munit_logf(MUNIT_LOG_INFO, "%s CHUID signer path", dir);
  TC_PIV_CHUID chuid;
  TC_bytes encoded = read_fixture(dir, "signed-chuid.bin", bytes, sizeof bytes);
  const TC_PIV_CMS_object object = read_signed_chuid(encoded, &chuid);
  check_path(object.certificate, checks, signer, root);
  const TC_buffer output = {decoded, sizeof decoded};
  munit_logf(MUNIT_LOG_INFO, "%s PIV 9E path", dir);
  encoded = read_fixture(dir, "piv-card-auth-cert.bin", bytes, sizeof bytes);
  check_path(decode_certificate(encoded, TC_PIV_CERTIFICATE_SLOT, output), checks, key, root);
  if (!card->legacy) {
    munit_logf(MUNIT_LOG_INFO, "%s TWIC 9E path", dir);
    encoded = read_fixture(dir, "card-auth-cert.bin", bytes, sizeof bytes);
    check_path(decode_certificate(encoded, TC_PIV_CERTIFICATE_TWIC, output), checks, key, root);
  }
}

TC_TEST(paths)
{
  /* Only roots from the published test store are anchors. The three
   * issuing CAs remain untrusted candidates during discovery. */
  static const char* const roots[] = {"root1.der", "root2.der", "root3.der"};
  static const char* const issuers[] = {"ca1.der", "ca2.der", "ca3.der"};
  uint8_t root_der[3][2048], ca_der[3][2048];
  TC_X509_store_anchor anchors[3];
  TC_bytes candidates[3];
  TC_TLV_frame frames[32];
  TC_bytes oids[64];
  const TC_X509_workspace scratch = {{frames, 32}, oids, 64};
  for (size_t i = 0; i < 3; ++i) {
    const TC_bytes der = read_fixture("scqtl-trust-v3", roots[i], root_der[i], sizeof root_der[i]);
    const TC_X509_certificate cert = read_certificate(der);
    munit_assert_int(TC_X509_store_anchor_from_certificate(&cert, &limits, &scratch, &anchors[i]),
                     ==, TC_TLV_OK);
    candidates[i] = read_fixture("scqtl-trust-v3", issuers[i], ca_der[i], sizeof ca_der[i]);
  }
  path_checks checks = {.store = {candidates, 3, anchors, 3}};
  munit_assert_int(TC_X509_store_array_source(&checks.store, &checks.source), ==, TC_TLV_OK);
  const TC_X509_path_capacity capacity = {32, 64, 512, 32, 64, 64, 64, 16, 64, 3};
  size_t size;
  munit_assert_int(TC_X509_path_workspace_size(&capacity, &size), ==, TC_RESULT_OK);
  TC_buffer arena = {munit_malloc(size), size};
  munit_assert_int(TC_X509_path_workspace_init(&capacity, arena, &checks.workspace), ==,
                   TC_RESULT_OK);
  for (size_t i = 0; i < sizeof cards / sizeof *cards; ++i)
    if (strcmp(cards[i].directory, "PR-01-le-ff") != 0)
      check_card_paths(&cards[i], &checks);
  free(arena.data);
  munit_assert_size(checks.counts[PATH_OK], ==, 87);
  munit_assert_size(checks.counts[ISSUER_ABSENT], ==, 3);
  munit_assert_size(checks.counts[LEAF_EXPIRED], ==, 2);
  munit_assert_size(checks.counts[BAD_LEAF_SIGNATURE], ==, 3);
  return MUNIT_OK;
}
