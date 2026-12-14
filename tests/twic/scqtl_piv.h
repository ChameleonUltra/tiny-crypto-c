/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */

static void check_piv_select_difference(const capture* card)
{
  /* SP 800-73-5 Part 2 section 3.1.1. The link issues the complete AID.
   * Assert that this command differs from the actual nine-byte selection. */
  static const uint8_t full[] = {0, 0xa4, 4, 0, 11, 0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0, 0};
  tc_script script;
  tc_script_init(&script, card->piv, 1);
  TC_PIV_link link;
  const TC_PIV_link_options options = {{TC_APDU_SHORT, 0, 1, 0, 0}, TC_PIV_CONTACT, 0};
  uint8_t scratch[512], selection[512];
  munit_assert_int(TC_PIV_link_init(&link, tc_script_transport(&script), &options,
                                    (TC_buffer){scratch, sizeof scratch}),
                   ==, TC_PIV_OK);
  TC_PIV_application app;
  munit_assert_int(TC_PIV_select(&link, TC_PIV_APPLICATION_PIV, 0,
                                 (TC_buffer){selection, sizeof selection}, &app),
                   ==, TC_PIV_ERROR);
  munit_assert_size(script.mismatch, ==, 1);
  munit_assert_size(script.sent_length[0], ==, sizeof full);
  munit_assert_memory_equal(sizeof full, script.sent[0], full);
  TC_PIV_link_clear(&link);
}

static TC_bytes piv_exchange(TC_APDU_channel* channel, TC_APDU_command command, TC_buffer output,
                             const char* directory, const char* name)
{
  TC_APDU_response response;
  munit_assert_int(TC_APDU_transceive(channel, &command, output, &response), ==, TC_APDU_OK);
  munit_assert_uint16(response.sw, ==, 0x9000);
  if (name) {
    uint8_t saved[4096];
    TC_bytes expected = read_fixture(directory, name, saved, sizeof saved);
    munit_assert_size(response.data.length, ==, expected.length);
    munit_assert_memory_equal(expected.length, response.data.data, expected.data);
  } else {
    /* The Legacy capture and PMO's synthetic empty application return status only. */
    munit_assert_size(response.data.length, ==, 0);
  }
  return response.data;
}

static void check_piv_proof(const capture* card, TC_APDU_channel* channel, TC_bytes encoded)
{
  uint8_t decoded[4096], seed[48], saved[256], data[270], response[512];
  TC_bytes der =
      decode_certificate(encoded, TC_PIV_CERTIFICATE_SLOT, (TC_buffer){decoded, sizeof decoded});
  const TC_X509_certificate cert = read_certificate(der);
  const TC_PIV_key_policy policy = {card->legacy ? TC_TWIC_LEGACY_CARD : TC_TWIC_NEXGEN_CARD,
                                    replay_at, TC_PIV_RSA_PKCS1_V15, 0};
  TC_PIV_key_parameters parameters;
  munit_assert_int(TC_PIV_key_parameters_select(&cert, &policy, &parameters), ==, TC_PIV_OK);
  munit_assert_true(parameters.algorithm == TC_PIV_ALGORITHM_RSA_2048 ||
                    parameters.algorithm == TC_PIV_ALGORITHM_ECC_P384);
  TC_key_challenge_workspace workspace;
  TC_work_budget work = {1000000};
  TC_bytes random = read_fixture(card->directory, "piv-9e-random.bin", seed, sizeof seed);
  TC_bytes challenge;
  munit_assert_int(TC_key_challenge_prepare(&cert.public_key, &parameters.challenge,
                                            (TC_random_source){replay_random, &random}, &workspace,
                                            &work, &challenge),
                   ==, TC_KEY_CHALLENGE_OK);
  munit_assert_size(random.length, ==, 0);
  TC_bytes expected = read_fixture(card->directory, "piv-9e-challenge.bin", saved, sizeof saved);
  munit_assert_size(challenge.length, ==, expected.length);
  munit_assert_memory_equal(challenge.length, challenge.data, expected.data);

  /* The two recorded templates from SP 800-73-5 Part 2 Appendix A.4.
   * The APDU channel handles RSA command chaining and response assembly. */
  static const uint8_t rsa[] = {0x7c, 0x82, 1, 6, 0x82, 0, 0x81, 0x82, 1, 0};
  static const uint8_t ec[] = {0x7c, 0x34, 0x82, 0, 0x81, 0x30};
  const TC_bytes prefix = parameters.algorithm == TC_PIV_ALGORITHM_RSA_2048
                              ? (TC_bytes){rsa, sizeof rsa}
                              : (TC_bytes){ec, sizeof ec};
  munit_assert_size(challenge.length, <=, sizeof data - prefix.length);
  memcpy(data, prefix.data, prefix.length);
  memcpy(data + prefix.length, challenge.data, challenge.length);
  const TC_APDU_command command = {
      {data, prefix.length + challenge.length}, 256, 0, 0x87, parameters.algorithm, 0x9e};
  TC_bytes reply = piv_exchange(channel, command, (TC_buffer){response, sizeof response},
                                card->directory, "piv-9e-response.bin");
  const TC_bytes signature = fixture_value(fixture_value(reply, 0x7c), 0x82);
  expected = read_fixture(card->directory, "piv-9e-signature.bin", saved, sizeof saved);
  munit_assert_size(signature.length, ==, expected.length);
  munit_assert_memory_equal(signature.length, signature.data, expected.data);
  const TC_X509_signature_provider provider = native_provider();
  munit_assert_int(
      TC_key_challenge_verify(&cert.public_key, signature, &provider, &workspace, &work), ==,
      strncmp(card->directory, "TC-09-", 6) == 0 ? TC_KEY_CHALLENGE_INVALID : TC_KEY_CHALLENGE_OK);
}

typedef enum { PIV_RECORDED_OBJECTS, PIV_EMPTY_OBJECTS } piv_object_set;

static TC_bytes replay_piv(const capture* card, piv_object_set objects_expected, TC_buffer cert)
{
  static const uint8_t prefix[] = {0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0};
  enum exchange { SKIP, STATUS_ONLY, SAVED, CARD_AUTH_CERT };
  static const struct {
    uint8_t tag[3], length;
    const char* name;
    enum exchange nexgen, legacy;
  } objects[] = {{{0x5f, 0xc1, 2}, 3, "piv-signed-chuid.bin", SAVED, SAVED},
                 {{0x5f, 0xc1, 1}, 3, "piv-card-auth-cert.bin", CARD_AUTH_CERT, CARD_AUTH_CERT},
                 {{0x5f, 0xc1, 6}, 3, "piv-security.bin", SAVED, SAVED},
                 {{0x7e}, 1, "piv-discovery.bin", SAVED, SKIP},
                 {{0x5f, 0xc1, 7}, 3, "piv-ccc.bin", SAVED, STATUS_ONLY},
                 {{0x5f, 0xc1, 5}, 3, "piv-auth-cert.bin", SAVED, SAVED},
                 {{0x7f, 0x61}, 2, "piv-biometric-group.bin", SAVED, SKIP},
                 {{0x5f, 0xc1, 0x0a}, 3, NULL, SKIP, STATUS_ONLY},
                 {{0x5f, 0xc1, 0x0b}, 3, NULL, SKIP, STATUS_ONLY}};
  munit_logf(MUNIT_LOG_INFO, "%s PIV", card->directory);
  tc_script script;
  tc_script_init(&script, card->piv, card->piv_count);
  TC_APDU_channel channel;
  const TC_APDU_channel_options options = {TC_APDU_SHORT, TC_APDU_GET_RESPONSE_PLAIN_CLA,
                                           card->piv_count, 0, 0};
  uint8_t scratch[512], response[4096];
  munit_assert_int(TC_APDU_channel_init(&channel, tc_script_transport(&script), &options,
                                        (TC_buffer){scratch, sizeof scratch}),
                   ==, TC_APDU_OK);
  const TC_APDU_command select = {{prefix, sizeof prefix}, 256, 0, 0xa4, 4, 0};
  const TC_buffer out = {response, sizeof response};
  const TC_bytes selected = piv_exchange(&channel, select, out, card->directory, "select-piv.bin");
  TC_PIV_application app;
  munit_assert_int(TC_PIV_application_read(selected, TC_PIV_APPLICATION_PIV, 0, &app), ==,
                   TC_TLV_OK);
  munit_assert_int(app.profile, ==, TC_PIV_CARD);
  TC_bytes certificate = {0};
  for (size_t j = 0; j < sizeof objects / sizeof *objects; ++j) {
    const enum exchange expected = card->legacy ? objects[j].legacy : objects[j].nexgen;
    if (expected == SKIP)
      continue;
    uint8_t data[5] = {0x5c, objects[j].length};
    memcpy(data + 2, objects[j].tag, objects[j].length);
    const TC_APDU_command get = {{data, 2u + objects[j].length}, 256, 0, 0xcb, 0x3f, 0xff};
    const int is_certificate = expected == CARD_AUTH_CERT;
    const char* name =
        expected == STATUS_ONLY || objects_expected == PIV_EMPTY_OBJECTS ? NULL : objects[j].name;
    const TC_bytes object =
        piv_exchange(&channel, get, is_certificate ? cert : out, card->directory, name);
    if (is_certificate)
      certificate = object;
  }
  if (certificate.length != 0)
    check_piv_proof(card, &channel, certificate);
  munit_assert_size(script.mismatch, ==, 0);
  munit_assert_size(script.next, ==, card->piv_count);
  TC_APDU_channel_clear(&channel);
  return certificate;
}

TC_TEST(piv_replay)
{
  uint8_t cert[4096];
  for (size_t i = 0; i < sizeof cards / sizeof *cards; ++i) {
    const capture* card = &cards[i];
    if (strcmp(card->directory, "PR-01-le-ff") == 0)
      continue;
    check_piv_select_difference(card);
    const TC_bytes certificate =
        replay_piv(card, PIV_RECORDED_OBJECTS, (TC_buffer){cert, sizeof cert});
    munit_assert_size(certificate.length, >, 0);
  }
  return MUNIT_OK;
}
