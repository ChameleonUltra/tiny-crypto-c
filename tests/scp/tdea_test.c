/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Transcript key and challenge bytes come from OpenPhysical/Gp4Net
 * scripts/scp02_test_vectors.json at commit
 * 63b93d5e29710173fa6b68eada4aea5b686265ce (GPL-2.0-or-later). The
 * GlobalPlatform Card Specification v2.3.1 appendices D and E define the
 * option values and state transitions exercised below. */
#include <tiny_crypto/scp.h>
#include "../../src/internal.h"
#include "../../src/iso9797_internal.h"
#include "../../src/scp_tdea_internal.h"
#include "munit.h"
#include "test_util.h"
#include <string.h>

static const uint8_t key[16] = {0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
                                0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f};
static const uint8_t host[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
static const uint8_t sequence[2] = {0x00, 0x01};
static const uint8_t card6[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11};
static const uint8_t card8[8] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11, 0x22, 0x33};
static const uint8_t card_cryptogram02[8] = {0x9f, 0xb4, 0xa9, 0x22, 0x70, 0x81, 0xe1, 0xd0};

/* SCP01 expected values were independently calculated from Appendix D's
 * encodings with OpenSSL 3.6.3 (Apache-2.0) through Node.js 24.11.1 (MIT).
 * The key and challenges retain the Gp4Net provenance stated above. */
static const uint8_t scp01_session_key[16] = {0x26, 0x0c, 0x30, 0x98, 0xa9, 0xde, 0xce, 0x2a,
                                              0xab, 0x17, 0x6c, 0xf0, 0xa4, 0xd1, 0xaf, 0xe0};
static const uint8_t scp01_card_cryptogram[8] = {0xd9, 0x06, 0x0a, 0x3c, 0x0d, 0x22, 0x9b, 0x55};
static const uint8_t scp01_host_cryptogram[8] = {0x05, 0x96, 0x49, 0xb4, 0x9d, 0xdc, 0xea, 0x97};
/* OpenSSL independently calculated these complete EXTERNAL AUTHENTICATE
 * data fields for the fixture above, using Appendix D/E and P1=03. */
static const uint8_t scp01_external[16] = {0x05, 0x96, 0x49, 0xb4, 0x9d, 0xdc, 0xea, 0x97,
                                           0x28, 0xa6, 0x82, 0x0f, 0xf9, 0xc4, 0x47, 0xe4};
static const uint8_t scp02_external[16] = {0x77, 0x40, 0x51, 0xb3, 0x2e, 0x61, 0xe0, 0x46,
                                           0x22, 0xbf, 0x4e, 0x93, 0xd8, 0xc1, 0x83, 0x34};

TC_TEST(scp01_independent_known_answer)
{
  TC_SCP_TDEA_workspace workspace;
  TC_SCP01_session_keys keys;
  uint8_t cryptogram[16];
  munit_assert_int(TC_SCP01_session_keys_derive(
                       &workspace, (TC_bytes){key, sizeof key}, (TC_bytes){key, sizeof key},
                       (TC_bytes){host, sizeof host}, (TC_bytes){card8, sizeof card8}, &keys),
                   ==, TC_SCP_OK);
  munit_assert_memory_equal(16, scp01_session_key, keys.encryption);
  munit_assert_memory_equal(16, scp01_session_key, keys.command_mac);
  munit_assert_int(TC_SCP01_card_cryptogram(
                       &workspace, (TC_bytes){keys.encryption, 16}, (TC_bytes){host, sizeof host},
                       (TC_bytes){card8, sizeof card8}, (TC_buffer){cryptogram, sizeof cryptogram}),
                   ==, TC_SCP_OK);
  munit_assert_memory_equal(8, scp01_card_cryptogram, cryptogram);
  const TC_buffer outputs[] = {{NULL, 1}, {NULL, 0}, {cryptogram, 7}};
  const TC_SCP_result results[] = {TC_SCP_ARGUMENT, TC_SCP_LIMIT, TC_SCP_LIMIT};
  for (size_t i = 0; i < sizeof outputs / sizeof outputs[0]; ++i) {
    munit_assert_int(TC_SCP01_card_cryptogram(&workspace, (TC_bytes){keys.encryption, 16},
                                              (TC_bytes){host, sizeof host},
                                              (TC_bytes){card8, sizeof card8}, outputs[i]),
                     ==, results[i]);
    munit_assert_memory_equal(8, scp01_card_cryptogram, cryptogram);
  }
  munit_assert_int(TC_SCP01_host_cryptogram(
                       &workspace, (TC_bytes){keys.encryption, 16}, (TC_bytes){host, sizeof host},
                       (TC_bytes){card8, sizeof card8}, (TC_buffer){cryptogram, sizeof cryptogram}),
                   ==, TC_SCP_OK);
  munit_assert_memory_equal(8, scp01_host_cryptogram, cryptogram);
  const TC_bytes encryption_key = {keys.encryption, sizeof keys.encryption};
  const TC_bytes host_challenge = {host, sizeof host}, card_challenge = {card8, sizeof card8};
  munit_assert_int(TC_SCP01_card_cryptogram_verify(
                       &workspace, encryption_key, host_challenge, card_challenge,
                       (TC_bytes){scp01_card_cryptogram, sizeof scp01_card_cryptogram}),
                   ==, TC_SCP_OK);
  cryptogram[0] ^= 1;
  munit_assert_int(
      TC_SCP01_host_cryptogram_verify(&workspace, encryption_key, host_challenge, card_challenge,
                                      (TC_bytes){cryptogram, sizeof scp01_host_cryptogram}),
      ==, TC_SCP_INVALID);
  munit_assert_memory_equal(sizeof workspace, (uint8_t[sizeof workspace]){0}, &workspace);
  TC_SCP01_session_keys_clear(&keys);
  return MUNIT_OK;
}

TC_TEST(option_bitmaps)
{
  unsigned implementation;
  munit_assert_size(sizeof(TC_SCP01_session), <, sizeof(TC_SCP_TDEA_workspace));
  munit_assert_size(sizeof(TC_SCP02_session), <, sizeof(TC_SCP_TDEA_workspace));
  munit_assert_int(TC_SCP01_implementation_check(0x05), ==, TC_SCP_OK);
  munit_assert_int(TC_SCP01_implementation_check(0x15), ==, TC_SCP_OK);
  munit_assert_int(TC_SCP01_implementation_check(0x04), ==, TC_SCP_UNSUPPORTED);
  munit_assert_int(TC_SCP02_implementation_check(0x15), ==, TC_SCP_OK);
  munit_assert_int(TC_SCP02_implementation_check(0x35), ==, TC_SCP_OK);
  munit_assert_int(TC_SCP02_implementation_check(0x1a), ==, TC_SCP_OK);
  munit_assert_int(TC_SCP02_implementation_check(0x55), ==, TC_SCP_OK);
  munit_assert_int(TC_SCP02_implementation_check(0x95), ==, TC_SCP_UNSUPPORTED);
  for (implementation = 0; implementation <= 0xff; ++implementation) {
    const int explicit_mode = (implementation & 0x04u) != 0;
    const int legal =
        !(implementation & 0x80u) &&
        (explicit_mode ? !(implementation & 0x08u)
                       : ((implementation & 0x0au) == 0x0au && !(implementation & 0x40u)));
    munit_assert_int(TC_SCP02_implementation_check((uint8_t)implementation), ==,
                     legal ? TC_SCP_OK : TC_SCP_UNSUPPORTED);
  }
  return MUNIT_OK;
}

static void authenticate_scp01(TC_SCP01_session* host_session, TC_SCP01_session* card_session,
                               uint8_t level)
{
  uint8_t data[16];
  TC_SCP_command auth;
  const TC_buffer output = {data, sizeof data};
  munit_assert_int(TC_SCP01_host_external_command(host_session, 0x84, level, output, &auth), ==,
                   TC_SCP_INVALID);
  munit_assert_int(TC_SCP01_host_external_finish(host_session, 0x6985), ==, TC_SCP_INVALID);
  munit_assert_int(host_session->state, ==, TC_SCP_SESSION_INITIALIZED);
  munit_assert_int(
      TC_SCP01_session_authenticate_peer(host_session, (TC_bytes){scp01_card_cryptogram, 7}), ==,
      TC_SCP_ARGUMENT);
  munit_assert_int(host_session->state, ==, TC_SCP_SESSION_INITIALIZED);
  TC_SCP01_session mismatch = *host_session;
  TC_SCP_TDEA_workspace scratch = {0};
  mismatch.workspace = &scratch;
  uint8_t altered[8];
  memcpy(altered, scp01_card_cryptogram, sizeof altered);
  altered[0] ^= 1;
  munit_assert_int(TC_SCP01_session_authenticate_peer(&mismatch, (TC_bytes){altered, 8}), ==,
                   TC_SCP_INVALID);
  munit_assert_int(mismatch.state, ==, TC_SCP_SESSION_ABORTED);
  munit_assert_memory_equal(sizeof mismatch.keys, (uint8_t[sizeof mismatch.keys]){0},
                            &mismatch.keys);
  munit_assert_int(
      TC_SCP01_session_authenticate_peer(host_session, (TC_bytes){scp01_card_cryptogram, 8}), ==,
      TC_SCP_OK);
  munit_assert_int(host_session->state, ==, TC_SCP_SESSION_PEER_AUTHENTICATED);
  munit_assert_int(
      TC_SCP01_host_external_command(host_session, 0x84, level, (TC_buffer){data, 15}, &auth), ==,
      TC_SCP_LIMIT);
  munit_assert_int(TC_SCP01_host_external_command(host_session, 0x84, level, output, &auth), ==,
                   TC_SCP_OK);
  munit_assert_int(host_session->state, ==, TC_SCP_SESSION_RESPONSE_PENDING);
  munit_assert_uint8(auth.cla, ==, 0x84);
  munit_assert_uint8(auth.ins, ==, 0x82);
  munit_assert_uint8(auth.p1, ==, level);
  munit_assert_uint8(auth.p2, ==, 0);
  if (level == 0x03)
    munit_assert_memory_equal(sizeof data, scp01_external, auth.data.data);
  if (card_session) {
    TC_SCP01_session rejected_card = *card_session;
    TC_SCP_command changed_level = auth;
    changed_level.p1 = 0;
    munit_assert_int(TC_SCP01_card_external_accept(&rejected_card, changed_level), ==,
                     TC_SCP_INVALID);
    munit_assert_int(rejected_card.state, ==, TC_SCP_SESSION_ABORTED);
    munit_assert_memory_equal(sizeof rejected_card.keys, (uint8_t[sizeof rejected_card.keys]){0},
                              &rejected_card.keys);
    munit_assert_int(TC_SCP01_card_external_accept(card_session, auth), ==, TC_SCP_OK);
    munit_assert_int(TC_SCP01_card_external_accept(card_session, auth), ==, TC_SCP_INVALID);
    munit_assert_int(card_session->state, ==, TC_SCP_SESSION_ACTIVE);
  }
  TC_SCP01_session rejected_host = *host_session;
  munit_assert_int(TC_SCP01_host_external_finish(&rejected_host, 0x6985), ==, TC_SCP_INVALID);
  munit_assert_int(rejected_host.state, ==, TC_SCP_SESSION_ABORTED);
  munit_assert_memory_equal(sizeof rejected_host.keys, (uint8_t[sizeof rejected_host.keys]){0},
                            &rejected_host.keys);
  munit_assert_int(TC_SCP01_host_external_finish(host_session, 0x9000), ==, TC_SCP_OK);
}

static void authenticate_scp02(TC_SCP02_session* host_session, TC_SCP02_session* card_session,
                               uint8_t cla, const uint8_t expected[16])
{
  uint8_t data[16];
  TC_SCP_command auth;
  const TC_buffer output = {data, sizeof data};
  const uint8_t level = TC_SCP_SECURITY_C_MAC | TC_SCP_SECURITY_C_ENCRYPTION;
  munit_assert_int(TC_SCP02_host_external_command(host_session, cla, level, output, &auth), ==,
                   TC_SCP_INVALID);
  munit_assert_int(TC_SCP02_host_external_finish(host_session, 0x6985), ==, TC_SCP_INVALID);
  munit_assert_int(host_session->state, ==, TC_SCP_SESSION_INITIALIZED);
  munit_assert_int(
      TC_SCP02_session_authenticate_peer(host_session, (TC_bytes){card_cryptogram02, 7}), ==,
      TC_SCP_ARGUMENT);
  munit_assert_int(host_session->state, ==, TC_SCP_SESSION_INITIALIZED);
  TC_SCP02_session mismatch = *host_session;
  TC_SCP_TDEA_workspace scratch = {0};
  mismatch.workspace = &scratch;
  uint8_t altered[8];
  memcpy(altered, card_cryptogram02, sizeof altered);
  altered[0] ^= 1;
  munit_assert_int(TC_SCP02_session_authenticate_peer(&mismatch, (TC_bytes){altered, 8}), ==,
                   TC_SCP_INVALID);
  munit_assert_int(mismatch.state, ==, TC_SCP_SESSION_ABORTED);
  munit_assert_memory_equal(sizeof mismatch.keys, (uint8_t[sizeof mismatch.keys]){0},
                            &mismatch.keys);
  munit_assert_int(
      TC_SCP02_session_authenticate_peer(host_session, (TC_bytes){card_cryptogram02, 8}), ==,
      TC_SCP_OK);
  munit_assert_int(
      TC_SCP02_host_external_command(host_session, cla, level, (TC_buffer){data, 15}, &auth), ==,
      TC_SCP_LIMIT);
  munit_assert_int(TC_SCP02_host_external_command(host_session, cla, level, output, &auth), ==,
                   TC_SCP_OK);
  munit_assert_int(host_session->state, ==, TC_SCP_SESSION_RESPONSE_PENDING);
  munit_assert_uint8(auth.cla, ==, cla);
  munit_assert_uint8(auth.ins, ==, 0x82);
  munit_assert_uint8(auth.p1, ==, level);
  munit_assert_uint8(auth.p2, ==, 0);
  munit_assert_memory_equal(sizeof data, expected, auth.data.data);
  TC_SCP02_session rejected_card = *card_session;
  TC_SCP_command changed_level = auth;
  changed_level.p1 = 0;
  munit_assert_int(TC_SCP02_card_external_accept(&rejected_card, changed_level), ==,
                   TC_SCP_INVALID);
  munit_assert_int(rejected_card.state, ==, TC_SCP_SESSION_ABORTED);
  munit_assert_memory_equal(sizeof rejected_card.keys, (uint8_t[sizeof rejected_card.keys]){0},
                            &rejected_card.keys);
  munit_assert_int(TC_SCP02_card_external_accept(card_session, auth), ==, TC_SCP_OK);
  munit_assert_int(TC_SCP02_card_external_accept(card_session, auth), ==, TC_SCP_INVALID);
  munit_assert_int(card_session->state, ==, TC_SCP_SESSION_ACTIVE);
  TC_SCP02_session rejected_host = *host_session;
  munit_assert_int(TC_SCP02_host_external_finish(&rejected_host, 0x6985), ==, TC_SCP_INVALID);
  munit_assert_int(rejected_host.state, ==, TC_SCP_SESSION_ABORTED);
  munit_assert_memory_equal(sizeof rejected_host.keys, (uint8_t[sizeof rejected_host.keys]){0},
                            &rejected_host.keys);
  munit_assert_int(TC_SCP02_host_external_finish(host_session, 0x9000), ==, TC_SCP_OK);
}

TC_TEST(scp02_unmodified_apdu_and_supplementary_channel)
{
  TC_SCP_TDEA_workspace workspace;
  TC_SCP02_session host_session = {0}, card_session = {0};
  TC_SCP02_session_request request = {
      .role = TC_SCP_ROLE_HOST,
      .implementation = 0x07,
      .static_encryption = {key, sizeof key},
      .static_mac = {key, sizeof key},
      .static_data_encryption = {key, sizeof key},
      .sequence_counter = {sequence, sizeof sequence},
      .host_challenge = {host, sizeof host},
      .card_challenge = {card6, sizeof card6},
  };
  /* OpenSSL Retail MAC over 80 82 03 00 08 || host cryptogram || 80 00 00. */
  static const uint8_t expected[16] = {0x77, 0x40, 0x51, 0xb3, 0x2e, 0x61, 0xe0, 0x46,
                                       0x6c, 0x10, 0x65, 0xa4, 0x44, 0x02, 0x41, 0xd4};
  munit_assert_int(TC_SCP02_session_init(&host_session, &request, &workspace), ==, TC_SCP_OK);
  request.role = TC_SCP_ROLE_CARD;
  munit_assert_int(TC_SCP02_session_init(&card_session, &request, &workspace), ==, TC_SCP_OK);
  authenticate_scp02(&host_session, &card_session, 0xe7, expected);
  TC_SCP02_session_clear(&host_session);
  TC_SCP02_session_clear(&card_session);
  return MUNIT_OK;
}

TC_TEST(scp01_host_card_state_and_i_options)
{
  TC_SCP_TDEA_workspace workspace;
  TC_SCP01_session host_session = {0};
  TC_SCP01_session card_session = {0};
  uint8_t cryptogram[8];
  uint8_t protected_apdu[64];
  uint8_t clear[32];
  size_t protected_length = 0;
  const uint8_t data[] = {1, 2, 3, 4, 5};
  TC_SCP_command command = {0x80, 0xe2, 0x00, 0x00, {data, sizeof data}};
  TC_SCP_command decoded;

  const TC_SCP01_session_request aliased_request = {
      .role = TC_SCP_ROLE_HOST,
      .implementation = 0x15,
      .static_encryption = {workspace.scratch, sizeof key},
      .static_mac = {key, sizeof key},
      .host_challenge = {host, sizeof host},
      .card_challenge = {card8, sizeof card8},
  };
  memcpy(workspace.scratch, key, sizeof key);
  munit_assert_int(TC_SCP01_session_init(&host_session, &aliased_request, &workspace), ==,
                   TC_SCP_ARGUMENT);
  munit_assert_memory_equal(sizeof key, workspace.scratch, key);
  munit_assert_null(host_session.workspace);
  munit_assert_int(TC_SCP01_session_init(&host_session,
                                         &(TC_SCP01_session_request){
                                             .role = TC_SCP_ROLE_HOST,
                                             .implementation = 0x15,
                                             .static_encryption = (TC_bytes){key, sizeof key},
                                             .static_mac = (TC_bytes){key, sizeof key},
                                             .host_challenge = (TC_bytes){host, sizeof host},
                                             .card_challenge = (TC_bytes){card8, sizeof card8}},
                                         &workspace),
                   ==, TC_SCP_OK);
  munit_assert_int(TC_SCP01_session_init(&card_session,
                                         &(TC_SCP01_session_request){
                                             .role = TC_SCP_ROLE_CARD,
                                             .implementation = 0x15,
                                             .static_encryption = (TC_bytes){key, sizeof key},
                                             .static_mac = (TC_bytes){key, sizeof key},
                                             .host_challenge = (TC_bytes){host, sizeof host},
                                             .card_challenge = (TC_bytes){card8, sizeof card8}},
                                         &workspace),
                   ==, TC_SCP_OK);
  munit_assert_int(
      TC_SCP01_card_session_cryptogram(&card_session, (TC_buffer){cryptogram, sizeof cryptogram}),
      ==, TC_SCP_OK);
  munit_assert_memory_equal(sizeof cryptogram, scp01_card_cryptogram, cryptogram);
  authenticate_scp01(&host_session, &card_session,
                     TC_SCP_SECURITY_C_MAC | TC_SCP_SECURITY_C_ENCRYPTION);
  munit_assert_memory_equal(8, scp01_external + 8, host_session.command_icv);
  /* The ciphertext and C-MAC were calculated separately with OpenSSL from
   * Appendix D's length-prefixed data and the encrypted EXTERNAL AUTH ICV. */
  static const uint8_t encrypted_apdu[] = {0x84, 0xe2, 0,    0,    0x10, 0xc7, 0x15,
                                           0xcd, 0xaf, 0xea, 0x45, 0x5c, 0x51, 0x45,
                                           0x02, 0x3a, 0x4f, 0x05, 0x94, 0xae, 0x61};
  TC_SCP01_session encrypted_host = host_session;
  size_t encrypted_length;
  munit_assert_int(TC_SCP01_command_protect(&encrypted_host, command,
                                            (TC_buffer){protected_apdu, sizeof protected_apdu},
                                            &encrypted_length),
                   ==, TC_SCP_OK);
  munit_assert_size(encrypted_length, ==, sizeof encrypted_apdu);
  munit_assert_memory_equal(sizeof encrypted_apdu, encrypted_apdu, protected_apdu);
  TC_SCP01_session_clear(&encrypted_host);

  /* A short APDU cannot carry a 248-byte ciphertext plus its C-MAC. */
  const uint8_t oversized[247] = {0};
  uint8_t large_wire[272] = {0};
  TC_SCP_command boundary = {0x80, 0xe2, 0, 0, {oversized, sizeof oversized}};
  munit_assert_int(TC_SCP01_command_protect(&host_session, boundary,
                                            (TC_buffer){large_wire, sizeof large_wire},
                                            &protected_length),
                   ==, TC_SCP_LIMIT);
  munit_assert_size(protected_length, ==, 0);
  munit_assert_uint8(large_wire[0], ==, 0);

  boundary.cla = 0xc3;
  boundary.data = (TC_bytes){NULL, 0};
  munit_assert_int(TC_SCP01_command_protect(&host_session, boundary,
                                            (TC_buffer){large_wire, sizeof large_wire},
                                            &protected_length),
                   ==, TC_SCP_OK);
  munit_assert_size(protected_length, ==, 13);
  munit_assert_uint8(large_wire[0], ==, 0xe3);
  munit_assert_int(TC_SCP01_command_unprotect(&card_session,
                                              (TC_bytes){large_wire, protected_length},
                                              (TC_buffer){NULL, 0}, &decoded),
                   ==, TC_SCP_OK);
  munit_assert_uint8(decoded.cla, ==, 0xc3);
  munit_assert_size(decoded.data.length, ==, 0);
  munit_assert_int(TC_SCP01_command_protect(&host_session, command,
                                            (TC_buffer){protected_apdu, sizeof protected_apdu},
                                            &protected_length),
                   ==, TC_SCP_OK);
  munit_assert_int(TC_SCP01_command_unprotect(&card_session,
                                              (TC_bytes){protected_apdu, protected_length},
                                              (TC_buffer){clear, sizeof clear}, &decoded),
                   ==, TC_SCP_OK);
  munit_assert_memory_equal(sizeof data, data, decoded.data.data);

  uint8_t untouched[sizeof clear];
  memset(untouched, 0xa5, sizeof untouched);
  memcpy(clear, untouched, sizeof clear);
  decoded.cla = 0xff;
  protected_apdu[protected_length - 1] ^= 1;
  munit_assert_int(TC_SCP01_command_unprotect(&card_session,
                                              (TC_bytes){protected_apdu, protected_length},
                                              (TC_buffer){clear, sizeof clear}, &decoded),
                   ==, TC_SCP_INVALID);
  munit_assert_memory_equal(sizeof clear, untouched, clear);
  munit_assert_uint8(decoded.cla, ==, 0xff);
  munit_assert_int(card_session.state, ==, TC_SCP_SESSION_ABORTED);
  TC_SCP01_session_clear(&host_session);
  TC_SCP01_session_abort(&card_session);
  munit_assert_int(card_session.state, ==, TC_SCP_SESSION_ABORTED);
  TC_SCP01_session_clear(&card_session);
  munit_assert_memory_equal(sizeof host_session, (uint8_t[sizeof host_session]){0}, &host_session);
  return MUNIT_OK;
}

TC_TEST(scp01_i05_skips_icv_encryption_and_rejects_overlap)
{
  TC_SCP_TDEA_workspace workspace;
  TC_SCP01_session i05 = {0};
  TC_SCP01_session i15 = {0};
  uint8_t output05[32];
  uint8_t output15[32];
  uint8_t overlapping[32] = {1, 2, 3};
  const uint8_t data[] = {1, 2, 3};
  const TC_SCP_command command = {0x80, 0xca, 0x00, 0x00, {data, sizeof data}};
  TC_SCP_command overlap_command = {0x80, 0xca, 0x00, 0x00, {overlapping, sizeof data}};
  size_t length05 = 0;
  size_t length15 = 0;

  munit_assert_int(TC_SCP01_session_init(&i05,
                                         &(TC_SCP01_session_request){
                                             .role = TC_SCP_ROLE_HOST,
                                             .implementation = 0x05,
                                             .static_encryption = (TC_bytes){key, sizeof key},
                                             .static_mac = (TC_bytes){key, sizeof key},
                                             .host_challenge = (TC_bytes){host, sizeof host},
                                             .card_challenge = (TC_bytes){card8, sizeof card8}},
                                         &workspace),
                   ==, TC_SCP_OK);
  munit_assert_int(TC_SCP01_session_init(&i15,
                                         &(TC_SCP01_session_request){
                                             .role = TC_SCP_ROLE_HOST,
                                             .implementation = 0x15,
                                             .static_encryption = (TC_bytes){key, sizeof key},
                                             .static_mac = (TC_bytes){key, sizeof key},
                                             .host_challenge = (TC_bytes){host, sizeof host},
                                             .card_challenge = (TC_bytes){card8, sizeof card8}},
                                         &workspace),
                   ==, TC_SCP_OK);
  authenticate_scp01(&i05, NULL, TC_SCP_SECURITY_C_MAC);
  authenticate_scp01(&i15, NULL, TC_SCP_SECURITY_C_MAC);
  munit_assert_int(
      TC_SCP01_command_protect(&i05, command, (TC_buffer){output05, sizeof output05}, &length05),
      ==, TC_SCP_OK);
  munit_assert_int(
      TC_SCP01_command_protect(&i15, command, (TC_buffer){output15, sizeof output15}, &length15),
      ==, TC_SCP_OK);
  munit_assert_size(length05, ==, length15);
  munit_assert_memory_not_equal(length05, output05, output15);
  munit_assert_int(TC_SCP01_command_protect(&i05, overlap_command,
                                            (TC_buffer){overlapping, sizeof overlapping},
                                            &length05),
                   ==, TC_SCP_ARGUMENT);
  munit_assert_int(i05.state, ==, TC_SCP_SESSION_ACTIVE);
  TC_SCP01_session_clear(&i05);
  TC_SCP01_session_clear(&i15);
  return MUNIT_OK;
}

TC_TEST(scp02_explicit_implicit_rmac_and_limits)
{
  TC_SCP_TDEA_workspace workspace;
  static const uint8_t aid[] = {0xa0, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00};
  TC_SCP02_session host_session = {0};
  TC_SCP02_session card_session = {0};
  TC_SCP_TDEA_workspace challenge_workspace;
  uint8_t challenge[8];
  uint8_t protected_apdu[64];
  uint8_t protected_response[64];
  uint8_t clear[32];
  uint8_t tiny[4];
  size_t command_length = 0;
  size_t response_length = 0;
  uint16_t status = 0;
  uint8_t current_rmac[8];
  const uint8_t data[] = {0xde, 0xad, 0xbe, 0xef};
  const uint8_t response[] = {0x01, 0x02, 0x03};
  TC_SCP_command command = {0x80, 0xca, 0x00, 0x42, {data, sizeof data}};
  TC_SCP_command decoded;
  const uint8_t begin_data[] = {0};
  const TC_SCP_command begin = {0x80, 0x7a, 0x10, 0x01, {begin_data, sizeof begin_data}};
  const TC_SCP_command end_current = {0x80, 0x78, 0x00, 0x01, {NULL, 0}};
  const TC_SCP_command end = {0x80, 0x78, 0x00, 0x03, {NULL, 0}};

  munit_assert_int(TC_SCP02_pseudorandom_challenge(
                       &challenge_workspace, (TC_bytes){key, sizeof key},
                       (TC_bytes){aid, sizeof aid}, (TC_buffer){challenge, sizeof challenge}),
                   ==, TC_SCP_OK);
  /* OpenSSL DES-CBC, followed by DES-ECB decrypt and encrypt. */
  const uint8_t expected_challenge[] = {0xb6, 0xad, 0x9a, 0x63, 0x97, 0x2f};
  munit_assert_memory_equal(sizeof expected_challenge, expected_challenge, challenge);
  munit_assert_memory_equal(sizeof challenge_workspace, (uint8_t[sizeof challenge_workspace]){0},
                            &challenge_workspace);
  munit_assert_int(TC_SCP02_pseudorandom_challenge(
                       &challenge_workspace, (TC_bytes){key, sizeof key},
                       (TC_bytes){aid, sizeof aid}, (TC_buffer){challenge_workspace.scratch, 6}),
                   ==, TC_SCP_ARGUMENT);
  munit_assert_int(
      TC_SCP02_session_init(
          &host_session,
          &(TC_SCP02_session_request){.role = TC_SCP_ROLE_HOST,
                                      .implementation = 0x35,
                                      .static_encryption = (TC_bytes){key, sizeof key},
                                      .static_mac = (TC_bytes){key, sizeof key},
                                      .static_data_encryption = (TC_bytes){key, sizeof key},
                                      .sequence_counter = (TC_bytes){sequence, sizeof sequence},
                                      .host_challenge = {host, sizeof host},
                                      .card_challenge = {card6, sizeof card6},
                                      .application_aid = (TC_bytes){aid, sizeof aid}},
          &workspace),
      ==, TC_SCP_OK);
  munit_assert_int(
      TC_SCP02_session_init(
          &card_session,
          &(TC_SCP02_session_request){.role = TC_SCP_ROLE_CARD,
                                      .implementation = 0x35,
                                      .static_encryption = (TC_bytes){key, sizeof key},
                                      .static_mac = (TC_bytes){key, sizeof key},
                                      .static_data_encryption = (TC_bytes){key, sizeof key},
                                      .sequence_counter = (TC_bytes){sequence, sizeof sequence},
                                      .host_challenge = {host, sizeof host},
                                      .card_challenge = {card6, sizeof card6},
                                      .application_aid = (TC_bytes){aid, sizeof aid}},
          &workspace),
      ==, TC_SCP_OK);
  uint8_t card_auth[8];
  munit_assert_int(
      TC_SCP02_card_session_cryptogram(&card_session, (TC_buffer){card_auth, sizeof card_auth}), ==,
      TC_SCP_OK);
  munit_assert_memory_equal(sizeof card_auth, card_cryptogram02, card_auth);
  munit_assert_int(TC_SCP02_host_cryptogram_verify(
                       &workspace, (TC_bytes){host_session.keys.encryption, 16},
                       (TC_bytes){host, sizeof host}, (TC_bytes){sequence, sizeof sequence},
                       (TC_bytes){card6, sizeof card6}, (TC_bytes){scp02_external, 8}),
                   ==, TC_SCP_OK);
  authenticate_scp02(&host_session, &card_session, 0x84, scp02_external);
  TC_SCP02_session empty_host = host_session, empty_card = card_session;
  const TC_SCP_command empty = {0x80, 0xca, 0, 0, {NULL, 0}};
  /* Modified CLA, Lc=8, and a Retail MAC with the previous tag as ICV
   * after DES encryption. Independently calculated with OpenSSL. */
  static const uint8_t empty_apdu[] = {0x84, 0xca, 0,    0,    8,    0x45, 0xb5,
                                       0x2f, 0x55, 0x30, 0xe3, 0x9b, 0x7d};
  uint8_t empty_wire[21];
  size_t empty_length;
  TC_SCP_command empty_decoded;
  munit_assert_int(TC_SCP02_command_protect(&empty_host, empty,
                                            (TC_buffer){empty_wire, sizeof empty_wire},
                                            &empty_length),
                   ==, TC_SCP_OK);
  munit_assert_size(empty_length, ==, sizeof empty_apdu);
  munit_assert_memory_equal(sizeof empty_apdu, empty_apdu, empty_wire);
  munit_assert_int(TC_SCP02_command_unprotect(&empty_card, (TC_bytes){empty_wire, empty_length},
                                              (TC_buffer){NULL, 0}, &empty_decoded),
                   ==, TC_SCP_OK);
  munit_assert_size(empty_decoded.data.length, ==, 0);
  TC_SCP02_session_clear(&empty_host);
  TC_SCP02_session_clear(&empty_card);
  const uint8_t oversized[247] = {0};
  uint8_t large_wire[272] = {0};
  const TC_SCP_command boundary = {0x80, 0xca, 0, 0, {oversized, sizeof oversized}};
  munit_assert_int(TC_SCP02_command_protect(&host_session, boundary,
                                            (TC_buffer){large_wire, sizeof large_wire},
                                            &command_length),
                   ==, TC_SCP_LIMIT);
  munit_assert_size(command_length, ==, 0);
  munit_assert_uint8(large_wire[0], ==, 0);
  command.cla = 0x83;
  munit_assert_int(TC_SCP02_command_protect(&host_session, command, (TC_buffer){tiny, sizeof tiny},
                                            &command_length),
                   ==, TC_SCP_LIMIT);
  munit_assert_int(TC_SCP02_command_protect(&host_session, command,
                                            (TC_buffer){protected_apdu, sizeof protected_apdu},
                                            &command_length),
                   ==, TC_SCP_OK);
  munit_assert_int(TC_SCP02_command_unprotect(&card_session,
                                              (TC_bytes){protected_apdu, command_length},
                                              (TC_buffer){clear, sizeof clear}, &decoded),
                   ==, TC_SCP_OK);
  /* OpenSSL TDEA-CBC on 80-padded data and a Retail MAC over the
   * channel-zero header and clear data, independently calculated. */
  static const uint8_t encrypted_apdu[] = {0x87, 0xca, 0,    0x42, 0x10, 0x24, 0xbe,
                                           0x56, 0x91, 0x38, 0x2b, 0x38, 0x2f, 0x45,
                                           0xd3, 0x2f, 0x57, 0x20, 0x85, 0x4d, 0x89};
  munit_assert_size(command_length, ==, sizeof encrypted_apdu);
  munit_assert_memory_equal(sizeof encrypted_apdu, encrypted_apdu, protected_apdu);
  munit_assert_uint8(decoded.cla, ==, 0x83);

  munit_assert_int(TC_SCP02_begin_rmac(NULL, begin), ==, TC_SCP_ARGUMENT);
  munit_assert_int(TC_SCP02_command_protect(&host_session, begin,
                                            (TC_buffer){protected_apdu, sizeof protected_apdu},
                                            &command_length),
                   ==, TC_SCP_OK);
  munit_assert_int(TC_SCP02_command_unprotect(&card_session,
                                              (TC_bytes){protected_apdu, command_length},
                                              (TC_buffer){clear, sizeof clear}, &decoded),
                   ==, TC_SCP_OK);
  munit_assert_memory_equal(sizeof begin_data, begin_data, decoded.data.data);
  munit_assert_int(TC_SCP02_begin_rmac(&host_session, begin), ==, TC_SCP_OK);
  munit_assert_int(TC_SCP02_begin_rmac(&card_session, decoded), ==, TC_SCP_OK);
  munit_assert_int(TC_SCP02_begin_rmac(&host_session, begin), ==, TC_SCP_INVALID);
  munit_assert_memory_equal(8, scp02_external + 8, host_session.response_icv);
  munit_assert_int(
      TC_SCP02_response_protect(&card_session, begin, (TC_bytes){NULL, 0}, 0x9000,
                                (TC_buffer){protected_response, sizeof protected_response},
                                &response_length),
      ==, TC_SCP_OK);
  munit_assert_int(TC_SCP02_response_unprotect(&host_session, begin,
                                               (TC_bytes){protected_response, response_length},
                                               (TC_buffer){NULL, 0}, &response_length, &status),
                   ==, TC_SCP_OK);
  munit_assert_uint16(status, ==, 0x9000);
  munit_assert_size(response_length, ==, 0);
  munit_assert_memory_equal(sizeof host_session.response_icv, host_session.response_icv,
                            card_session.response_icv);
  munit_assert_int(
      TC_SCP02_response_protect(&card_session, command, (TC_bytes){response, sizeof response},
                                0x9000, (TC_buffer){protected_response, sizeof protected_response},
                                &response_length),
      ==, TC_SCP_OK);
  munit_assert_int(TC_SCP02_response_unprotect(
                       &host_session, command, (TC_bytes){protected_response, response_length},
                       (TC_buffer){clear, sizeof clear}, &response_length, &status),
                   ==, TC_SCP_OK);
  munit_assert_uint(status, ==, 0x9000);
  munit_assert_memory_equal(sizeof response, response, clear);
  /* Lc and Li are separate one-byte fields in the R-MAC transcript. */
  const uint8_t long_command_data[239] = {0x41, [238] = 0x5a};
  const uint8_t long_response[32] = {0x7e, [31] = 0x19};
  /* Calculated with OpenSSL DES-CBC, using both prior response ICVs. */
  const uint8_t long_response_mac[] = {0xf7, 0x82, 0xf1, 0xa2, 0x6e, 0x7e, 0xa4, 0x00};
  uint8_t protected_long_response[sizeof long_response + 10];
  uint8_t clear_long_response[sizeof long_response];
  const TC_SCP_command long_command = {
      0x80, 0xca, 0, 0, {long_command_data, sizeof long_command_data}};
  munit_assert_int(TC_SCP02_response_protect(
                       &card_session, long_command, (TC_bytes){long_response, sizeof long_response},
                       0x9000, (TC_buffer){protected_long_response, sizeof protected_long_response},
                       &response_length),
                   ==, TC_SCP_OK);
  munit_assert_memory_equal(sizeof long_response_mac, long_response_mac,
                            protected_long_response + sizeof long_response);
  munit_assert_int(
      TC_SCP02_response_unprotect(
          &host_session, long_command, (TC_bytes){protected_long_response, response_length},
          (TC_buffer){clear_long_response, sizeof clear_long_response}, &response_length, &status),
      ==, TC_SCP_OK);
  munit_assert_size(response_length, ==, sizeof long_response);
  munit_assert_uint16(status, ==, 0x9000);
  munit_assert_memory_equal(sizeof long_response, long_response, clear_long_response);

  munit_assert_int(
      TC_SCP02_response_protect(&card_session, command, (TC_bytes){response, sizeof response},
                                0x9001, (TC_buffer){protected_response, sizeof protected_response},
                                &response_length),
      ==, TC_SCP_ARGUMENT);
  const TC_buffer mac_output = {current_rmac, sizeof current_rmac};
  const TC_bytes received_mac = {current_rmac, sizeof current_rmac};
  munit_assert_int(TC_SCP02_card_end_rmac(&card_session, end_current, mac_output), ==, TC_SCP_OK);
  munit_assert_memory_equal(sizeof current_rmac, long_response_mac, current_rmac);
  munit_assert_int(TC_SCP02_host_end_rmac(&host_session, end_current, 0x9000, received_mac), ==,
                   TC_SCP_OK);
  munit_assert_true(host_session.rmac_active);
  munit_assert_true(card_session.rmac_active);

  TC_SCP02_session rejected = host_session;
  munit_assert_int(TC_SCP02_host_end_rmac(&rejected, end, 0x6982, (TC_bytes){NULL, 0}), ==,
                   TC_SCP_INVALID);
  munit_assert_int(rejected.state, ==, TC_SCP_SESSION_ABORTED);
  rejected = host_session;
  current_rmac[0] ^= 1;
  munit_assert_int(TC_SCP02_host_end_rmac(&rejected, end, 0x9000, received_mac), ==,
                   TC_SCP_INVALID);
  munit_assert_int(rejected.state, ==, TC_SCP_SESSION_ABORTED);
  const uint8_t zero_icv[8] = {0};
  munit_assert_memory_equal(sizeof zero_icv, zero_icv, rejected.response_icv);

  munit_assert_int(TC_SCP02_card_end_rmac(&card_session, end, mac_output), ==, TC_SCP_OK);
  munit_assert_int(TC_SCP02_host_end_rmac(&host_session, end, 0x9000, received_mac), ==, TC_SCP_OK);
  munit_assert_false(host_session.rmac_active);
  munit_assert_false(card_session.rmac_active);
  TC_SCP_command deferred = begin;
  deferred.p1 = 0;
  munit_assert_int(TC_SCP02_begin_rmac(&host_session, deferred), ==, TC_SCP_UNSUPPORTED);
  munit_assert_int(TC_SCP02_begin_rmac(&host_session, begin), ==, TC_SCP_OK);
  munit_assert_true(host_session.rmac_active);
  munit_assert_memory_equal(8, scp02_external + 8, host_session.response_icv);
  /* Failure leaves every response result untouched and aborts the channel. */
  response_length = 11;
  status = 0xffff;
  memset(clear, 0xa5, sizeof clear);
  munit_assert_int(
      TC_SCP02_response_unprotect(&host_session, command, (TC_bytes){protected_response, 10},
                                  (TC_buffer){clear, sizeof clear}, &response_length, &status),
      ==, TC_SCP_INVALID);
  munit_assert_uint16(status, ==, 0xffff);
  munit_assert_size(response_length, ==, 11);
  munit_assert_uint8(clear[0], ==, 0xa5);
  munit_assert_int(host_session.state, ==, TC_SCP_SESSION_ABORTED);
  munit_assert_int(TC_SCP02_host_end_rmac(&host_session, end, 0x9000, received_mac), ==,
                   TC_SCP_INVALID);

  /* i=1A proves the implicit AID-derived ICV path is accepted. */
  TC_SCP02_session_clear(&host_session);
  munit_assert_int(
      TC_SCP02_session_init(
          &host_session,
          &(TC_SCP02_session_request){.role = TC_SCP_ROLE_HOST,
                                      .implementation = 0x1a,
                                      .static_encryption = (TC_bytes){key, sizeof key},
                                      .static_mac = (TC_bytes){key, sizeof key},
                                      .static_data_encryption = (TC_bytes){key, sizeof key},
                                      .sequence_counter = (TC_bytes){sequence, sizeof sequence},
                                      .host_challenge = {host, sizeof host},
                                      .card_challenge = {card6, sizeof card6},
                                      .application_aid = (TC_bytes){aid, sizeof aid}},
          &workspace),
      ==, TC_SCP_OK);
  munit_assert_int(host_session.state, ==, TC_SCP_SESSION_ACTIVE);
  TC_SCP02_session_clear(&host_session);
  TC_SCP02_session_request high_counter = {
      .implementation = 0x35,
      .role = TC_SCP_ROLE_HOST,
      .static_encryption = {key, sizeof key},
      .static_mac = {key, sizeof key},
      .static_data_encryption = {key, sizeof key},
      .sequence_counter = {(const uint8_t[]){0xff, 0xff}, 2},
      .host_challenge = {host, sizeof host},
      .card_challenge = {card6, sizeof card6},
  };
  munit_assert_int(TC_SCP02_session_init(&host_session, &high_counter, &workspace), ==, TC_SCP_OK);
  TC_SCP02_session_clear(&host_session);
  high_counter.sequence_counter = (TC_bytes){NULL, 0};
  munit_assert_int(TC_SCP02_session_init(&host_session, &high_counter, &workspace), ==,
                   TC_SCP_ARGUMENT);
  high_counter.implementation = 0x3a;
  high_counter.sequence_counter = (TC_bytes){(const uint8_t[]){0x80, 0}, 2};
  high_counter.application_aid = (TC_bytes){aid, 4};
  munit_assert_int(TC_SCP02_session_init(&host_session, &high_counter, &workspace), ==,
                   TC_SCP_ARGUMENT);
  high_counter.application_aid = (TC_bytes){aid, sizeof aid};
  munit_assert_int(TC_SCP02_session_init(&host_session, &high_counter, &workspace), ==, TC_SCP_OK);
  TC_SCP02_session_clear(&host_session);
  high_counter.sequence_counter = (TC_bytes){(const uint8_t[]){0xff, 0xff}, 2};
  munit_assert_int(TC_SCP02_session_init(&host_session, &high_counter, &workspace), ==,
                   TC_SCP_LIMIT);
  TC_SCP02_session_clear(&host_session);
  TC_SCP02_session_abort(&card_session);
  munit_assert_int(card_session.state, ==, TC_SCP_SESSION_ABORTED);
  TC_SCP02_session_clear(&card_session);
  return MUNIT_OK;
}

TC_TEST(scp02_implicit_known_transcript)
{
  /* OpenSSL 3.6.3 DES-EDE-CBC derives S-MAC from 0101||0001 and S-RMAC from
   * 0102||0002, zero-padded to 16 bytes. Retail MAC of the padded AID seeds
   * each chain. The first command uses that seed directly. Subsequent
   * commands use the preceding tag encrypted with the first DES key. */
  static const uint8_t aid[] = {0xa0, 0, 0, 0, 3, 0, 0, 0};
  static const uint8_t command_icv[] = {0x6c, 0x7f, 0xfc, 0x11, 0x3f, 0xb9, 0x70, 0xa1};
  static const uint8_t response_icv[] = {0xe0, 0x68, 0xb1, 0x9e, 0xd5, 0x3f, 0xca, 0x19};
  static const uint8_t first[] = {0x84, 0xca, 0x00, 0x42, 0x0c, 0xde, 0xad, 0xbe, 0xef,
                                  0xe7, 0x75, 0x0c, 0xfc, 0x8d, 0xba, 0xed, 0x50};
  static const uint8_t begin[] = {0x84, 0x7a, 0x10, 0x01, 0x09, 0x00, 0x6e,
                                  0x38, 0xf6, 0x9f, 0x8e, 0xa5, 0xa2, 0x5a};
  static const uint8_t end[] = {0x84, 0x78, 0x00, 0x03, 0x08, 0x58, 0x54,
                                0x08, 0xf6, 0x6c, 0x64, 0x8c, 0xbc};
  static const uint8_t response[] = {1,    2,    3,    0x65, 0xe8, 0xf3, 0x60,
                                     0x2c, 0xf2, 0x6b, 0xb3, 0x90, 0};
  static const uint8_t data[] = {0xde, 0xad, 0xbe, 0xef};
  static const uint8_t begin_data[] = {0};
  const TC_SCP_command commands[] = {{0x80, 0xca, 0, 0x42, {data, sizeof data}},
                                     {0x80, 0x7a, 0x10, 1, {begin_data, sizeof begin_data}},
                                     {0x80, 0x78, 0, 3, {NULL, 0}}};
  const TC_bytes transcript[] = {{first, sizeof first}, {begin, sizeof begin}, {end, sizeof end}};

  TC_SCP_TDEA_workspace workspace;
  TC_SCP02_session host_session = {0}, card_session = {0};
  TC_SCP02_session_request request = {.role = TC_SCP_ROLE_HOST,
                                      .implementation = 0x3a,
                                      .static_encryption = {key, sizeof key},
                                      .static_mac = {key, sizeof key},
                                      .static_data_encryption = {key, sizeof key},
                                      .sequence_counter = {sequence, sizeof sequence},
                                      .application_aid = {aid, sizeof aid}};
  munit_assert_int(TC_SCP02_session_init(&host_session, &request, &workspace), ==, TC_SCP_OK);
  request.role = TC_SCP_ROLE_CARD;
  munit_assert_int(TC_SCP02_session_init(&card_session, &request, &workspace), ==, TC_SCP_OK);
  munit_assert_memory_equal(sizeof command_icv, command_icv, host_session.command_icv);
  munit_assert_memory_equal(sizeof response_icv, response_icv, card_session.response_icv);

  uint8_t wire[sizeof first], clear[sizeof data];
  size_t written;
  TC_SCP_command decoded;
  for (size_t i = 0; i < sizeof commands / sizeof commands[0]; ++i) {
    munit_assert_int(TC_SCP02_command_protect(&host_session, commands[i],
                                              (TC_buffer){wire, sizeof wire}, &written),
                     ==, TC_SCP_OK);
    munit_assert_size(written, ==, transcript[i].length);
    munit_assert_memory_equal(written, transcript[i].data, wire);
    munit_assert_int(TC_SCP02_command_unprotect(&card_session, transcript[i],
                                                (TC_buffer){clear, sizeof clear}, &decoded),
                     ==, TC_SCP_OK);
    if (i != 1)
      continue;
    munit_assert_int(TC_SCP02_begin_rmac(&host_session, commands[i]), ==, TC_SCP_OK);
    munit_assert_int(TC_SCP02_begin_rmac(&card_session, decoded), ==, TC_SCP_OK);
    /* R-MAC transcript: 807a10010100 || 03 || 010203 || 9000. */
    munit_assert_int(TC_SCP02_response_protect(&card_session, decoded, (TC_bytes){response, 3},
                                               0x9000, (TC_buffer){wire, sizeof wire}, &written),
                     ==, TC_SCP_OK);
    munit_assert_size(written, ==, sizeof response);
    munit_assert_memory_equal(written, response, wire);
    uint16_t status;
    munit_assert_int(TC_SCP02_response_unprotect(
                         &host_session, commands[i], (TC_bytes){response, sizeof response},
                         (TC_buffer){clear, sizeof clear}, &written, &status),
                     ==, TC_SCP_OK);
    munit_assert_size(written, ==, 3);
    munit_assert_memory_equal(written, response, clear);
    munit_assert_uint16(status, ==, 0x9000);
  }

  munit_assert_int(TC_SCP02_card_end_rmac(&card_session, decoded, (TC_buffer){wire, sizeof wire}),
                   ==, TC_SCP_OK);
  munit_assert_memory_equal(8, response + 3, wire);
  munit_assert_int(
      TC_SCP02_host_end_rmac(&host_session, commands[2], 0x9000, (TC_bytes){response + 3, 8}), ==,
      TC_SCP_OK);
  TC_SCP02_session_clear(&host_session);
  TC_SCP02_session_clear(&card_session);
  return MUNIT_OK;
}

TC_TEST(scp02_overlap_tamper_and_zeroization)
{
  TC_SCP_TDEA_workspace workspace;
  static const uint8_t aid[] = {0xa0, 0x00, 0x00, 0x00, 0x03};
  TC_SCP02_session host_session = {0};
  TC_SCP02_session card_session = {0};
  uint8_t overlapping[64] = {0xde, 0xad, 0xbe, 0xef};
  uint8_t protected_apdu[64];
  uint8_t clear[32];
  size_t protected_length = 0;
  TC_SCP_command command = {0x80, 0xca, 0, 0, {overlapping, 4}};
  TC_SCP_command decoded;

  munit_assert_int(
      TC_SCP02_session_init(
          &host_session,
          &(TC_SCP02_session_request){.role = TC_SCP_ROLE_HOST,
                                      .implementation = 0x15,
                                      .static_encryption = (TC_bytes){key, sizeof key},
                                      .static_mac = (TC_bytes){key, sizeof key},
                                      .static_data_encryption = (TC_bytes){key, sizeof key},
                                      .sequence_counter = (TC_bytes){sequence, sizeof sequence},
                                      .host_challenge = {host, sizeof host},
                                      .card_challenge = {card6, sizeof card6},
                                      .application_aid = (TC_bytes){aid, sizeof aid}},
          &workspace),
      ==, TC_SCP_OK);
  munit_assert_int(
      TC_SCP02_session_init(
          &card_session,
          &(TC_SCP02_session_request){.role = TC_SCP_ROLE_CARD,
                                      .implementation = 0x15,
                                      .static_encryption = (TC_bytes){key, sizeof key},
                                      .static_mac = (TC_bytes){key, sizeof key},
                                      .static_data_encryption = (TC_bytes){key, sizeof key},
                                      .sequence_counter = (TC_bytes){sequence, sizeof sequence},
                                      .host_challenge = {host, sizeof host},
                                      .card_challenge = {card6, sizeof card6},
                                      .application_aid = (TC_bytes){aid, sizeof aid}},
          &workspace),
      ==, TC_SCP_OK);
  authenticate_scp02(&host_session, &card_session, 0x84, scp02_external);
  munit_assert_int(TC_SCP02_command_protect(
                       &host_session, command,
                       (TC_buffer){workspace.scratch, sizeof workspace.scratch}, &protected_length),
                   ==, TC_SCP_ARGUMENT);
  munit_assert_size(protected_length, ==, 0);
  munit_assert_int(TC_SCP02_command_protect(&host_session, command,
                                            (TC_buffer){overlapping, sizeof overlapping},
                                            &protected_length),
                   ==, TC_SCP_ARGUMENT);
  union {
    size_t length;
    uint8_t bytes[64];
  } aliased = {0};
  munit_assert_int(TC_SCP02_command_protect(&host_session, command,
                                            (TC_buffer){aliased.bytes, sizeof aliased.bytes},
                                            &aliased.length),
                   ==, TC_SCP_ARGUMENT);
  munit_assert_int(host_session.state, ==, TC_SCP_SESSION_ACTIVE);
  munit_assert_int(TC_SCP02_command_protect(&host_session, command,
                                            (TC_buffer){protected_apdu, sizeof protected_apdu},
                                            &protected_length),
                   ==, TC_SCP_OK);
  uint8_t untouched[sizeof clear];
  memset(untouched, 0xa5, sizeof untouched);
  memcpy(clear, untouched, sizeof clear);
  decoded.cla = 0xff;
  protected_apdu[protected_length - 1] ^= 1;
  munit_assert_int(TC_SCP02_command_unprotect(&card_session,
                                              (TC_bytes){protected_apdu, protected_length},
                                              (TC_buffer){clear, sizeof clear}, &decoded),
                   ==, TC_SCP_INVALID);
  munit_assert_memory_equal(sizeof clear, untouched, clear);
  munit_assert_uint8(decoded.cla, ==, 0xff);
  munit_assert_int(card_session.state, ==, TC_SCP_SESSION_ABORTED);
  munit_assert_memory_equal(sizeof card_session.keys, (uint8_t[sizeof card_session.keys]){0},
                            &card_session.keys);
  munit_assert_memory_equal(sizeof workspace, (uint8_t[sizeof workspace]){0}, &workspace);
  TC_SCP02_session_clear(&host_session);
  TC_SCP02_session_clear(&card_session);
  return MUNIT_OK;
}

TC_TEST(method2_padding_arguments)
{
  const TC_bytes input = {sequence, sizeof sequence}, invalid = {NULL, 1};
  uint8_t block[8] = {0x42};
  const uint8_t unchanged[8] = {0x42}, expected[8] = {0x42, 0, 1, 0x80};
  const TC_buffer out = {block, sizeof block};
  size_t written = 19;
  munit_assert_int(tc_scp_pad80(input, out, 1, NULL), ==, TC_ERROR);
  munit_assert_int(tc_scp_pad80(invalid, out, 1, &written), ==, TC_ERROR);
  munit_assert_int(tc_scp_pad80(input, out, 6, &written), ==, TC_ERROR);
  munit_assert_int(tc_scp_pad80(input, out, SIZE_MAX, &written), ==, TC_ERROR);
  munit_assert_size(written, ==, 19);
  munit_assert_memory_equal(sizeof block, block, unchanged);
  munit_assert_int(tc_scp_pad80(input, out, 1, &written), ==, TC_OK);
  munit_assert_size(written, ==, sizeof block);
  munit_assert_memory_equal(sizeof block, block, expected);
  return MUNIT_OK;
}

TC_TEST(method2_padding_candidate)
{
  uint8_t block[16] = {0};
  size_t padding = 0;
  munit_assert_int(tc_internal_iso9797_pad80_scan(block, sizeof block, &padding), ==, 0);
  munit_assert_size(padding, ==, sizeof block);
  for (size_t i = 0; i < sizeof block; ++i) {
    memset(block, 0, sizeof block);
    memset(block, 0x80, i);
    for (unsigned byte = 1; byte <= UINT8_MAX; ++byte) {
      const int expected = byte == 0x80;
      block[i] = (uint8_t)byte;
      munit_assert_int(tc_internal_iso9797_pad80_scan(block, sizeof block, &padding), ==, expected);
      munit_assert_size(padding, ==, sizeof block - i);
      munit_assert_size(tc_internal_iso9797_pad80_length(block, sizeof block), ==,
                        expected ? padding : 0);
    }
  }
  return MUNIT_OK;
}

int main(int argc, char* argv[])
{
  static MunitTest tests[] = {
      {"/method2_padding_arguments", method2_padding_arguments, NULL, NULL, MUNIT_TEST_OPTION_NONE,
       NULL},
      {"/method2_padding_candidate", method2_padding_candidate, NULL, NULL, MUNIT_TEST_OPTION_NONE,
       NULL},
      {"/scp01_independent_known_answer", scp01_independent_known_answer, NULL, NULL,
       MUNIT_TEST_OPTION_NONE, NULL},
      {"/option_bitmaps", option_bitmaps, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/scp01_host_card_state_and_i_options", scp01_host_card_state_and_i_options, NULL, NULL,
       MUNIT_TEST_OPTION_NONE, NULL},
      {"/scp01_i05_skips_icv_encryption_and_rejects_overlap",
       scp01_i05_skips_icv_encryption_and_rejects_overlap, NULL, NULL, MUNIT_TEST_OPTION_NONE,
       NULL},
      {"/scp02_unmodified_apdu_and_supplementary_channel",
       scp02_unmodified_apdu_and_supplementary_channel, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/scp02_explicit_implicit_rmac_and_limits", scp02_explicit_implicit_rmac_and_limits, NULL,
       NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/scp02_implicit_known_transcript", scp02_implicit_known_transcript, NULL, NULL,
       MUNIT_TEST_OPTION_NONE, NULL},
      {"/scp02_overlap_tamper_and_zeroization", scp02_overlap_tamper_and_zeroization, NULL, NULL,
       MUNIT_TEST_OPTION_NONE, NULL},
      {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  static const MunitSuite suite = {"/scp-tdea", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
