/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* SCP02 fixture transcribed from OpenPhysical/Gp4Net
 * scripts/scp02_test_vectors.json at commit
 * 63b93d5e29710173fa6b68eada4aea5b686265ce. Gp4Net is
 * GPL-2.0-or-later. The bytes originate from a GP test-key card trace and
 * are used only as known answers; no implementation code was copied. */
#include <tiny_crypto/scp.h>
#include "munit.h"
#include "test_util.h"
#include <string.h>

#if TC_SCP_ENABLE_02
static const uint8_t static_key[16] = {0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
                                       0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f};
static const uint8_t gp_host_nonce[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
static const uint8_t sequence[2] = {0x00, 0x01};
static const uint8_t gp_card_nonce[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11};
static const uint8_t expected_enc[16] = {0x25, 0xc9, 0x79, 0x4a, 0x12, 0x05, 0xff, 0x24,
                                         0x4f, 0x5f, 0xa0, 0x37, 0x8d, 0x2f, 0x8d, 0x59};
static const uint8_t expected_session_mac[16] = {0x9b, 0xed, 0x98, 0x89, 0x15, 0x80, 0xc3, 0xb2,
                                                 0x45, 0xfe, 0x9e, 0xc5, 0x8b, 0xfa, 0x8d, 0x2a};
static const uint8_t expected_dek[16] = {0x0e, 0x51, 0xfd, 0xf1, 0x96, 0x14, 0x1f, 0x22,
                                         0x7a, 0x57, 0xbd, 0x15, 0x40, 0x12, 0xfd, 0x39};
static const uint8_t expected_card[8] = {0x9f, 0xb4, 0xa9, 0x22, 0x70, 0x81, 0xe1, 0xd0};
static const uint8_t expected_host[8] = {0x77, 0x40, 0x51, 0xb3, 0x2e, 0x61, 0xe0, 0x46};

#endif

#if TC_SCP_ENABLE_03
/* SCP03 fixture transcribed from OpenPhysical/Gp4Net
 * scripts/scp03_test_vectors.json at commit
 * 63b93d5e29710173fa6b68eada4aea5b686265ce. Gp4Net is
 * GPL-2.0-or-later. Only the byte fixture was used. */
static const uint8_t scp03_static_enc[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                                             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
static const uint8_t scp03_static_mac[16] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                                             0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
static const uint8_t scp03_host[8] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07};
static const uint8_t scp03_card[8] = {0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
static const uint8_t scp03_expected_enc[16] = {0x36, 0x19, 0x11, 0x28, 0x20, 0xd7, 0x9f, 0xf8,
                                               0x11, 0x46, 0xe6, 0x86, 0x21, 0x51, 0xf5, 0x21};
static const uint8_t scp03_expected_mac[16] = {0xe2, 0xb6, 0xc0, 0xd5, 0xdc, 0x55, 0xb2, 0x76,
                                               0x02, 0x37, 0x5d, 0x7a, 0x98, 0x3a, 0x2b, 0x3c};
static const uint8_t scp03_expected_rmac[16] = {0x35, 0x21, 0x05, 0x36, 0xe8, 0xd7, 0x9b, 0x65,
                                                0x74, 0xfc, 0x6f, 0x8b, 0x60, 0x49, 0x63, 0x0d};
static const uint8_t scp03_expected_card_cryptogram[8] = {0x6e, 0x3e, 0x56, 0x09,
                                                          0x16, 0x76, 0x3f, 0xaa};
static const uint8_t scp03_expected_host_cryptogram[8] = {0xc4, 0x4d, 0x56, 0xde,
                                                          0xd3, 0x51, 0xf5, 0xa4};

/* The five additional cases below are byte fixtures transcribed from
 * Samsung/OpenSCP-Java at commit b9876fc36a5b18fb90ce03d0894f39edb08a905b.
 * The source files are Apache-2.0. No implementation code was copied. */
typedef struct {
  size_t key_length;
  TC_SCP03_mode mode;
  const uint8_t* card_challenge;
  const uint8_t* card_cryptogram;
  const uint8_t* host_cryptogram;
} scp03_samsung_case;

static const uint8_t samsung_enc[32] = {
    0x1d, 0x72, 0xcd, 0x92, 0x83, 0xfd, 0x55, 0x16, 0x27, 0x22, 0xc6, 0xbe, 0xaa, 0x4d, 0xc1, 0x87,
    0x7f, 0x4c, 0x0c, 0xd0, 0xec, 0xc1, 0x5e, 0x05, 0x2a, 0xac, 0x39, 0xa9, 0x9a, 0xf9, 0xad, 0x72};
static const uint8_t samsung_mac[32] = {
    0xf4, 0x93, 0x2b, 0xa0, 0x2f, 0xfc, 0x30, 0x98, 0xd1, 0x72, 0x79, 0x00, 0x99, 0xd2, 0x83, 0x82,
    0x36, 0xf2, 0xe6, 0x10, 0x68, 0xd5, 0x6f, 0x44, 0x01, 0xcc, 0x03, 0x74, 0xc2, 0x5a, 0xf8, 0xcb};
static const uint8_t samsung_host_s8[8] = {0x06, 0xf8, 0x5b, 0x77, 0x25, 0x1b, 0xf7, 0x94};
static const uint8_t samsung_host_s16[16] = {0x06, 0xf8, 0x5b, 0x77, 0x25, 0x1b, 0xf7, 0x94,
                                             0x06, 0xf8, 0x5b, 0x77, 0x25, 0x1b, 0xf7, 0x94};
static const uint8_t samsung_card_s8[8] = {0x9c, 0xe0, 0x33, 0xfa, 0x78, 0xe6, 0xb1, 0x0d};
static const uint8_t samsung_card_s16[16] = {0x06, 0x17, 0xa2, 0xc3, 0x4d, 0x50, 0xb5, 0x62,
                                             0xf7, 0xde, 0xcf, 0xc3, 0xdb, 0xf5, 0x8a, 0x64};
static const uint8_t samsung_card_192_s8[8] = {0x6e, 0x7c, 0x64, 0xf9, 0x62, 0xa8, 0x22, 0xa4};
static const uint8_t samsung_host_192_s8[8] = {0x63, 0xb6, 0xce, 0xfa, 0xc0, 0xec, 0x09, 0x83};
static const uint8_t samsung_card_256_s8[8] = {0x8a, 0xfa, 0x72, 0x67, 0xcb, 0x63, 0x74, 0x0e};
static const uint8_t samsung_host_256_s8[8] = {0x50, 0xe0, 0x03, 0x73, 0x5f, 0x92, 0x22, 0x82};
static const uint8_t samsung_card_128_s16[16] = {0x9e, 0xf7, 0x33, 0xb7, 0x48, 0x6d, 0x81, 0x3c,
                                                 0x92, 0xe4, 0xca, 0x61, 0xe5, 0x10, 0x2f, 0x91};
static const uint8_t samsung_host_128_s16[16] = {0x1c, 0x6a, 0x43, 0x58, 0x2f, 0x84, 0x2a, 0x90,
                                                 0xd8, 0x1c, 0xa4, 0xe9, 0x70, 0x75, 0x46, 0x64};
static const uint8_t samsung_card_192_s16[16] = {0xa3, 0x78, 0x67, 0x1d, 0x41, 0xe7, 0xf6, 0xe3,
                                                 0xf5, 0x25, 0x4c, 0xa9, 0xd4, 0xc4, 0x81, 0xa4};
static const uint8_t samsung_host_192_s16[16] = {0x99, 0x03, 0x3b, 0x5b, 0xb5, 0x24, 0x6c, 0x85,
                                                 0x9b, 0x97, 0x48, 0xe4, 0x97, 0xed, 0xae, 0x8d};
static const uint8_t samsung_card_256_s16[16] = {0x99, 0xd2, 0x96, 0x6c, 0xf0, 0x9c, 0x92, 0x01,
                                                 0xfd, 0xe8, 0x34, 0x3e, 0x93, 0xfb, 0x18, 0xb4};
static const uint8_t samsung_host_256_s16[16] = {0x71, 0xd1, 0xa0, 0x91, 0xc5, 0xd2, 0x4a, 0xf1,
                                                 0x77, 0xb0, 0x0e, 0x69, 0xb1, 0xa3, 0x2b, 0x4e};

#endif

#if TC_SCP_ENABLE_02
TC_TEST(scp02_known_answer)
{
  TC_SCP_TDEA_workspace workspace;
  TC_SCP02_session_keys keys;
  uint8_t cryptogram[8];
  munit_assert_int(TC_SCP02_session_keys_derive(&workspace,
                                                (TC_bytes){static_key, sizeof static_key},
                                                (TC_bytes){static_key, sizeof static_key},
                                                (TC_bytes){static_key, sizeof static_key},
                                                (TC_bytes){sequence, sizeof sequence}, &keys),
                   ==, TC_SCP_OK);
  munit_assert_memory_equal(sizeof expected_enc, expected_enc, keys.encryption);
  munit_assert_memory_equal(sizeof expected_session_mac, expected_session_mac, keys.command_mac);
  munit_assert_memory_equal(sizeof expected_dek, expected_dek, keys.data_encryption);
#if TC_SCP02_ENABLE_CARD
  munit_assert_int(TC_SCP02_card_cryptogram(&workspace,
                                            (TC_bytes){keys.encryption, sizeof keys.encryption},
                                            (TC_bytes){gp_host_nonce, sizeof gp_host_nonce},
                                            (TC_bytes){sequence, sizeof sequence},
                                            (TC_bytes){gp_card_nonce, sizeof gp_card_nonce},
                                            (TC_buffer){cryptogram, sizeof cryptogram}),
                   ==, TC_SCP_OK);
  munit_assert_memory_equal(sizeof expected_card, expected_card, cryptogram);
#endif
#if TC_SCP02_ENABLE_HOST
  munit_assert_int(TC_SCP02_host_cryptogram(&workspace,
                                            (TC_bytes){keys.encryption, sizeof keys.encryption},
                                            (TC_bytes){gp_host_nonce, sizeof gp_host_nonce},
                                            (TC_bytes){sequence, sizeof sequence},
                                            (TC_bytes){gp_card_nonce, sizeof gp_card_nonce},
                                            (TC_buffer){cryptogram, sizeof cryptogram}),
                   ==, TC_SCP_OK);
  munit_assert_memory_equal(sizeof expected_host, expected_host, cryptogram);
#endif
  munit_assert_memory_equal(sizeof workspace, (uint8_t[sizeof workspace]){0}, &workspace);
  TC_SCP02_session_keys_clear(&keys);
  return MUNIT_OK;
}

TC_TEST(scp02_rejects_bad_cryptogram)
{
  TC_SCP_TDEA_workspace workspace;
  uint8_t changed[8];
  const TC_bytes key = {expected_enc, sizeof expected_enc};
  const TC_bytes host = {gp_host_nonce, sizeof gp_host_nonce};
  const TC_bytes counter = {sequence, sizeof sequence};
  const TC_bytes card = {gp_card_nonce, sizeof gp_card_nonce};
#if TC_SCP02_ENABLE_HOST
  memcpy(changed, expected_card, sizeof changed);
  changed[7] ^= 1;
  munit_assert_int(TC_SCP02_card_cryptogram_verify(&workspace, key, host, counter, card,
                                                   (TC_bytes){changed, sizeof changed}),
                   ==, TC_SCP_INVALID);
#endif
#if TC_SCP02_ENABLE_CARD
  memcpy(changed, expected_host, sizeof changed);
  changed[7] ^= 1;
  munit_assert_int(TC_SCP02_host_cryptogram_verify(&workspace, key, host, counter, card,
                                                   (TC_bytes){changed, sizeof changed}),
                   ==, TC_SCP_INVALID);
#endif
  return MUNIT_OK;
}

#endif

#if TC_SCP_ENABLE_03
/* Verify the peer's published bytes independently of the local role. */
static void check_cryptograms(TC_bytes mac_key, TC_SCP03_mode mode, TC_bytes host, TC_bytes card,
                              const uint8_t* expected_card_tag, const uint8_t* expected_host_tag)
{
  uint8_t tag[16];
  const size_t width = (size_t)mode;
  munit_assert_size(width, <=, sizeof tag);
  const TC_buffer output = {tag, width};
  const TC_bytes input = {tag, width};
#if TC_SCP03_ENABLE_CARD
  munit_assert_int(TC_SCP03_card_cryptogram(mac_key, mode, host, card, output), ==, TC_SCP_OK);
  munit_assert_memory_equal(width, expected_card_tag, tag);
  memcpy(tag, expected_host_tag, width);
  munit_assert_int(TC_SCP03_host_cryptogram_verify(mac_key, mode, host, card, input), ==,
                   TC_SCP_OK);
  tag[0] ^= 1;
  munit_assert_int(TC_SCP03_host_cryptogram_verify(mac_key, mode, host, card, input), ==,
                   TC_SCP_INVALID);
#endif
#if TC_SCP03_ENABLE_HOST
  munit_assert_int(TC_SCP03_host_cryptogram(mac_key, mode, host, card, output), ==, TC_SCP_OK);
  munit_assert_memory_equal(width, expected_host_tag, tag);
  memcpy(tag, expected_card_tag, width);
  munit_assert_int(TC_SCP03_card_cryptogram_verify(mac_key, mode, host, card, input), ==,
                   TC_SCP_OK);
  tag[0] ^= 1;
  munit_assert_int(TC_SCP03_card_cryptogram_verify(mac_key, mode, host, card, input), ==,
                   TC_SCP_INVALID);
#endif
}

TC_TEST(scp03_s8_aes128_known_answer)
{
  uint8_t session_enc[16];
  uint8_t session_mac[16];
  uint8_t session_rmac[16];
  TC_SCP03_session_keys keys;

  munit_assert_int(TC_SCP03_session_keys_init(&keys, (TC_buffer){session_enc, sizeof session_enc},
                                              (TC_buffer){session_mac, sizeof session_mac},
                                              (TC_buffer){session_rmac, sizeof session_rmac}),
                   ==, TC_SCP_OK);
  munit_assert_int(
      TC_SCP03_session_keys_derive((TC_bytes){scp03_static_enc, sizeof scp03_static_enc},
                                   (TC_bytes){scp03_static_mac, sizeof scp03_static_mac},
                                   TC_SCP03_S8, (TC_bytes){scp03_host, sizeof scp03_host},
                                   (TC_bytes){scp03_card, sizeof scp03_card}, &keys),
      ==, TC_SCP_OK);
  munit_assert_memory_equal(sizeof scp03_expected_enc, scp03_expected_enc, session_enc);
  munit_assert_memory_equal(sizeof scp03_expected_mac, scp03_expected_mac, session_mac);
  munit_assert_memory_equal(sizeof scp03_expected_rmac, scp03_expected_rmac, session_rmac);
  check_cryptograms((TC_bytes){session_mac, sizeof session_mac}, TC_SCP03_S8,
                    (TC_bytes){scp03_host, sizeof scp03_host},
                    (TC_bytes){scp03_card, sizeof scp03_card}, scp03_expected_card_cryptogram,
                    scp03_expected_host_cryptogram);
  TC_SCP03_session_keys_clear(&keys);
  munit_assert_memory_equal(sizeof session_enc, (uint8_t[16]){0}, session_enc);
  return MUNIT_OK;
}

TC_TEST(scp03_samsung_width_and_mode_matrix)
{
  static const scp03_samsung_case cases[] = {
      {24, TC_SCP03_S8, samsung_card_s8, samsung_card_192_s8, samsung_host_192_s8},
      {32, TC_SCP03_S8, samsung_card_s8, samsung_card_256_s8, samsung_host_256_s8},
      {16, TC_SCP03_S16, samsung_card_s16, samsung_card_128_s16, samsung_host_128_s16},
      {24, TC_SCP03_S16, samsung_card_s16, samsung_card_192_s16, samsung_host_192_s16},
      {32, TC_SCP03_S16, samsung_card_s16, samsung_card_256_s16, samsung_host_256_s16}};
  /* The separate Gp4Net test supplies AES-128/S8. Pin each remaining
   * combination so a duplicate cannot stand in for a missing transcript. */
  const unsigned expected[2] = {TC_SCP03_ENABLE_S8 ? TC_SCP03_AES_MASK & 6u : 0,
                                TC_SCP03_ENABLE_S16 ? TC_SCP03_AES_MASK : 0};
  munit_assert_size(sizeof cases / sizeof cases[0], ==, 5);
  unsigned checked[2] = {0};
  size_t index;
  for (index = 0; index < sizeof cases / sizeof cases[0]; ++index) {
    const unsigned mode = cases[index].mode == TC_SCP03_S16;
    const size_t length = cases[index].key_length;
    const unsigned bit = length == 16 ? 1u : length == 24 ? 2u : length == 32 ? 4u : 0;
    munit_assert_uint(bit, !=, 0);
    munit_assert_true(mode || cases[index].mode == TC_SCP03_S8);
    if (!(expected[mode] & bit))
      continue;
    uint8_t session_enc[32];
    uint8_t session_mac[32];
    uint8_t session_rmac[32];
    TC_SCP03_session_keys keys;
    TC_bytes host_challenge = cases[index].mode == TC_SCP03_S8
                                  ? (TC_bytes){samsung_host_s8, sizeof samsung_host_s8}
                                  : (TC_bytes){samsung_host_s16, sizeof samsung_host_s16};
    munit_assert_int(TC_SCP03_session_keys_init(&keys,
                                                (TC_buffer){session_enc, cases[index].key_length},
                                                (TC_buffer){session_mac, cases[index].key_length},
                                                (TC_buffer){session_rmac, cases[index].key_length}),
                     ==, TC_SCP_OK);
    munit_assert_int(TC_SCP03_session_keys_derive(
                         (TC_bytes){samsung_enc, cases[index].key_length},
                         (TC_bytes){samsung_mac, cases[index].key_length}, cases[index].mode,
                         host_challenge,
                         (TC_bytes){cases[index].card_challenge, (size_t)cases[index].mode}, &keys),
                     ==, TC_SCP_OK);
    const size_t width = (size_t)cases[index].mode;
    check_cryptograms((TC_bytes){session_mac, length}, cases[index].mode, host_challenge,
                      (TC_bytes){cases[index].card_challenge, width}, cases[index].card_cryptogram,
                      cases[index].host_cryptogram);
    TC_SCP03_session_keys_clear(&keys);

    const size_t size = TC_SCP03_session_size(length);
    munit_assert_size(size, >, 0);
    const uint8_t implementation = cases[index].mode == TC_SCP03_S16 ? 0x61 : 0x60;
    const TC_SCP03_configuration configuration = {implementation,
                                                  {samsung_enc, cases[index].key_length},
                                                  {samsung_mac, cases[index].key_length}};
    const TC_SCP03_challenges challenges = {host_challenge, {cases[index].card_challenge, width}};
#if TC_SCP03_ENABLE_CARD
    uint64_t card_words[32];
    uint8_t cryptogram[16];
    TC_bytes card_tag = {NULL, 0};
    munit_assert_size(size, <=, sizeof card_words);
    const TC_buffer card_session = {(uint8_t*)card_words, size};
    munit_assert_int(TC_SCP03_card_begin(card_session, &configuration, challenges,
                                         (TC_buffer){cryptogram, width - 1}, &card_tag),
                     ==, TC_SCP_LIMIT);
    munit_assert_null(card_tag.data);
    munit_assert_size(card_tag.length, ==, 0);
    munit_assert_int(TC_SCP03_card_begin(card_session, &configuration, challenges,
                                         (TC_buffer){cryptogram, sizeof cryptogram}, &card_tag),
                     ==, TC_SCP_OK);
    munit_assert_size(card_tag.length, ==, width);
    munit_assert_memory_equal(width, cases[index].card_cryptogram, card_tag.data);
#else
    const TC_bytes card_tag = {cases[index].card_cryptogram, width};
#endif
#if TC_SCP03_ENABLE_HOST
    uint64_t host_words[32];
    uint8_t auth_data[32];
    TC_SCP_command authentication;
    munit_assert_size(size, <=, sizeof host_words);
    const TC_buffer host_session = {(uint8_t*)host_words, size};
    munit_assert_int(TC_SCP03_host_begin(host_session, &configuration, challenges, card_tag), ==,
                     TC_SCP_OK);
    munit_assert_int(TC_SCP03_host_external_command(host_session, 0x84, 0x33,
                                                    (TC_buffer){auth_data, sizeof auth_data},
                                                    &authentication),
                     ==, TC_SCP_OK);
    munit_assert_size(authentication.data.length, ==, 2 * width);
    munit_assert_memory_equal(width, cases[index].host_cryptogram, authentication.data.data);
#if TC_SCP03_ENABLE_CARD
    munit_assert_int(TC_SCP03_card_external_accept(card_session, authentication), ==, TC_SCP_OK);
#endif
    munit_assert_int(TC_SCP03_host_external_finish(host_session, 0x9000), ==, TC_SCP_OK);
    TC_SCP03_session_clear(host_session);
#endif
#if TC_SCP03_ENABLE_CARD
    TC_SCP03_session_clear(card_session);
#endif
    munit_assert_uint(checked[mode] & bit, ==, 0);
    checked[mode] |= bit;
  }
  munit_assert_uint(checked[0], ==, expected[0]);
  munit_assert_uint(checked[1], ==, expected[1]);
  return MUNIT_OK;
}

static const uint8_t clear_command_data[2] = {0x4f, 0x00};
static const uint8_t expected_protected_data[24] = {0xd9, 0xed, 0xcb, 0xcb, 0x7f, 0x69, 0xcb, 0x1e,
                                                    0xf0, 0x50, 0x8e, 0x6e, 0xde, 0x93, 0x3a, 0x6d,
                                                    0x80, 0x09, 0x1e, 0x7d, 0x99, 0xcb, 0x3e, 0x51};

TC_TEST(scp03_samsung_external_authenticate_mac)
{
  static const uint8_t expected_command_mac[8] = {0x33, 0x86, 0x07, 0x88, 0xc6, 0x52, 0x20, 0xba};
  uint8_t session_enc[24];
  uint8_t session_mac[24];
  uint8_t session_rmac[24];
  uint8_t command_mac[8];
  uint8_t chaining[16] = {0};
  uint8_t next_chaining[16];
  TC_SCP03_session_keys keys;
  TC_SCP_command command = {
      0x84, 0x82, 0x33, 0x00, {samsung_host_192_s8, sizeof samsung_host_192_s8}};

  munit_assert_int(TC_SCP03_session_keys_init(&keys, (TC_buffer){session_enc, sizeof session_enc},
                                              (TC_buffer){session_mac, sizeof session_mac},
                                              (TC_buffer){session_rmac, sizeof session_rmac}),
                   ==, TC_SCP_OK);
  munit_assert_int(
      TC_SCP03_session_keys_derive((TC_bytes){samsung_enc, sizeof session_enc},
                                   (TC_bytes){samsung_mac, sizeof session_mac}, TC_SCP03_S8,
                                   (TC_bytes){samsung_host_s8, sizeof samsung_host_s8},
                                   (TC_bytes){samsung_card_s8, sizeof samsung_card_s8}, &keys),
      ==, TC_SCP_OK);
  munit_assert_int(TC_SCP03_command_mac((TC_bytes){session_mac, sizeof session_mac}, TC_SCP03_S8,
                                        (TC_bytes){chaining, sizeof chaining}, command,
                                        (TC_buffer){command_mac, sizeof command_mac},
                                        (TC_buffer){next_chaining, sizeof next_chaining}),
                   ==, TC_SCP_OK);
  munit_assert_memory_equal(sizeof expected_command_mac, expected_command_mac, command_mac);

  const TC_SCP03_configuration configuration = {
      0x60, {samsung_enc, sizeof session_enc}, {samsung_mac, sizeof session_mac}};
  uint8_t host_challenge[sizeof samsung_host_s8], card_challenge[sizeof samsung_card_s8];
  memcpy(host_challenge, samsung_host_s8, sizeof host_challenge);
  memcpy(card_challenge, samsung_card_s8, sizeof card_challenge);
  const TC_SCP03_challenges challenges = {{host_challenge, sizeof host_challenge},
                                          {card_challenge, sizeof card_challenge}};
  uint8_t auth_data[16];
  TC_SCP_command authentication;
#if TC_SCP03_ENABLE_CARD
  uint64_t card_storage[32];
  const TC_buffer card_session = {(uint8_t*)card_storage, sizeof card_storage};
  uint8_t card_tag[16];
  TC_bytes card_cryptogram;
  munit_assert_int(TC_SCP03_card_begin(card_session, &configuration, challenges,
                                       (TC_buffer){card_tag, sizeof card_tag}, &card_cryptogram),
                   ==, TC_SCP_OK);
  munit_assert_ptr_equal(card_cryptogram.data, card_tag);
  munit_assert_size(card_cryptogram.length, ==, 8);
  munit_assert_memory_equal(8, samsung_card_192_s8, card_cryptogram.data);
#else
  const TC_bytes card_cryptogram = {samsung_card_192_s8, sizeof samsung_card_192_s8};
#endif
#if TC_SCP03_ENABLE_HOST
  uint64_t host_storage[32];
  const TC_buffer host_session = {(uint8_t*)host_storage, sizeof host_storage};
  munit_assert_int(TC_SCP03_host_begin(host_session, &configuration, challenges, card_cryptogram),
                   ==, TC_SCP_OK);
#endif
  /* Both roles must use the verified handshake transcript after begin. */
  memset(host_challenge, 0, sizeof host_challenge);
  memset(card_challenge, 0, sizeof card_challenge);
#if TC_SCP03_ENABLE_HOST
  munit_assert_int(TC_SCP03_host_external_command(host_session, 0x84, 0x33,
                                                  (TC_buffer){auth_data, sizeof auth_data},
                                                  &authentication),
                   ==, TC_SCP_OK);
  munit_assert_memory_equal(8, samsung_host_192_s8, auth_data);
  munit_assert_memory_equal(8, expected_command_mac, auth_data + 8);
#else
  /* Replay the published host command directly in card-only builds. */
  memcpy(auth_data, samsung_host_192_s8, sizeof samsung_host_192_s8);
  memcpy(auth_data + sizeof samsung_host_192_s8, expected_command_mac, sizeof expected_command_mac);
  authentication = command;
  authentication.data = (TC_bytes){auth_data, sizeof auth_data};
#endif
#if TC_SCP03_ENABLE_CARD
  munit_assert_int(TC_SCP03_card_external_accept(card_session, authentication), ==, TC_SCP_OK);
#endif
#if TC_SCP03_ENABLE_HOST
  munit_assert_int(TC_SCP03_host_external_finish(host_session, 0x9000), ==, TC_SCP_OK);
  const TC_SCP_command clear = {
      0x80, 0xf2, 0x20, 0x00, {clear_command_data, sizeof clear_command_data}};
  TC_SCP_command protected_command;
  uint8_t wire[sizeof expected_protected_data];
  size_t written = 0;
  munit_assert_int(TC_SCP03_session_command_protect(host_session, clear,
                                                    (TC_buffer){wire, sizeof wire},
                                                    &protected_command, &written),
                   ==, TC_SCP_OK);
  munit_assert_uint8(protected_command.cla, ==, 0x84);
  munit_assert_size(written, ==, sizeof expected_protected_data);
  munit_assert_memory_equal(written, expected_protected_data, wire);
  TC_SCP03_session_clear(host_session);
#endif
#if TC_SCP03_ENABLE_CARD
  /* Supply fixed command bytes so a host change cannot mask a card regression. */
  const TC_SCP_command captured = {
      0x84, 0xf2, 0x20, 0x00, {expected_protected_data, sizeof expected_protected_data}};
  TC_SCP_command decoded;
  uint8_t plaintext[sizeof expected_protected_data];
  munit_assert_int(TC_SCP03_session_command_unprotect(
                       card_session, captured, (TC_buffer){plaintext, sizeof plaintext}, &decoded),
                   ==, TC_SCP_OK);
  munit_assert_uint8(decoded.cla, ==, 0x80);
  munit_assert_size(decoded.data.length, ==, sizeof clear_command_data);
  munit_assert_memory_equal(sizeof clear_command_data, clear_command_data, decoded.data.data);
  memcpy(host_challenge, samsung_host_s8, sizeof host_challenge);
  memcpy(card_challenge, samsung_card_s8, sizeof card_challenge);
  munit_assert_int(TC_SCP03_card_begin(card_session, &configuration, challenges,
                                       (TC_buffer){card_tag, sizeof card_tag}, &card_cryptogram),
                   ==, TC_SCP_OK);
  auth_data[15] ^= 1;
  munit_assert_int(TC_SCP03_card_external_accept(card_session, authentication), ==, TC_SCP_INVALID);
  auth_data[15] ^= 1;
  munit_assert_int(TC_SCP03_card_external_accept(card_session, authentication), ==, TC_SCP_INVALID);
  TC_SCP03_session_clear(card_session);
#endif

  munit_assert_memory_equal(sizeof expected_command_mac, expected_command_mac, next_chaining);
  TC_SCP03_session_keys_clear(&keys);
  return MUNIT_OK;
}

TC_TEST(scp03_samsung_first_protected_command)
{
  static const uint8_t expected_ciphertext[16] = {0xd9, 0xed, 0xcb, 0xcb, 0x7f, 0x69, 0xcb, 0x1e,
                                                  0xf0, 0x50, 0x8e, 0x6e, 0xde, 0x93, 0x3a, 0x6d};
  static const uint8_t expected_mac[8] = {0x80, 0x09, 0x1e, 0x7d, 0x99, 0xcb, 0x3e, 0x51};
  static const uint8_t clear_data[2] = {0x4f, 0x00};
  uint8_t session_enc[24], session_mac[24], session_rmac[24];
  uint8_t ciphertext[16], mac[8], chaining[16] = {0}, next_chaining[16];
  size_t written = 0;
  TC_SCP03_session_keys keys;
  TC_SCP_command external = {
      0x84, 0x82, 0x33, 0x00, {samsung_host_192_s8, sizeof samsung_host_192_s8}};
  TC_SCP_command command = {0x84, 0xf2, 0x20, 0x00, {ciphertext, sizeof ciphertext}};

  munit_assert_int(TC_SCP03_session_keys_init(&keys, (TC_buffer){session_enc, sizeof session_enc},
                                              (TC_buffer){session_mac, sizeof session_mac},
                                              (TC_buffer){session_rmac, sizeof session_rmac}),
                   ==, TC_SCP_OK);
  munit_assert_int(
      TC_SCP03_session_keys_derive((TC_bytes){samsung_enc, sizeof session_enc},
                                   (TC_bytes){samsung_mac, sizeof session_mac}, TC_SCP03_S8,
                                   (TC_bytes){samsung_host_s8, sizeof samsung_host_s8},
                                   (TC_bytes){samsung_card_s8, sizeof samsung_card_s8}, &keys),
      ==, TC_SCP_OK);
  munit_assert_int(TC_SCP03_command_mac((TC_bytes){session_mac, sizeof session_mac}, TC_SCP03_S8,
                                        (TC_bytes){chaining, sizeof chaining}, external,
                                        (TC_buffer){mac, sizeof mac},
                                        (TC_buffer){next_chaining, sizeof next_chaining}),
                   ==, TC_SCP_OK);
  written = sizeof ciphertext;
  munit_assert_int(TC_SCP03_command_encrypt((TC_bytes){session_enc, sizeof session_enc}, 1,
                                            (TC_bytes){NULL, 0}, (TC_buffer){NULL, 0}, &written),
                   ==, TC_SCP_OK);
  munit_assert_size(written, ==, 0);
  munit_assert_int(TC_SCP03_command_encrypt((TC_bytes){session_enc, sizeof session_enc}, 1,
                                            (TC_bytes){clear_data, sizeof clear_data},
                                            (TC_buffer){ciphertext, sizeof ciphertext}, &written),
                   ==, TC_SCP_OK);
  munit_assert_size(written, ==, sizeof ciphertext);
  munit_assert_memory_equal(sizeof expected_ciphertext, expected_ciphertext, ciphertext);
  munit_assert_int(TC_SCP03_command_mac((TC_bytes){session_mac, sizeof session_mac}, TC_SCP03_S8,
                                        (TC_bytes){next_chaining, sizeof next_chaining}, command,
                                        (TC_buffer){mac, sizeof mac},
                                        (TC_buffer){chaining, sizeof chaining}),
                   ==, TC_SCP_OK);
  munit_assert_memory_equal(sizeof expected_mac, expected_mac, mac);
  command.cla |= 0x10u;
  munit_assert_int(TC_SCP03_command_mac((TC_bytes){session_mac, sizeof session_mac}, TC_SCP03_S8,
                                        (TC_bytes){next_chaining, sizeof next_chaining}, command,
                                        (TC_buffer){mac, sizeof mac},
                                        (TC_buffer){chaining, sizeof chaining}),
                   ==, TC_SCP_OK);
  munit_assert_int(memcmp(expected_mac, mac, sizeof mac), !=, 0);
  TC_SCP03_session_keys_clear(&keys);
  return MUNIT_OK;
}

TC_TEST(scp03_samsung_first_protected_response)
{
  static const uint8_t clear_command[2] = {0x4f, 0x00};
  static const uint8_t expected_plaintext[] = {
      0x08, 0xa0, 0x00, 0x00, 0x01, 0x51, 0x41, 0x43, 0x4c, 0x01, 0x00, 0x10, 0xa0, 0x00, 0x00,
      0x02, 0x20, 0x20, 0x03, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x01, 0x00,
      0x10, 0xa0, 0x00, 0x00, 0x02, 0x20, 0x20, 0x03, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00,
      0x00, 0x11, 0x01, 0x00, 0x05, 0xa0, 0x00, 0x00, 0x02, 0x48, 0x01, 0x00};
  static const uint8_t expected_rmac[8] = {0xba, 0x5f, 0xb9, 0xd7, 0xda, 0x3b, 0xb3, 0x68};
  static const uint8_t expected_ciphertext[] = {
      0x99, 0x07, 0x7b, 0x16, 0x7d, 0x43, 0xa4, 0xf3, 0x13, 0xb5, 0x9b, 0x63, 0xcc,
      0x23, 0xef, 0xd3, 0xb5, 0x15, 0x8b, 0xde, 0xf8, 0xf2, 0x4d, 0x85, 0xe2, 0x50,
      0x57, 0x0a, 0x4a, 0xab, 0x81, 0x86, 0x9a, 0x92, 0x30, 0x73, 0x50, 0x26, 0x7f,
      0x0f, 0xbc, 0x22, 0x78, 0xfa, 0x3d, 0x34, 0xd2, 0xfd, 0x5d, 0x2b, 0x4e, 0x8c,
      0x03, 0x62, 0xc0, 0x1d, 0x08, 0x2c, 0x76, 0xa1, 0x7b, 0x80, 0xae, 0xa4};
  uint8_t ciphertext[sizeof expected_ciphertext];
  uint8_t session_enc[24], session_mac[24], session_rmac[24];
  uint8_t encrypted_command[16], mac[8], chaining[16] = {0}, external_chain[16];
  size_t written = 0;
  TC_SCP03_session_keys keys;
  TC_SCP_command external = {
      0x84, 0x82, 0x33, 0x00, {samsung_host_192_s8, sizeof samsung_host_192_s8}};
  TC_SCP_command command = {0x84, 0xf2, 0x20, 0x00, {encrypted_command, sizeof encrypted_command}};

  munit_assert_int(TC_SCP03_session_keys_init(&keys, (TC_buffer){session_enc, sizeof session_enc},
                                              (TC_buffer){session_mac, sizeof session_mac},
                                              (TC_buffer){session_rmac, sizeof session_rmac}),
                   ==, TC_SCP_OK);
  munit_assert_int(
      TC_SCP03_session_keys_derive((TC_bytes){samsung_enc, sizeof session_enc},
                                   (TC_bytes){samsung_mac, sizeof session_mac}, TC_SCP03_S8,
                                   (TC_bytes){samsung_host_s8, sizeof samsung_host_s8},
                                   (TC_bytes){samsung_card_s8, sizeof samsung_card_s8}, &keys),
      ==, TC_SCP_OK);
  munit_assert_int(TC_SCP03_command_mac((TC_bytes){session_mac, sizeof session_mac}, TC_SCP03_S8,
                                        (TC_bytes){chaining, sizeof chaining}, external,
                                        (TC_buffer){mac, sizeof mac},
                                        (TC_buffer){external_chain, sizeof external_chain}),
                   ==, TC_SCP_OK);
  munit_assert_int(
      TC_SCP03_command_encrypt((TC_bytes){session_enc, sizeof session_enc}, 1,
                               (TC_bytes){clear_command, sizeof clear_command},
                               (TC_buffer){encrypted_command, sizeof encrypted_command}, &written),
      ==, TC_SCP_OK);
  munit_assert_int(TC_SCP03_command_mac((TC_bytes){session_mac, sizeof session_mac}, TC_SCP03_S8,
                                        (TC_bytes){external_chain, sizeof external_chain}, command,
                                        (TC_buffer){mac, sizeof mac},
                                        (TC_buffer){chaining, sizeof chaining}),
                   ==, TC_SCP_OK);
  munit_assert_int(
      TC_SCP03_response_mac((TC_bytes){session_rmac, sizeof session_rmac}, TC_SCP03_S8,
                            (TC_bytes){chaining, sizeof chaining},
                            (TC_bytes){expected_ciphertext, sizeof expected_ciphertext}, 0x9000,
                            (TC_buffer){mac, sizeof mac}),
      ==, TC_SCP_OK);
  munit_assert_memory_equal(sizeof expected_rmac, expected_rmac, mac);
  static const struct {
    uint16_t word;
    TC_SCP_result result;
  } responses[] = {{0x61ff, TC_SCP_UNSUPPORTED}, {0x6200, TC_SCP_OK}, {0x62ff, TC_SCP_OK},
                   {0x6300, TC_SCP_OK},          {0x63ff, TC_SCP_OK}, {0x6400, TC_SCP_UNSUPPORTED},
                   {0x9001, TC_SCP_UNSUPPORTED}};
  for (size_t i = 0; i < sizeof responses / sizeof responses[0]; ++i) {
    munit_assert_int(TC_SCP03_response_mac((TC_bytes){session_rmac, sizeof session_rmac},
                                           TC_SCP03_S8, (TC_bytes){chaining, sizeof chaining},
                                           (TC_bytes){NULL, 0}, responses[i].word,
                                           (TC_buffer){mac, sizeof mac}),
                     ==, responses[i].result);
  }
  memcpy(ciphertext, expected_ciphertext, sizeof ciphertext);
  munit_assert_int(TC_SCP03_response_decrypt((TC_bytes){session_enc, sizeof session_enc}, 1,
                                             (TC_buffer){ciphertext, sizeof ciphertext}, &written),
                   ==, TC_SCP_OK);
  munit_assert_size(written, ==, sizeof expected_plaintext);
  munit_assert_memory_equal(sizeof expected_plaintext, expected_plaintext, ciphertext);
  const TC_bytes enc_key = {session_enc, sizeof session_enc};
  const TC_buffer response_ciphertext = {ciphertext, sizeof ciphertext};
  munit_assert_int(TC_SCP03_response_encrypt(
                       enc_key, 1, (TC_bytes){expected_plaintext, sizeof expected_plaintext},
                       response_ciphertext, &written),
                   ==, TC_SCP_OK);
  munit_assert_size(written, ==, sizeof expected_ciphertext);
  munit_assert_memory_equal(sizeof expected_ciphertext, expected_ciphertext, ciphertext);
  munit_assert_int(
      TC_SCP03_command_decrypt(enc_key, 1, (TC_buffer){encrypted_command, sizeof encrypted_command},
                               &written),
      ==, TC_SCP_OK);
  munit_assert_size(written, ==, sizeof clear_command);
  munit_assert_memory_equal(written, clear_command, encrypted_command);
  TC_SCP03_session_keys_clear(&keys);
  return MUNIT_OK;
}

#if TC_SCP03_ENABLE_HOST && TC_SCP03_ENABLE_CARD
TC_TEST(scp03_role_session_lifecycle)
{
  uint64_t host_words[32], card_words[32];
  uint8_t card_tag[16], auth_data[16];
  const size_t size = TC_SCP03_session_size(24);
  const TC_buffer host_session = {(uint8_t*)host_words, size};
  const TC_buffer card_session = {(uint8_t*)card_words, size};
  const TC_SCP03_configuration configuration = {0x70, {samsung_enc, 24}, {samsung_mac, 24}};
  const TC_SCP03_challenges challenges = {{samsung_host_s8, sizeof samsung_host_s8},
                                          {samsung_card_s8, sizeof samsung_card_s8}};
  TC_bytes card_cryptogram;
  TC_SCP_command authentication;
  munit_assert_size(size, >, 0);
  munit_assert_size(size, <=, sizeof host_words);
  munit_assert_int(TC_SCP03_card_begin(card_session, &configuration, challenges,
                                       (TC_buffer){card_tag, sizeof card_tag}, &card_cryptogram),
                   ==, TC_SCP_OK);
  card_tag[0] ^= 1;
  munit_assert_int(TC_SCP03_host_begin(host_session, &configuration, challenges, card_cryptogram),
                   ==, TC_SCP_INVALID);
  munit_assert_int(TC_SCP03_host_external_command(host_session, 0x84, 0x03,
                                                  (TC_buffer){auth_data, sizeof auth_data},
                                                  &authentication),
                   ==, TC_SCP_INVALID);
  TC_SCP03_session_clear(host_session);
  card_tag[0] ^= 1;
  munit_assert_int(TC_SCP03_host_begin(host_session, &configuration, challenges, card_cryptogram),
                   ==, TC_SCP_OK);
  munit_assert_int(TC_SCP03_host_external_command(host_session, 0x84, 0x03,
                                                  (TC_buffer){auth_data, sizeof auth_data},
                                                  &authentication),
                   ==, TC_SCP_OK);
  munit_assert_memory_equal(sizeof samsung_host_192_s8, samsung_host_192_s8,
                            authentication.data.data);
  munit_assert_int(TC_SCP03_card_external_accept(card_session, authentication), ==, TC_SCP_OK);
  munit_assert_int(TC_SCP03_host_external_finish(host_session, 0x9000), ==, TC_SCP_OK);
  munit_assert_int(TC_SCP03_session_begin_rmac(host_session, 0x30), ==, TC_SCP_OK);
  munit_assert_int(TC_SCP03_session_begin_rmac(card_session, 0x30), ==, TC_SCP_OK);
  munit_assert_int(TC_SCP03_session_end_rmac(host_session), ==, TC_SCP_OK);
  munit_assert_int(TC_SCP03_session_end_rmac(card_session), ==, TC_SCP_OK);
  munit_assert_int(TC_SCP03_session_end_rmac(host_session), ==, TC_SCP_INVALID);
  munit_assert_int(TC_SCP03_host_external_finish(host_session, 0x9000), ==, TC_SCP_INVALID);
  TC_SCP03_session_clear(host_session);
  TC_SCP03_session_clear(card_session);
  munit_assert_true(tc_test_all_zero(host_session.data, size));
  munit_assert_true(tc_test_all_zero(card_session.data, size));
  return MUNIT_OK;
}

static void scp03_plain_exchange(uint8_t auth_cla, uint8_t cla, uint8_t invalid_cla)
{
  uint64_t words[32], card_words[32];
  const TC_buffer card = {(uint8_t*)card_words, sizeof card_words};
  const TC_buffer session = {(uint8_t*)words, sizeof words};
  const TC_SCP03_configuration configuration = {0x70, {samsung_enc, 24}, {samsung_mac, 24}};
  const TC_SCP03_challenges challenges = {{samsung_host_s8, sizeof samsung_host_s8},
                                          {samsung_card_s8, sizeof samsung_card_s8}};
  TC_bytes card_cryptogram;
  uint8_t tag[8], wire[256], clear[255], data[256] = {0xa5};
  TC_SCP_command encoded, decoded;
  size_t length;
  munit_assert_int(TC_SCP03_card_begin(card, &configuration, challenges,
                                       (TC_buffer){tag, sizeof tag}, &card_cryptogram),
                   ==, TC_SCP_OK);
  munit_assert_memory_equal(sizeof tag, samsung_card_192_s8, tag);
  munit_assert_int(TC_SCP03_host_begin(session, &configuration, challenges, card_cryptogram), ==,
                   TC_SCP_OK);
  munit_assert_int(TC_SCP03_host_external_command(session, auth_cla, TC_SCP_SECURITY_R_MAC,
                                                  (TC_buffer){wire, sizeof wire}, &encoded),
                   ==, TC_SCP_INVALID);
  munit_assert_int(TC_SCP03_host_external_command(session, auth_cla, TC_SCP_SECURITY_NONE,
                                                  (TC_buffer){wire, sizeof wire}, &encoded),
                   ==, TC_SCP_OK);
  munit_assert_uint8(encoded.p1, ==, 0x00);
  munit_assert_int(TC_SCP03_card_external_accept(card, encoded), ==, TC_SCP_OK);
  munit_assert_int(TC_SCP03_host_external_finish(session, 0x9000), ==, TC_SCP_OK);

  TC_SCP_command command = {cla, 0xf2, 0x20, 0, {data, sizeof data}};
  munit_assert_int(TC_SCP03_session_command_protect(
                       session, command, (TC_buffer){wire, sizeof wire}, &encoded, &length),
                   ==, TC_SCP_ARGUMENT);
  --command.data.length;
  munit_assert_int(TC_SCP03_session_command_protect(
                       session, command, (TC_buffer){wire, sizeof wire}, &encoded, &length),
                   ==, TC_SCP_OK);
  munit_assert_size(length, ==, 255);
  munit_assert_uint8(encoded.cla, ==, command.cla);
  munit_assert_memory_equal(length, data, wire);
  munit_assert_int(
      TC_SCP03_session_command_unprotect(card, encoded, (TC_buffer){clear, sizeof clear}, &decoded),
      ==, TC_SCP_OK);
  munit_assert_uint8(decoded.cla, ==, cla);
  munit_assert_size(decoded.data.length, ==, command.data.length);
  munit_assert_memory_equal(decoded.data.length, data, decoded.data.data);
  munit_assert_int(TC_SCP03_session_response_protect(card, (TC_bytes){data, 1}, 0x9000,
                                                     (TC_buffer){wire, sizeof wire}, &length),
                   ==, TC_SCP_OK);
  munit_assert_size(length, ==, 1);
  munit_assert_int(TC_SCP03_session_response_unprotect(session, (TC_bytes){wire, length}, 0x9000,
                                                       (TC_buffer){clear, sizeof clear}, &length),
                   ==, TC_SCP_OK);
  munit_assert_size(length, ==, 1);
  munit_assert_uint8(clear[0], ==, data[0]);

  command.data = (TC_bytes){NULL, 0};
  munit_assert_int(TC_SCP03_session_command_protect(
                       session, command, (TC_buffer){wire, sizeof wire}, &encoded, &length),
                   ==, TC_SCP_OK);
  munit_assert_size(length, ==, 0);
  encoded.cla = invalid_cla;
  munit_assert_int(
      TC_SCP03_session_command_unprotect(card, encoded, (TC_buffer){clear, sizeof clear}, &decoded),
      ==, TC_SCP_INVALID);
  encoded.cla = cla;
  munit_assert_int(
      TC_SCP03_session_command_unprotect(card, encoded, (TC_buffer){clear, sizeof clear}, &decoded),
      ==, TC_SCP_INVALID);
  TC_SCP03_session_clear(session);
  TC_SCP03_session_clear(card);
}

TC_TEST(scp03_unsecured_command_length)
{
  /* First coding rejects indicated GP or ISO messaging and reserved b6.
   * Further coding uses b6 for messaging and preserves all four channel bits. */
  scp03_plain_exchange(0x84, 0x80, 0x84);
  scp03_plain_exchange(0x84, 0x80, 0x88);
  scp03_plain_exchange(0x84, 0x80, 0xa0);
  scp03_plain_exchange(0xef, 0xcf, 0xef);
  return MUNIT_OK;
}

TC_TEST(scp03_session_reuse_clears_storage)
{
  uint64_t words[32], card_words[32];
  uint8_t saved[sizeof words], wire[32], card_tag[8];
  const size_t wide_size = TC_SCP03_session_size(32);
  const size_t narrow_size = TC_SCP03_session_size(16);
  TC_buffer session = {(uint8_t*)words, wide_size};
  const TC_SCP03_configuration wide = {0x70, {samsung_enc, 32}, {samsung_mac, 32}};
  const TC_SCP03_configuration narrow = {0x70, {samsung_enc, 16}, {samsung_mac, 16}};
  const TC_SCP03_challenges challenges = {{samsung_host_s8, sizeof samsung_host_s8},
                                          {samsung_card_s8, sizeof samsung_card_s8}};
  const TC_bytes wide_tag = {samsung_card_256_s8, sizeof samsung_card_256_s8};
  TC_bytes narrow_tag;
  TC_SCP_command command;

  munit_assert_size(wide_size, <=, sizeof words);
  munit_assert_size(narrow_size + 16, <=, wide_size);
  TC_buffer card = {(uint8_t*)card_words, narrow_size};
  munit_assert_int(TC_SCP03_card_begin(card, &narrow, challenges,
                                       (TC_buffer){card_tag, sizeof card_tag}, &narrow_tag),
                   ==, TC_SCP_OK);
  TC_SCP03_session_clear(card);
  munit_assert_int(TC_SCP03_host_begin(session, &wide, challenges, wide_tag), ==, TC_SCP_OK);
  munit_assert_false(tc_test_all_zero(session.data + narrow_size, wide_size - narrow_size));
  memcpy(saved, session.data, wide_size);

  TC_SCP03_configuration aliased = narrow;
  aliased.static_encryption = (TC_bytes){session.data + narrow_size, 16};
  munit_assert_int(TC_SCP03_host_begin(session, &aliased, challenges, narrow_tag), ==,
                   TC_SCP_ARGUMENT);
  munit_assert_memory_equal(wide_size, saved, session.data);

  munit_assert_int(TC_SCP03_host_begin(session, &narrow, challenges, narrow_tag), ==, TC_SCP_OK);
  munit_assert_true(tc_test_all_zero(session.data + narrow_size, wide_size - narrow_size));

  munit_assert_int(
      TC_SCP03_host_external_command(session, 0x84, 0x33, (TC_buffer){wire, sizeof wire}, &command),
      ==, TC_SCP_OK);
  munit_assert_int(TC_SCP03_host_external_finish(session, 0x6a80), ==, TC_SCP_INVALID);
  munit_assert_int(TC_SCP03_host_external_finish(session, 0x9000), ==, TC_SCP_INVALID);
  munit_assert_true(
      tc_test_all_zero(session.data + narrow_size - 3 * 16, wide_size - narrow_size + 3 * 16));
  TC_SCP03_session_clear(session);
  return MUNIT_OK;
}

TC_TEST(scp03_host_card_secure_messaging)
{
  static const uint8_t clear_response[3] = {0x01, 0x02, 0x03};
  uint64_t host_words[32], card_words[32];
  uint8_t saved[sizeof host_words];
  uint8_t wire[80], clear[80], card_tag[16];
  size_t session_size = TC_SCP03_session_size(24), written = 0;
  TC_buffer host = {(uint8_t*)host_words, session_size};
  TC_buffer card = {(uint8_t*)card_words, session_size};
  union {
    TC_SCP_command command;
    size_t count;
    uint8_t bytes[80];
  } overlapping;
  const TC_SCP03_configuration configuration = {0x70, {samsung_enc, 24}, {samsung_mac, 24}};
  const TC_SCP03_challenges challenges = {{samsung_host_s8, sizeof samsung_host_s8},
                                          {samsung_card_s8, sizeof samsung_card_s8}};
  TC_bytes card_cryptogram = {samsung_card_192_s8, sizeof samsung_card_192_s8};
  TC_SCP_command command = {
      0xc7, 0xf2, 0x20, 0x00, {clear_command_data, sizeof clear_command_data}};
  TC_SCP_command protected_command, unprotected_command;

  const size_t alignment = TC_SCP03_session_alignment();
  munit_assert_size(alignment, >, 0);
  munit_assert_size((uintptr_t)host.data % alignment, ==, 0);
  munit_assert_size((uintptr_t)card.data % alignment, ==, 0);
  munit_assert_size(session_size, >, 24);
  munit_assert_size(session_size, <=, sizeof host_words);
  memset(host.data, 0xa5, session_size);
  memcpy(saved, host.data, session_size);
  if (alignment > 1 && session_size < sizeof host_words) {
    const TC_buffer misaligned = {host.data + 1, session_size};
    munit_assert_int(TC_SCP03_host_begin(misaligned, &configuration, challenges, card_cryptogram),
                     ==, TC_SCP_ARGUMENT);
    munit_assert_memory_equal(session_size, saved, host.data);
  }
  TC_SCP03_configuration aliased_configuration = configuration;
  aliased_configuration.static_encryption = (TC_bytes){host.data, 24};
  munit_assert_int(TC_SCP03_host_begin(host, &aliased_configuration, challenges, card_cryptogram),
                   ==, TC_SCP_ARGUMENT);
  munit_assert_memory_equal(session_size, saved, host.data);
  munit_assert_int(TC_SCP03_card_begin(card, &configuration, challenges,
                                       (TC_buffer){card_tag, sizeof card_tag}, &card_cryptogram),
                   ==, TC_SCP_OK);
  munit_assert_int(TC_SCP03_host_begin(host, &configuration, challenges, card_cryptogram), ==,
                   TC_SCP_OK);
  TC_SCP_command authentication;
  munit_assert_int(TC_SCP03_host_external_command(host, 0x84, 0x33, (TC_buffer){wire, sizeof wire},
                                                  &authentication),
                   ==, TC_SCP_OK);
  munit_assert_int(TC_SCP03_card_external_accept(card, authentication), ==, TC_SCP_OK);
  munit_assert_int(TC_SCP03_host_external_finish(host, 0x9000), ==, TC_SCP_OK);
  memcpy(saved, host.data, session_size);
  memcpy(wire, clear_command_data, sizeof clear_command_data);
  TC_SCP_command overlapping_command = command;
  overlapping_command.data = (TC_bytes){wire, sizeof clear_command_data};
  munit_assert_int(TC_SCP03_session_command_protect(host, overlapping_command,
                                                    (TC_buffer){wire, sizeof wire},
                                                    &protected_command, &written),
                   ==, TC_SCP_ARGUMENT);
  munit_assert_int(
      TC_SCP03_session_command_protect(host, command, host, &protected_command, &written), ==,
      TC_SCP_ARGUMENT);
  munit_assert_int(TC_SCP03_session_command_protect(
                       host, command, (TC_buffer){overlapping.bytes, sizeof overlapping.bytes},
                       &overlapping.command, &written),
                   ==, TC_SCP_ARGUMENT);
  munit_assert_size(written, ==, 0);
  munit_assert_memory_equal(session_size, saved, host.data);
  munit_assert_int(TC_SCP03_session_command_protect(host, command, (TC_buffer){wire, 1},
                                                    &protected_command, &written),
                   ==, TC_SCP_LIMIT);
  size_t required = 0;
  munit_assert_int(
      TC_SCP03_message_capacity(host, TC_SCP_COMMAND_PROTECT, 0, command.data.length, &required),
      ==, TC_SCP_OK);
  munit_assert_size(required, ==, sizeof expected_protected_data);
  uint32_t protected_ne = 0;
  munit_assert_int(TC_SCP03_session_response_ne(host, sizeof clear_response, &protected_ne), ==,
                   TC_SCP_OK);
  munit_assert_uint32(protected_ne, >, sizeof clear_response);
  munit_assert_int(TC_SCP03_session_command_protect(host, command, (TC_buffer){wire, sizeof wire},
                                                    &protected_command, &written),
                   ==, TC_SCP_OK);
  munit_assert_size(written, ==, sizeof expected_protected_data);
  munit_assert_uint8(protected_command.cla, ==, 0xe7);
  munit_assert_memory_equal(sizeof expected_protected_data, expected_protected_data, wire);
  memcpy(saved, card.data, session_size);
  munit_assert_int(
      TC_SCP03_session_command_unprotect(card, protected_command, card, &unprotected_command), ==,
      TC_SCP_ARGUMENT);
  munit_assert_int(TC_SCP03_session_command_unprotect(card, protected_command,
                                                      (TC_buffer){wire, sizeof wire},
                                                      &unprotected_command),
                   ==, TC_SCP_ARGUMENT);
  munit_assert_int(TC_SCP03_session_command_unprotect(card, protected_command,
                                                      (TC_buffer){clear, 1}, &unprotected_command),
                   ==, TC_SCP_LIMIT);
  munit_assert_memory_equal(session_size, saved, card.data);
  munit_assert_int(TC_SCP03_session_command_unprotect(card, protected_command,
                                                      (TC_buffer){clear, sizeof clear},
                                                      &unprotected_command),
                   ==, TC_SCP_OK);
  munit_assert_uint8(unprotected_command.cla, ==, 0xc7);
  munit_assert_memory_equal(sizeof clear_command_data, clear_command_data,
                            unprotected_command.data.data);
  memcpy(saved, card.data, session_size);
  memset(wire, 0x5a, sizeof wire);
  munit_assert_int(
      TC_SCP03_session_response_protect(card, (TC_bytes){clear_response, sizeof clear_response},
                                        0x9000, (TC_buffer){wire, 16}, &written),
      ==, TC_SCP_LIMIT);
  munit_assert_int(TC_SCP03_session_response_protect(
                       card, (TC_bytes){clear_response, sizeof clear_response}, 0x9000,
                       (TC_buffer){overlapping.bytes, sizeof overlapping.bytes},
                       &overlapping.count),
                   ==, TC_SCP_ARGUMENT);
  for (size_t i = 0; i < sizeof wire; ++i)
    munit_assert_uint8(wire[i], ==, 0x5a);
  munit_assert_memory_equal(session_size, saved, card.data);
  munit_assert_int(
      TC_SCP03_session_response_protect(card, (TC_bytes){clear_response, sizeof clear_response},
                                        0x9000, (TC_buffer){wire, sizeof wire}, &written),
      ==, TC_SCP_OK);
  memcpy(saved, host.data, session_size);
  size_t unchanged = 71;
  munit_assert_int(TC_SCP03_session_response_unprotect(host, (TC_bytes){wire, written}, 0x9000,
                                                       host, &unchanged),
                   ==, TC_SCP_ARGUMENT);
  munit_assert_int(TC_SCP03_session_response_unprotect(host, (TC_bytes){wire, written}, 0x9000,
                                                       (TC_buffer){clear, 1}, &unchanged),
                   ==, TC_SCP_LIMIT);
  munit_assert_size(unchanged, ==, 71);
  munit_assert_memory_equal(session_size, saved, host.data);
  munit_assert_int(TC_SCP03_session_response_unprotect(host, (TC_bytes){wire, written}, 0x9000,
                                                       (TC_buffer){clear, sizeof clear}, &written),
                   ==, TC_SCP_OK);
  munit_assert_size(written, ==, sizeof clear_response);
  munit_assert_memory_equal(sizeof clear_response, clear_response, clear);
  munit_assert_int(TC_SCP03_session_command_protect(host, command, (TC_buffer){wire, sizeof wire},
                                                    &protected_command, &written),
                   ==, TC_SCP_OK);
  wire[0] ^= 1;
  munit_assert_int(TC_SCP03_session_command_unprotect(card, protected_command,
                                                      (TC_buffer){clear, sizeof clear},
                                                      &unprotected_command),
                   ==, TC_SCP_INVALID);
  munit_assert_int(TC_SCP03_session_command_unprotect(card, protected_command,
                                                      (TC_buffer){clear, sizeof clear},
                                                      &unprotected_command),
                   ==, TC_SCP_INVALID);
  TC_SCP03_session_clear(host);
  TC_SCP03_session_clear(card);
  return MUNIT_OK;
}

static void scp03_reject_first_coding_cla_mutation(uint8_t mutation)
{
  uint64_t host_words[32], card_words[32];
  uint8_t wire[64], clear[32], card_tag[16];
  const size_t session_size = TC_SCP03_session_size(24);
  const TC_buffer host = {(uint8_t*)host_words, session_size};
  const TC_buffer card = {(uint8_t*)card_words, session_size};
  const TC_SCP03_configuration configuration = {0x70, {samsung_enc, 24}, {samsung_mac, 24}};
  const TC_SCP03_challenges challenges = {{samsung_host_s8, sizeof samsung_host_s8},
                                          {samsung_card_s8, sizeof samsung_card_s8}};
  TC_bytes card_cryptogram = {samsung_card_192_s8, sizeof samsung_card_192_s8};
  const uint8_t data[] = {0x4f, 0x00};
  const TC_SCP_command command = {0x83, 0xf2, 0x20, 0x00, {data, sizeof data}};
  TC_SCP_command authentication, protected_command, decoded;
  size_t written = 0;

  munit_assert_int(TC_SCP03_card_begin(card, &configuration, challenges,
                                       (TC_buffer){card_tag, sizeof card_tag}, &card_cryptogram),
                   ==, TC_SCP_OK);
  munit_assert_int(TC_SCP03_host_begin(host, &configuration, challenges, card_cryptogram), ==,
                   TC_SCP_OK);
  munit_assert_int(TC_SCP03_host_external_command(host, 0x84, 0x33, (TC_buffer){wire, sizeof wire},
                                                  &authentication),
                   ==, TC_SCP_OK);
  munit_assert_int(TC_SCP03_card_external_accept(card, authentication), ==, TC_SCP_OK);
  munit_assert_int(TC_SCP03_host_external_finish(host, 0x9000), ==, TC_SCP_OK);
  munit_assert_int(TC_SCP03_session_command_protect(host, command, (TC_buffer){wire, sizeof wire},
                                                    &protected_command, &written),
                   ==, TC_SCP_OK);
  munit_assert_uint8(protected_command.cla, ==, 0x87);

  protected_command.cla ^= mutation;
  munit_assert_int(TC_SCP03_session_command_unprotect(card, protected_command,
                                                      (TC_buffer){clear, sizeof clear}, &decoded),
                   ==, TC_SCP_INVALID);
  munit_assert_int(TC_SCP03_session_command_unprotect(card, protected_command,
                                                      (TC_buffer){clear, sizeof clear}, &decoded),
                   ==, TC_SCP_INVALID);
  TC_SCP03_session_clear(host);
  TC_SCP03_session_clear(card);
}

TC_TEST(scp03_rejects_first_coding_cla_malleability)
{
  /* In first CLA coding, b6 is reserved and b4 selects ISO secure messaging.
   * Neither bit may change under a GlobalPlatform C-MAC. */
  scp03_reject_first_coding_cla_mutation(0x20);
  scp03_reject_first_coding_cla_mutation(0x08);
  return MUNIT_OK;
}

#endif

TC_TEST(scp03_wipes_storage_with_damaged_header)
{
  uint64_t words[32];
  uint8_t zero[sizeof words] = {0};
  const TC_buffer storage = {(uint8_t*)words, sizeof words};

  memset(words, 0xa5, sizeof words);
  TC_SCP03_session_abort(storage);
  munit_assert_memory_equal(sizeof words, words, zero);
  memset(words, 0xa5, sizeof words);
  TC_SCP03_session_clear(storage);
  munit_assert_memory_equal(sizeof words, words, zero);
  return MUNIT_OK;
}

TC_TEST(scp03_implementation_and_pseudo_challenge)
{
  static const uint8_t sequence_counter[3] = {0x00, 0x08, 0x2a};
  static const uint8_t issuer_security_domain_aid[8] = {0xa0, 0x00, 0x00, 0x00,
                                                        0x03, 0x00, 0x00, 0x00};
  /* Independent calculation with OpenSSL 3 CMAC from Amendment D v1.2
   * section 6.2.2.1, using the Samsung AES-192 static encryption key. */
  static const uint8_t expected[8] = {0x4b, 0x36, 0xac, 0xf3, 0xdf, 0x07, 0xd6, 0x7d};
  uint8_t challenge[8];
  munit_assert_int(TC_SCP03_implementation_check(0x70), ==, TC_SCP_OK);
  munit_assert_int(TC_SCP03_implementation_check(0x71), ==, TC_SCP_OK);
  munit_assert_int(TC_SCP03_implementation_check(0x40), ==, TC_SCP_INVALID);
  munit_assert_int(TC_SCP03_implementation_check(0x02), ==, TC_SCP_INVALID);
  const TC_bytes key = {samsung_enc, 24};
  const TC_bytes counter = {sequence_counter, sizeof sequence_counter};
  const TC_bytes aid = {issuer_security_domain_aid, sizeof issuer_security_domain_aid};
  const TC_bytes empty = {NULL, 0};
  const TC_buffer destination = {challenge, sizeof challenge};
  munit_assert_int(
      TC_SCP03_pseudorandom_card_challenge(key, TC_SCP03_S8, counter, aid, destination), ==,
      TC_SCP_OK);
  munit_assert_memory_equal(sizeof expected, expected, challenge);

  const uint8_t reset_counter[3] = {0};
  const struct {
    TC_bytes sequence, application;
    TC_buffer output;
    TC_SCP_result result;
  } cases[] = {
      {empty, aid, destination, TC_SCP_ARGUMENT},
      {counter, empty, destination, TC_SCP_ARGUMENT},
      {counter, aid, {NULL, 1}, TC_SCP_ARGUMENT},
      {counter, aid, {NULL, 0}, TC_SCP_LIMIT},
      {counter, aid, {challenge, sizeof challenge - 1}, TC_SCP_LIMIT},
      {{reset_counter, sizeof reset_counter}, aid, destination, TC_SCP_INVALID},
  };
  for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
    munit_assert_int(TC_SCP03_pseudorandom_card_challenge(key, TC_SCP03_S8, cases[i].sequence,
                                                          cases[i].application, cases[i].output),
                     ==, cases[i].result);
    munit_assert_memory_equal(sizeof expected, expected, challenge);
  }
  return MUNIT_OK;
}
#endif

int main(int argc, char* argv[])
{
  static MunitTest tests[] = {
#if TC_SCP_ENABLE_02
      {"/scp02_known_answer", scp02_known_answer, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/scp02_rejects_bad_cryptogram", scp02_rejects_bad_cryptogram, NULL, NULL,
       MUNIT_TEST_OPTION_NONE, NULL},
#endif
#if TC_SCP_ENABLE_03
      {"/scp03_s8_aes128_known_answer", scp03_s8_aes128_known_answer, NULL, NULL,
       MUNIT_TEST_OPTION_NONE, NULL},
      {"/scp03_samsung_width_and_mode_matrix", scp03_samsung_width_and_mode_matrix, NULL, NULL,
       MUNIT_TEST_OPTION_NONE, NULL},
      {"/scp03_samsung_external_authenticate_mac", scp03_samsung_external_authenticate_mac, NULL,
       NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/scp03_samsung_first_protected_command", scp03_samsung_first_protected_command, NULL, NULL,
       MUNIT_TEST_OPTION_NONE, NULL},
      {"/scp03_samsung_first_protected_response", scp03_samsung_first_protected_response, NULL,
       NULL, MUNIT_TEST_OPTION_NONE, NULL},
#if TC_SCP03_ENABLE_HOST && TC_SCP03_ENABLE_CARD
      {"/scp03_role_session_lifecycle", scp03_role_session_lifecycle, NULL, NULL,
       MUNIT_TEST_OPTION_NONE, NULL},
      {"/scp03_unsecured_command_length", scp03_unsecured_command_length, NULL, NULL,
       MUNIT_TEST_OPTION_NONE, NULL},
      {"/scp03_session_reuse_clears_storage", scp03_session_reuse_clears_storage, NULL, NULL,
       MUNIT_TEST_OPTION_NONE, NULL},
      {"/scp03_host_card_secure_messaging", scp03_host_card_secure_messaging, NULL, NULL,
       MUNIT_TEST_OPTION_NONE, NULL},
      {"/scp03_rejects_first_coding_cla_malleability", scp03_rejects_first_coding_cla_malleability,
       NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
      {"/scp03_wipes_storage_with_damaged_header", scp03_wipes_storage_with_damaged_header, NULL,
       NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/scp03_implementation_and_pseudo_challenge", scp03_implementation_and_pseudo_challenge,
       NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
      {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  static const MunitSuite suite = {"/scp", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
