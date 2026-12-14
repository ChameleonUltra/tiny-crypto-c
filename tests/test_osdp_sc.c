/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/osdp_sc.h>
#include <tiny_crypto/aes.h>
#include "test_util.h"
#include "cavp.h"
#include <string.h>

static const uint8_t scbk[] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                               0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
static const uint8_t acu_random[] = {0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7};
static const uint8_t pd_random[] = {0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7};

/* The installation handshake matches OSDP v2.1.5 Appendix F. The provisioned
 * handshake and protected frames use independent AES-128 ECB and CRC-16 reference primitives. */
static const struct {
  TC_OSDP_SC_key key;
  uint8_t use_crc;
  const char* handshake[4];
  const char* protected_frames[10];
} vectors[] = {
    {{TC_OSDP_SC_INSTALLATION, {NULL, 0}},
     1,
     {"530013000d03110076b0b1b2b3b4b5b6b73177",
      "53802b000d0312007600068e0000000000a0a1a2a3a4a5a6a7fde5d2f428ec16312471ea3c02bd7796f81e",
      "53001b000e0313007726d3356e07762d262801fc8e6665a89140b4",
      "53801b000e03140178b2a30057eb98ba2229ec1f875662b5246eeb"},
     {"53000e000f02156069bdc654e136", "53800e000f021640f9baff9d78cd",
      "53001e000d02178041ac490dd74f6f4a50cc614ac56cde7dda472956cae0",
      "53801e000d021890dc3d7a314213277e2de75ca35b62af1358cdb1aa155c",
      "53001e000e0217802ab9b8381c8930fac5c45aad13880e8b92c08fe99d3c",
      "53801e000e0218907b7e19b15307231ed0e8fcc8c9870d236683458638c3",
      "53002e000f0217805b8c93a0a19706e7f33c3ae9c77ac6ce8c0d39c45f8e3661b3bc20d454a985ed0d460703a22"
      "a",
      "53802e000f0218904d0798c958fadb041093b0404d9dcb2ea3fd3bf72204563c1445ff7f0be4df2d4cf5af43864"
      "7",
      "53002e000d021780e24ff1ad7dc4ee1354d4700c522f0bb13158d787a8fee80a3a01a4f4eab308090d3d80259ae"
      "3",
      "53802e000d021890ee6b82fe6948bec2f760d39108b1e02f0f7f94072777675b0fbed10e577ad1de12e63e3a86c"
      "4"}},
    {{TC_OSDP_SC_PROVISIONED, {scbk, sizeof scbk}},
     0,
     {"530012000903110176b0b1b2b3b4b5b6b76b",
      "53802a00090312017600068e0000000000a0a1a2a3a4a5a6a79ddab07ea7b1b2a929ffbd44404ff3cdee",
      "53001a000a0313017734fbcf6a8d6472db20442e4fb16677d80e",
      "53801a000a0314017883974dafc2458cf62b37436404c2f51402"},
     {"53000d000b0215603b2688fa3b", "53800d000b0216405716d81365",
      "53001d0009021780a7713e11c5993bc5b74220c49e4e481a6418952ac3",
      "53801d00090218903c561ab89018043d2c4d8904fd2e721910d10f0c58",
      "53001d000a0217803311baf67c3fa71ae0ba3d6228b3cf6dc220e92d35",
      "53801d000a021890ab1477eb2e32cc2742bf68c3ad3ff3c10fc00756f0",
      "53002d000b021780a73d78ce200f904beb1afc271da9c279775ebd02537d668686b7b47f8569f95dd9fef03b79",
      "53802d000b021890076ac05e4f9daf88d4669d8c1e3f6b894e3111aa3d9adbc3f885dc89434c850a5a8e4cf30f",
      "53002d0009021780650b14722be12e1e0f55d03b9bb25b36e01d2831c07a6b6f67e9a972e4bd5b00780f9afc55",
      "53802d0009021890ac4d64b7040c9d617f1df9674aa340c818c5b090a459a4a860712664665015806191996c3"
      "7"}},
};

/* Decode recorded frames only to locate independently generated fields. */
static size_t decode_fixture(const char* hex, uint8_t wire[64])
{
  munit_assert_not_null(hex);
  const size_t length = tc_test_hex(hex, wire, 64);
  munit_assert_size(strlen(hex), ==, 2 * length);
  munit_assert_size(length, >=, 4);
  munit_assert_size(length, ==, (size_t)wire[2] + 256u * wire[3]);
  return length;
}

static void assert_cleared(const TC_OSDP_SC_session* session)
{
  const TC_OSDP_SC_session empty = {0};
  munit_assert_memory_equal(sizeof empty, session, &empty);
}

static void start(TC_OSDP_SC_session* acu, TC_OSDP_SC_session* pd, size_t fixture)
{
  munit_assert_size(fixture, <, sizeof vectors / sizeof vectors[0]);
  const TC_OSDP_SC_key* key = &vectors[fixture].key;
  const size_t trailer = 1u + vectors[fixture].use_crc;
  const TC_bytes a = {acu_random, sizeof acu_random}, b = {pd_random, sizeof pd_random};
  uint8_t pd_proof[16], acu_proof[16], rmac[16], wire[64];
  munit_assert_int(TC_OSDP_SC_acu_start(acu, key, a), ==, TC_OSDP_SC_OK);
  munit_assert_int(TC_OSDP_SC_pd_start(pd, key, a, b, (TC_buffer){pd_proof, 15}), ==,
                   TC_OSDP_SC_LIMIT);
  munit_assert_int(TC_OSDP_SC_pd_start(pd, key, a, b, (TC_buffer){pd_proof, sizeof pd_proof}), ==,
                   TC_OSDP_SC_OK);
  munit_assert_size(decode_fixture(vectors[fixture].handshake[0], wire), ==, 17 + trailer);
  munit_assert_memory_equal(a.length, a.data, wire + 9);
  munit_assert_size(decode_fixture(vectors[fixture].handshake[1], wire), ==, 41 + trailer);
  munit_assert_memory_equal(b.length, b.data, wire + 17);
  munit_assert_memory_equal(sizeof pd_proof, pd_proof, wire + 25);
  munit_assert_int(TC_OSDP_SC_acu_verify(acu, b, (TC_bytes){pd_proof, sizeof pd_proof},
                                         (TC_buffer){acu_proof, sizeof acu_proof}),
                   ==, TC_OSDP_SC_OK);
  munit_assert_size(decode_fixture(vectors[fixture].handshake[2], wire), ==, 25 + trailer);
  munit_assert_memory_equal(sizeof acu_proof, acu_proof, wire + 9);
  munit_assert_int(TC_OSDP_SC_pd_complete(pd, (TC_bytes){acu_proof, sizeof acu_proof},
                                          (TC_buffer){rmac, sizeof rmac}),
                   ==, TC_OSDP_SC_OK);
  munit_assert_size(decode_fixture(vectors[fixture].handshake[3], wire), ==, 25 + trailer);
  munit_assert_memory_equal(sizeof rmac, rmac, wire + 9);
  munit_assert_int(TC_OSDP_SC_acu_complete(acu, (TC_bytes){rmac, sizeof rmac}), ==, TC_OSDP_SC_OK);
  const int installation = key->source == TC_OSDP_SC_INSTALLATION;
  munit_assert_int(TC_OSDP_SC_uses_installation_key(acu), ==, installation);
  munit_assert_int(TC_OSDP_SC_uses_installation_key(pd), ==, installation);
}

TC_TEST(known_answers)
{
  static const size_t sizes[] = {0, 1, 15, 16, 17};
  size_t checked = 0;
  munit_assert_size(sizeof vectors / sizeof vectors[0], ==, 2);
  munit_assert_int(vectors[0].key.source, ==, TC_OSDP_SC_INSTALLATION);
  munit_assert_int(vectors[1].key.source, ==, TC_OSDP_SC_PROVISIONED);
  const size_t frames = sizeof vectors[0].protected_frames / sizeof vectors[0].protected_frames[0];
  munit_assert_size(frames, ==, 2 * (sizeof sizes / sizeof sizes[0]));
  for (size_t fixture = 0; fixture < sizeof vectors / sizeof vectors[0]; ++fixture) {
    TC_OSDP_SC_session acu = {0}, pd = {0};
    start(&acu, &pd, fixture);
    for (size_t i = 0; i < frames; ++i) {
      uint8_t wire[64], data[17], ciphertext[32], output[32], tag[4];
      const int reply = i % 2 != 0;
      TC_OSDP_SC_session* sender = reply ? &pd : &acu;
      TC_OSDP_SC_session* receiver = reply ? &acu : &pd;
      const size_t length = sizes[i / 2];
      for (size_t j = 0; j < length; ++j)
        data[j] = (uint8_t)((reply ? 0xa0 : 0x10) + j);
      const size_t wire_size = decode_fixture(vectors[fixture].protected_frames[i], wire);
      const size_t trailer = 1u + vectors[fixture].use_crc;
      const TC_bytes prefix = {wire, 8};
      size_t encrypted = 0, written = SIZE_MAX;
      munit_assert_int(TC_OSDP_SC_ciphertext_size(length, &encrypted), ==, TC_OSDP_SC_OK);
      munit_assert_size(wire_size, ==, prefix.length + encrypted + sizeof tag + trailer);
      munit_assert_int(TC_OSDP_SC_seal(sender, prefix, (TC_bytes){data, length},
                                       (TC_buffer){ciphertext, sizeof ciphertext},
                                       (TC_buffer){tag, sizeof tag}),
                       ==, TC_OSDP_SC_OK);
      munit_assert_memory_equal(encrypted, ciphertext, wire + prefix.length);
      munit_assert_memory_equal(sizeof tag, tag, wire + prefix.length + encrypted);
      munit_assert_int(TC_OSDP_SC_open(receiver, prefix, (TC_bytes){ciphertext, encrypted},
                                       (TC_bytes){tag, sizeof tag},
                                       (TC_buffer){output, sizeof output}, &written),
                       ==, TC_OSDP_SC_OK);
      munit_assert_size(written, ==, length);
      munit_assert_memory_equal(length, output, data);
      ++checked;
    }
    TC_OSDP_SC_clear(&acu);
    TC_OSDP_SC_clear(&pd);
    assert_cleared(&acu);
    assert_cleared(&pd);
  }
  munit_assert_size(checked, ==, 20);
  return MUNIT_OK;
}

TC_TEST(rejects_bad_handshake)
{
  static const uint8_t zero[16] = {0};
  static const uint8_t default_key[] = "0123456789:;<=>?";
  const TC_bytes forbidden[] = {{zero, sizeof zero}, {default_key, sizeof default_key - 1}};
  const TC_bytes random = {acu_random, sizeof acu_random};
  TC_OSDP_SC_session session = {0};
  for (size_t i = 0; i < sizeof forbidden / sizeof forbidden[0]; ++i) {
    const TC_OSDP_SC_key invalid = {TC_OSDP_SC_PROVISIONED, forbidden[i]};
    munit_assert_int(TC_OSDP_SC_acu_start(&session, &invalid, random), ==, TC_OSDP_SC_ARGUMENT);
    assert_cleared(&session);
  }
  munit_assert_int(TC_OSDP_SC_acu_start(&session, &vectors[0].key, random), ==, TC_OSDP_SC_OK);
  uint8_t proof[16];
  memset(proof, 0xa5, sizeof proof);
  munit_assert_int(TC_OSDP_SC_acu_verify(&session, (TC_bytes){pd_random, sizeof pd_random},
                                         (TC_bytes){zero, sizeof zero},
                                         (TC_buffer){proof, sizeof proof}),
                   ==, TC_OSDP_SC_AUTH);
  for (size_t i = 0; i < sizeof proof; ++i)
    munit_assert_uint8(proof[i], ==, 0xa5);
  assert_cleared(&session);
  return MUNIT_OK;
}

TC_TEST(rejects_invalid_and_aliased_buffers_without_advancing)
{
  TC_OSDP_SC_session acu = {0}, pd = {0};
  const TC_bytes random = {acu_random, sizeof acu_random};
  const TC_OSDP_SC_key* key = &vectors[1].key;
  munit_assert_int(TC_OSDP_SC_acu_start(NULL, key, random), ==, TC_OSDP_SC_ARGUMENT);
  munit_assert_int(TC_OSDP_SC_acu_start(&acu, NULL, random), ==, TC_OSDP_SC_ARGUMENT);
  munit_assert_int(TC_OSDP_SC_acu_start(&acu, key, (TC_bytes){NULL, 8}), ==, TC_OSDP_SC_ARGUMENT);
  assert_cleared(&acu);
  start(&acu, &pd, 1);

  const TC_OSDP_SC_session before_send = acu, before_receive = pd;
  uint8_t ciphertext[16] = {0xa5}, clear[16], tag[4];
  const TC_bytes prefix = {(const uint8_t*)"prefix", 6}, data = {ciphertext, 1};
  const TC_buffer encrypted = {ciphertext, sizeof ciphertext}, tag_output = {tag, sizeof tag};
  munit_assert_int(TC_OSDP_SC_seal(&acu, prefix, data, encrypted, tag_output), ==,
                   TC_OSDP_SC_ARGUMENT);
  munit_assert_int(TC_OSDP_SC_seal(&acu, prefix, (TC_bytes){NULL, 1}, encrypted, tag_output), ==,
                   TC_OSDP_SC_ARGUMENT);
  munit_assert_memory_equal(sizeof acu, &acu, &before_send);
  munit_assert_uint8(ciphertext[0], ==, 0xa5);
  munit_assert_int(
      TC_OSDP_SC_seal(&acu, prefix, (TC_bytes){(const uint8_t*)"a", 1}, encrypted, tag_output), ==,
      TC_OSDP_SC_OK);

  const TC_bytes cipher = {ciphertext, sizeof ciphertext}, mac = {tag, sizeof tag};
  size_t written = SIZE_MAX;
  munit_assert_int(TC_OSDP_SC_open(&pd, prefix, cipher, mac, encrypted, &written), ==,
                   TC_OSDP_SC_ARGUMENT);
  munit_assert_int(
      TC_OSDP_SC_open(&pd, prefix, cipher, mac, (TC_buffer){clear, sizeof clear}, NULL), ==,
      TC_OSDP_SC_ARGUMENT);
  munit_assert_int(TC_OSDP_SC_open(&pd, prefix, (TC_bytes){ciphertext, sizeof ciphertext - 1}, mac,
                                   (TC_buffer){clear, sizeof clear}, &written),
                   ==, TC_OSDP_SC_ARGUMENT);
  munit_assert_memory_equal(sizeof pd, &pd, &before_receive);
  munit_assert_size(written, ==, SIZE_MAX);
  munit_assert_int(
      TC_OSDP_SC_open(&pd, prefix, cipher, mac, (TC_buffer){clear, sizeof clear}, &written), ==,
      TC_OSDP_SC_OK);
  munit_assert_size(written, ==, 1);
  munit_assert_uint8(clear[0], ==, 'a');
  TC_OSDP_SC_clear(&pd);
  TC_OSDP_SC_clear(&acu);
  return MUNIT_OK;
}

TC_TEST(rejects_bad_tag_and_preserves_output)
{
  TC_OSDP_SC_session acu = {0}, pd = {0};
  start(&acu, &pd, 0);
  uint8_t ciphertext[16], clear[16], tag[4];
  const TC_bytes prefix = {(const uint8_t*)"prefix", 6}, data = {(const uint8_t*)"a", 1};
  const TC_buffer encrypted = {ciphertext, sizeof ciphertext}, tag_output = {tag, sizeof tag};
  munit_assert_int(TC_OSDP_SC_seal(&acu, prefix, data, (TC_buffer){ciphertext, 15}, tag_output), ==,
                   TC_OSDP_SC_LIMIT);
  munit_assert_int(TC_OSDP_SC_seal(&acu, prefix, data, encrypted, tag_output), ==, TC_OSDP_SC_OK);
  size_t written = SIZE_MAX;
  const TC_bytes cipher = {ciphertext, sizeof ciphertext}, mac = {tag, sizeof tag};
  memset(clear, 0xa5, sizeof clear);
  munit_assert_int(TC_OSDP_SC_open(&pd, prefix, cipher, mac, (TC_buffer){clear, 15}, &written), ==,
                   TC_OSDP_SC_LIMIT);
  tag[0] ^= 1;
  munit_assert_int(
      TC_OSDP_SC_open(&pd, prefix, cipher, mac, (TC_buffer){clear, sizeof clear}, &written), ==,
      TC_OSDP_SC_AUTH);
  munit_assert_size(written, ==, SIZE_MAX);
  for (size_t i = 0; i < sizeof clear; ++i)
    munit_assert_uint8(clear[i], ==, 0xa5);
  assert_cleared(&pd);
  TC_OSDP_SC_clear(&acu);
  return MUNIT_OK;
}

TC_TEST(rejects_replayed_command_before_and_after_reply)
{
  TC_OSDP_SC_session acu = {0}, pd = {0};
  start(&acu, &pd, 1);
  const TC_bytes command = {(const uint8_t*)"command", 7};
  const TC_bytes reply = {(const uint8_t*)"reply", 5};
  const TC_bytes empty = {NULL, 0};
  const TC_buffer no_output = {NULL, 0};
  uint8_t command_tag[4], reply_tag[4];
  size_t written;

  munit_assert_int(TC_OSDP_SC_seal(&acu, command, empty, no_output,
                                   (TC_buffer){command_tag, sizeof command_tag}),
                   ==, TC_OSDP_SC_OK);
  const TC_bytes recorded = {command_tag, sizeof command_tag};
  munit_assert_int(TC_OSDP_SC_open(&pd, command, empty, recorded, no_output, &written), ==,
                   TC_OSDP_SC_OK);
  munit_assert_size(written, ==, 0);

  written = SIZE_MAX;
  munit_assert_int(TC_OSDP_SC_open(&pd, command, empty, recorded, no_output, &written), ==,
                   TC_OSDP_SC_STATE);
  munit_assert_size(written, ==, SIZE_MAX);
  munit_assert_int(
      TC_OSDP_SC_seal(&pd, reply, empty, no_output, (TC_buffer){reply_tag, sizeof reply_tag}), ==,
      TC_OSDP_SC_OK);
  munit_assert_int(TC_OSDP_SC_open(&acu, reply, empty, (TC_bytes){reply_tag, sizeof reply_tag},
                                   no_output, &written),
                   ==, TC_OSDP_SC_OK);

  written = SIZE_MAX;
  munit_assert_int(TC_OSDP_SC_open(&pd, command, empty, recorded, no_output, &written), ==,
                   TC_OSDP_SC_AUTH);
  munit_assert_size(written, ==, SIZE_MAX);
  assert_cleared(&pd);
  TC_OSDP_SC_clear(&acu);
  return MUNIT_OK;
}

TC_TEST(wipes_authenticated_ciphertext_with_invalid_padding)
{
  /* Both test transcripts have independently computed tags. */
  static const char* const invalid[] = {
      "53001d000b0217807d0de6a36bd75b93dd6bc03b70fe8acbe5a4833f58",
      "53001d000b021760435d79fa526e078033032c989472998a7003dd8bb4",
  };
  size_t checked = 0;
  for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; ++i) {
    TC_OSDP_SC_session acu = {0}, pd = {0};
    start(&acu, &pd, 1);
    uint8_t wire[64], output[16];
    const uint8_t zero[sizeof output] = {0};
    munit_assert_size(decode_fixture(invalid[i], wire), ==, 29);
    memset(output, 0xa5, sizeof output);
    size_t written = SIZE_MAX;
    munit_assert_int(TC_OSDP_SC_open(&pd, (TC_bytes){wire, 8}, (TC_bytes){wire + 8, 16},
                                     (TC_bytes){wire + 24, 4}, (TC_buffer){output, sizeof output},
                                     &written),
                     ==, TC_OSDP_SC_AUTH);
    munit_assert_size(written, ==, SIZE_MAX);
    munit_assert_memory_equal(sizeof zero, output, zero);
    assert_cleared(&pd);
    TC_OSDP_SC_clear(&acu);
    ++checked;
  }
  munit_assert_size(checked, ==, 2);
  return MUNIT_OK;
}

int main(int argc, char* argv[])
{
#if TC_AES_SBOX_RUNTIME_TABLES
  TC_AES_init_sbox();
#endif
  static MunitTest tests[] = {
      {"/known_answers", known_answers, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/rejects_bad_handshake", rejects_bad_handshake, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/rejects_invalid_and_aliased_buffers_without_advancing",
       rejects_invalid_and_aliased_buffers_without_advancing, NULL, NULL, MUNIT_TEST_OPTION_NONE,
       NULL},
      {"/rejects_bad_tag_and_preserves_output", rejects_bad_tag_and_preserves_output, NULL, NULL,
       MUNIT_TEST_OPTION_NONE, NULL},
      {"/rejects_replayed_command_before_and_after_reply",
       rejects_replayed_command_before_and_after_reply, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/wipes_authenticated_ciphertext_with_invalid_padding",
       wipes_authenticated_ciphertext_with_invalid_padding, NULL, NULL, MUNIT_TEST_OPTION_NONE,
       NULL},
      {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  static const MunitSuite suite = {"/osdp_sc", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
