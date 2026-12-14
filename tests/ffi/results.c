/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "internal_ffi.h"
#include <tiny_crypto/an10922.h>
#include <tiny_crypto/osdp_sc.h>
#include "test_util.h"
#include "identity_fixture.h"
#include <string.h>

TC_TEST(cipher_state)
{
  uint8_t key[16] = {0}, counter[16], buf[17] = {0}, raw[512] = {0};
  memset(counter, 0xff, sizeof counter);
  size_t size = TC_FFI_cipher_workspace_size(TC_FFI_AES_CTR, TC_FFI_ENCRYPT, sizeof key);
  munit_assert_size(size, >, 0);
  munit_assert_size(size, <, sizeof raw);
  TC_FFI_workspace state = {raw + 1, size - 1};
  munit_assert_int(TC_FFI_cipher_init(TC_FFI_AES_CTR, TC_FFI_ENCRYPT, key, 16, &state), ==,
                   TC_FFI_LIMIT);
  state.capacity = size;
  munit_assert_int(TC_FFI_cipher_init(TC_FFI_AES_CTR, TC_FFI_ENCRYPT, raw + 1, 16, &state), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_cipher_init(TC_FFI_AES_CTR, TC_FFI_ENCRYPT, key, 16, &state), ==,
                   TC_FFI_OK);
  munit_assert_int(TC_FFI_cipher_update(&state, buf, 1), !=, TC_FFI_OK);
  munit_assert_int(TC_FFI_cipher_set_iv(&state, counter, 16), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_cipher_update(&state, (uint8_t*)&state, 1), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_cipher_update(&state, raw + 2, 1), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_hash_update(&state, buf, 1), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_cipher_update_bits(&state, buf, 1, 7), ==, TC_FFI_ARGUMENT);
  /* An unsupported key length leaves the active stream intact. */
  munit_assert_int(TC_FFI_cipher_init(TC_FFI_AES_CTR, TC_FFI_ENCRYPT, key, 15, &state), ==,
                   TC_FFI_UNSUPPORTED);
  munit_assert_int(TC_FFI_cipher_update(&state, buf, 17), !=, TC_FFI_OK);
  for (size_t i = 0; i < sizeof buf; ++i)
    munit_assert_uint8(buf[i], ==, 0);
  munit_assert_int(TC_FFI_cipher_update(&state, buf, 1), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_cipher_update(&state, buf + 1, 15), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_cipher_update(&state, buf, 1), !=, TC_FFI_OK);
  counter[0] = 0;
  munit_assert_int(TC_FFI_cipher_set_iv(&state, counter, 16), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_cipher_update(&state, buf, 1), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_cipher_init(TC_FFI_AES_CTR, TC_FFI_ENCRYPT, key, 16, &state), ==,
                   TC_FFI_OK);
  munit_assert_int(TC_FFI_cipher_update(&state, buf, 1), ==, TC_FFI_ERROR);
  munit_assert_int(TC_FFI_cipher_clear(&state), ==, TC_FFI_OK);
  for (size_t i = 0; i < sizeof raw; ++i)
    munit_assert_uint8(raw[i], ==, 0);
  munit_assert_int(TC_FFI_cipher_update(&state, buf, 1), ==, TC_FFI_ARGUMENT);
  return MUNIT_OK;
}

TC_TEST(stream_selection)
{
  static const uint8_t abc[] = {'a', 'b', 'c'};
  static const uint8_t expected[] = {0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
                                     0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
                                     0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
                                     0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
  uint8_t storage[256], digest[32];
  memset(storage, 0x55, sizeof storage);
  TC_FFI_workspace state = {storage + 1, sizeof storage - 2};
  munit_assert_size(TC_FFI_digest_size(TC_FFI_SHA256), ==, 0);
  munit_assert_int(TC_FFI_digest(TC_FFI_SHA256, abc, sizeof abc, digest, sizeof digest), ==,
                   TC_FFI_UNSUPPORTED);
  munit_assert_size(TC_FFI_hash_size(TC_FFI_SHA256), ==, sizeof digest);
  munit_assert_size(TC_FFI_digest_size(TC_FFI_SHA384), ==, 48);
  munit_assert_size(TC_FFI_hash_size(TC_FFI_SHA384), ==, 0);
  munit_assert_size(TC_FFI_hash_workspace_size(TC_FFI_SHA384), ==, 0);
  munit_assert_int(TC_FFI_hash_init(TC_FFI_SHA384, &state), ==, TC_FFI_UNSUPPORTED);
  munit_assert_int(TC_FFI_hash_init(TC_FFI_SHA256, &state), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_hash_update(&state, abc, 1), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_hash_update(&state, NULL, 0), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_hash_update(&state, abc + 1, 2), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_hash_final(&state, digest, 31), ==, TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_hash_final(&state, digest, 32), ==, TC_FFI_OK);
  munit_assert_memory_equal(sizeof digest, digest, expected);
  for (size_t i = 0; i < sizeof storage; i++)
    munit_assert_uint8(storage[i], ==, i == 0 || i == sizeof storage - 1 ? 0x55 : 0);
  munit_assert_int(TC_FFI_hash_update(&state, NULL, 0), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_hash_clear(&state), ==, TC_FFI_OK);
  return MUNIT_OK;
}

TC_TEST(mac_stream_selection)
{
  /* RFC 4231 section 4.2, case 1. The hash and HMAC share a numeric ID. */
  const uint8_t expected[] = {0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf,
                              0xce, 0xaf, 0x0b, 0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83,
                              0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7};
  uint8_t key[20], tag[32], storage[256];
  memset(key, 0x0b, sizeof key);
  TC_FFI_workspace state = {storage + 1, sizeof storage - 1};
  munit_assert_size(TC_FFI_mac_generate_size(TC_FFI_HMAC_SHA256), ==, 0);
  munit_assert_size(TC_FFI_mac_stream_size(TC_FFI_HMAC_SHA256), ==, 32);
  munit_assert_size(TC_FFI_mac_minimum_size(0, TC_FFI_MAC_DEFAULT), ==, 0);
  munit_assert_size(TC_FFI_mac_minimum_size(TC_FFI_HMAC_SHA384, UINT32_MAX), ==, 0);
  munit_assert_size(TC_FFI_mac_minimum_size(TC_FFI_HMAC_SHA384, TC_FFI_MAC_DEFAULT), ==, 24);
  munit_assert_size(TC_FFI_mac_minimum_size(TC_FFI_HMAC_SHA384, TC_FFI_MAC_SHORT), ==, 4);
  munit_assert_size(TC_FFI_mac_generate_size(TC_FFI_HMAC_SHA384), ==, 48);
  munit_assert_size(TC_FFI_mac_stream_size(TC_FFI_HMAC_SHA384), ==, 0);
  munit_assert_int(TC_FFI_mac_stream_init(TC_FFI_HMAC_SHA384, key, sizeof key, &state), ==,
                   TC_FFI_UNSUPPORTED);
  munit_assert_int(TC_FFI_mac_stream_init(TC_FFI_HMAC_SHA256, key, sizeof key, &state), ==,
                   TC_FFI_OK);
  munit_assert_int(TC_FFI_hash_final(&state, tag, sizeof tag), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_mac_stream_update(&state, (const uint8_t*)"Hi There", 8), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_mac_stream_final(&state, tag, sizeof tag), ==, TC_FFI_OK);
  munit_assert_memory_equal(sizeof tag, tag, expected);
  for (size_t i = 1; i < sizeof storage; ++i)
    munit_assert_uint8(storage[i], ==, 0);
  return MUNIT_OK;
}

TC_TEST(custom_mac_selection)
{
  uint8_t storage[512], tag[32];
  const uint8_t key[] = "01234567abcdefgh";
  TC_FFI_workspace state = {storage, sizeof storage};
  munit_assert_size(TC_FFI_kmac256_minimum_size(UINT32_MAX), ==, 0);
  munit_assert_size(TC_FFI_kmac256_minimum_size(TC_FFI_MAC_DEFAULT), ==, 8);
  munit_assert_size(TC_FFI_kmac256_minimum_size(TC_FFI_MAC_SHORT), ==, 4);
  munit_assert_false(TC_FFI_kmac256_available(TC_FFI_MAC_GENERATE));
  munit_assert_true(TC_FFI_kmac256_available(TC_FFI_MAC_STREAM));
  munit_assert_true(TC_FFI_kmac256_available(TC_FFI_MAC_VERIFY));
  munit_assert_int(TC_FFI_kmac256_generate(0, key, 16, NULL, 0, NULL, 0, tag, 32), ==,
                   TC_FFI_UNSUPPORTED);
  munit_assert_int(TC_FFI_kmac256_init(key, 16, NULL, 0, &state), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_kmac256_final(&state, 0, tag, 7), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_kmac256_final(&state, 0, tag, 32), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_kmac256_verify(0, key, 16, NULL, 0, NULL, 0, tag, 32), ==, TC_FFI_OK);
  /* Limit two-key retail MAC streaming to method 2. */
  const uint32_t alg = TC_FFI_ISO9797_ALG3;
  munit_assert_true(TC_FFI_iso9797_available(TC_FFI_MAC_VERIFY, alg, 1, 16));
  munit_assert_false(TC_FFI_iso9797_available(TC_FFI_MAC_STREAM, alg, 1, 16));
  munit_assert_false(TC_FFI_iso9797_available(TC_FFI_MAC_STREAM, alg, 2, 24));
  munit_assert_false(TC_FFI_iso9797_available(TC_FFI_MAC_STREAM, alg, UINT32_MAX, 16));
  munit_assert_false(TC_FFI_iso9797_available(TC_FFI_MAC_STREAM, 0x10003, 2, 16));
  munit_assert_int(TC_FFI_iso9797_init(alg, 1, key, 16, &state), ==, TC_FFI_UNSUPPORTED);
  munit_assert_int(TC_FFI_iso9797_init(alg, 2, key, 16, &state), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_mac_stream_final(&state, tag, sizeof tag), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_iso9797_verify(alg, 2, 0, key, 16, NULL, 0, tag, 8), ==, TC_FFI_OK);
  return MUNIT_OK;
}

TC_TEST(primitive_arguments)
{
  const uint8_t key[16] = {0};
  uint8_t output[48], unchanged[48];
  memset(output, 0xa5, sizeof output);
  memcpy(unchanged, output, sizeof output);

  /* The digest takes an output capacity. MAC generation requests an exact tag length. */
  munit_assert_int(TC_FFI_digest(TC_FFI_SHA384, NULL, 1, output, sizeof output), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_digest(TC_FFI_SHA384, NULL, 0, output, sizeof output - 1), ==,
                   TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_mac_generate(TC_FFI_HMAC_SHA384, TC_FFI_MAC_DEFAULT, key, sizeof key,
                                       NULL, 0, output, 1),
                   ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_mac_verify(TC_FFI_HMAC_SHA384, TC_FFI_MAC_DEFAULT, key, sizeof key, NULL,
                                     0, output, 1),
                   ==, TC_FFI_ARGUMENT);
  munit_assert_memory_equal(sizeof output, output, unchanged);
  munit_assert_int(TC_FFI_digest(TC_FFI_SHA384, NULL, 0, output, sizeof output), ==, TC_FFI_OK);
  return MUNIT_OK;
}

TC_TEST(aamva)
{
  static const uint8_t payload[] = "@\n\x1e\rANSI 123456100001DL00310013DLDAQ123\nDCS\r";
  static const uint8_t legacy[] = "@\n\x1e\rANSI 123456000001DL00310013DLDAQ123\nDCS\r";
  static const uint8_t repeated[] = "DLDAQ1\nDAQ2\r";
  const TC_FFI_bytes wire = {payload, sizeof payload - 1};
  /* Both lookup codes can be borrowed directly from the payload. */
  const TC_FFI_bytes dl = {payload + 21, 2};
  const TC_FFI_bytes daq = {payload + 33, 3};
  size_t offset = SIZE_MAX, length = SIZE_MAX;
  munit_assert_int(TC_FFI_aamva_subfile_find(wire, dl, &offset, &length), ==, TC_FFI_OK);
  munit_assert_size(offset, ==, 31);
  munit_assert_size(length, ==, 13);
  const TC_FFI_bytes subfile = {payload + offset, length};
  munit_assert_int(TC_FFI_aamva_field_find(subfile, daq, &offset, &length), ==, TC_FFI_OK);
  munit_assert_size(offset, ==, 5);
  munit_assert_size(length, ==, 3);
  munit_assert_memory_equal(length, subfile.data + offset, "123");
  const TC_FFI_bytes dcs = {(const uint8_t*)"DCS", 3};
  munit_assert_int(TC_FFI_aamva_field_find(subfile, dcs, &offset, &length), ==, TC_FFI_OK);
  munit_assert_size(offset, ==, 12);
  munit_assert_size(length, ==, 0);

  const TC_FFI_bytes absent = {(const uint8_t*)"ZZZ", 3};
  const TC_FFI_bytes id = {(const uint8_t*)"ID", 2};
  const TC_FFI_bytes old = {legacy, sizeof legacy - 1};
  const TC_FFI_bytes invalid = {repeated, sizeof repeated - 1};
  munit_assert_int(TC_FFI_aamva_subfile_find(wire, id, &offset, &length), ==, TC_FFI_END);
  munit_assert_int(TC_FFI_aamva_field_find(subfile, absent, &offset, &length), ==, TC_FFI_END);
  munit_assert_int(TC_FFI_aamva_subfile_find(old, dl, &offset, &length), ==, TC_FFI_UNSUPPORTED);
  munit_assert_int(TC_FFI_aamva_field_find(invalid, daq, &offset, &length), ==, TC_FFI_INVALID);
  munit_assert_size(offset, ==, 12);
  munit_assert_size(length, ==, 0);
  return MUNIT_OK;
}

TC_TEST(aamva_arguments)
{
  static const uint8_t text[] = "DLDAQ1\r";
  const TC_FFI_bytes subfile = {text, sizeof text - 1};
  const TC_FFI_bytes code = {(const uint8_t*)"DAQ", 3};
  const TC_FFI_bytes short_code = {code.data, 2};
  const TC_FFI_bytes lower = {(const uint8_t*)"daq", 3};
  const TC_FFI_bytes missing = {NULL, 3};
  size_t offset = 71, length = 79;
  munit_assert_int(TC_FFI_aamva_field_find(subfile, short_code, &offset, &length), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_aamva_subfile_find(subfile, code, &offset, &length), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_aamva_field_find(subfile, lower, &offset, &length), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_aamva_field_find(subfile, missing, &offset, &length), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_aamva_field_find(missing, code, &offset, &length), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_aamva_field_find(subfile, code, NULL, &length), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_aamva_field_find(subfile, code, &offset, NULL), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_aamva_field_find(subfile, code, &offset, &offset), ==, TC_FFI_ARGUMENT);
  /* Provide aligned writable storage even for the rejected aliasing cases. */
  size_t storage[sizeof text];
  memcpy(storage, text, sizeof text);
  const TC_FFI_bytes shared_input = {(const uint8_t*)storage, subfile.length};
  munit_assert_int(TC_FFI_aamva_field_find(shared_input, code, storage, &length), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_aamva_field_find(shared_input, code, &offset, storage), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_memory_equal(sizeof text, storage, text);
  memcpy(storage, code.data, code.length);
  const TC_FFI_bytes shared_code = {(const uint8_t*)storage, code.length};
  munit_assert_int(TC_FFI_aamva_field_find(subfile, shared_code, storage, &length), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_aamva_field_find(subfile, shared_code, &offset, storage), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_memory_equal(code.length, storage, code.data);
  munit_assert_size(offset, ==, 71);
  munit_assert_size(length, ==, 79);
  return MUNIT_OK;
}

TC_TEST(twic_privacy)
{
  const uint8_t raw[] = {0xdf, 0xc1, 1,  24, 0xc0, 16, 0,  1,  2,    3, 4, 5,    6, 7,
                         8,    9,    10, 11, 12,   13, 14, 15, 0xc1, 1, 8, 0xc2, 1, 0};
  uint8_t key[16], data[32] = {1, 2, 3};
  const TC_FFI_bytes encoded = {raw, sizeof raw}, secret = {key, sizeof key};
  const TC_FFI_workspace output = {key, sizeof key}, object = {data, sizeof data};
  size_t n = 77;
  munit_assert_int(TC_FFI_twic_tpk_read(encoded, TC_FFI_TWIC_TPK_CARD, output), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_twic_tpk_read(encoded, UINT32_MAX, output), ==, TC_FFI_ARGUMENT);
  munit_assert_memory_equal(16, key, raw + 6);
  munit_assert_int(TC_FFI_twic_object_encrypt(secret, output, 3, &n), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_twic_object_encrypt(secret, object, SIZE_MAX, &n), ==, TC_FFI_ARGUMENT);
  munit_assert_size(n, ==, 77);
  munit_assert_int(TC_FFI_twic_object_encrypt(secret, object, 3, &n), ==, TC_FFI_OK);
  munit_assert_size(n, ==, 16);
  const TC_FFI_workspace encrypted = {data, n};
  munit_assert_int(TC_FFI_twic_object_decrypt(secret, encrypted, &n), ==, TC_FFI_OK);
  munit_assert_size(n, ==, 3);
  const uint8_t expected[32] = {1, 2, 3};
  munit_assert_memory_equal(sizeof data, data, expected);
  munit_assert_int(TC_FFI_twic_object_encrypt(secret, object, 16, &n), ==, TC_FFI_OK);
  munit_assert_size(n, ==, 32);
  /* Repeating the first block gives a known zero last byte after decryption. */
  memcpy(data + 16, data, 16);
  munit_assert_int(TC_FFI_twic_object_decrypt(secret, object, &n), ==, TC_FFI_ERROR);
  munit_assert_size(n, ==, 32);
  const uint8_t zeros[32] = {0};
  munit_assert_memory_equal(sizeof data, data, zeros);
  return MUNIT_OK;
}

TC_TEST(twic_uuid)
{
  const TC_FFI_bytes wire = {test_uuid, sizeof test_uuid};
  uint64_t number = 0;
  munit_assert_int(TC_FFI_twic_uuid_read(wire, &number), ==, TC_FFI_OK);
  munit_assert_uint64(number, ==, test_uuid_number);
  const TC_FFI_bytes truncated = {test_uuid, sizeof test_uuid - 1};
  munit_assert_int(TC_FFI_twic_uuid_read(truncated, &number), ==, TC_FFI_INVALID);
  munit_assert_uint64(number, ==, test_uuid_number);
  munit_assert_int(TC_FFI_twic_uuid_read(wire, NULL), ==, TC_FFI_ARGUMENT);
  uint8_t output[TC_FFI_TWIC_UUID_BYTES + 1];
  memset(output, 0xa5, sizeof output);
  const TC_FFI_workspace empty = {NULL, 0};
  munit_assert_int(TC_FFI_twic_uuid_write(test_uuid_number, empty), ==, TC_FFI_LIMIT);
  TC_FFI_workspace destination = {output, sizeof test_uuid - 1};
  munit_assert_int(TC_FFI_twic_uuid_write(test_uuid_number, destination), ==, TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_twic_uuid_write(UINT64_C(100000000000000), destination), ==,
                   TC_FFI_ARGUMENT);
  for (size_t i = 0; i < sizeof output; ++i)
    munit_assert_uint8(output[i], ==, 0xa5);
  destination.capacity = sizeof output;
  munit_assert_int(TC_FFI_twic_uuid_write(test_uuid_number, destination), ==, TC_FFI_OK);
  munit_assert_memory_equal(sizeof test_uuid, output, test_uuid);
  munit_assert_uint8(output[sizeof test_uuid], ==, 0xa5);

  uint64_t fields[TC_FFI_FASCN_FIELDS] = {7099, 1055, 48796};
  uint8_t encoded[TC_FFI_FASCN_BYTES];
  const TC_FFI_bytes fascn = {encoded, sizeof encoded};
  uint32_t matched = 7;
  munit_assert_int(TC_FFI_fascn_write(fields, TC_FFI_FASCN_FIELDS, encoded, sizeof encoded), ==,
                   TC_FFI_OK);
  munit_assert_memory_equal(sizeof encoded, encoded, test_card_fascn);
  munit_assert_int(TC_FFI_twic_uuid_match(wire, fascn, &matched), ==, TC_FFI_OK);
  munit_assert_uint32(matched, ==, 1);
  ++fields[2];
  munit_assert_int(TC_FFI_fascn_write(fields, TC_FFI_FASCN_FIELDS, encoded, sizeof encoded), ==,
                   TC_FFI_OK);
  munit_assert_int(TC_FFI_twic_uuid_match(wire, fascn, &matched), ==, TC_FFI_OK);
  munit_assert_uint32(matched, ==, 0);
  matched = 7;
  munit_assert_int(TC_FFI_twic_uuid_match(truncated, fascn, &matched), ==, TC_FFI_INVALID);
  munit_assert_int(TC_FFI_twic_uuid_match(wire, fascn, NULL), ==, TC_FFI_ARGUMENT);
  union {
    uint64_t number;
    uint32_t matched;
    uint8_t bytes[TC_FFI_FASCN_BYTES];
  } shared;
  memcpy(shared.bytes, test_uuid, sizeof test_uuid);
  const TC_FFI_bytes shared_uuid = {shared.bytes, sizeof test_uuid};
  munit_assert_int(TC_FFI_twic_uuid_read(shared_uuid, &shared.number), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_twic_uuid_match(shared_uuid, fascn, &shared.matched), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_memory_equal(sizeof test_uuid, shared.bytes, test_uuid);
  memcpy(shared.bytes, encoded, sizeof encoded);
  const TC_FFI_bytes shared_fascn = {shared.bytes, sizeof encoded};
  munit_assert_int(TC_FFI_twic_uuid_match(wire, shared_fascn, &shared.matched), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_memory_equal(sizeof encoded, shared.bytes, encoded);
  encoded[0] ^= 1;
  munit_assert_int(TC_FFI_twic_uuid_match(wire, fascn, &matched), ==, TC_FFI_INVALID);
  munit_assert_uint32(matched, ==, 7);
  return MUNIT_OK;
}

TC_TEST(an10922)
{
  static const struct {
    uint32_t selector;
    TC_AN10922_algorithm native;
    size_t width, maximum;
  } cases[] = {
      {TC_FFI_AN10922_AES128, TC_AN10922_AES128, 16, 31},
      {TC_FFI_AN10922_TDEA_2KEY, TC_AN10922_TDEA_2KEY, 16, 15},
      {TC_FFI_AN10922_TDEA_3KEY, TC_AN10922_TDEA_3KEY, 24, 15},
  };
  uint8_t master[24], input[32], expected[24], output[25], sentinel[25];
  tc_test_fill_incrementing(master, sizeof master);
  tc_test_fill_incrementing(input, sizeof input);
  memset(sentinel, 0xa5, sizeof sentinel);
  munit_assert_size(TC_FFI_an10922_size(UINT32_MAX), ==, 0);
  munit_assert_int(TC_FFI_an10922_diversify(UINT32_MAX, NULL, 0, NULL, 0, NULL, 0), ==,
                   TC_FFI_UNSUPPORTED);
  for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
    const uint32_t id = cases[i].selector;
    const size_t width = cases[i].width, maximum = cases[i].maximum;
    munit_assert_size(TC_FFI_an10922_size(id), ==, width);
    memcpy(output, sentinel, sizeof output);
    munit_assert_int(TC_FFI_an10922_diversify(id, master, width, input, 1, output, width - 1), ==,
                     TC_FFI_LIMIT);
    munit_assert_int(TC_FFI_an10922_diversify(id, master, width - 1, input, 1, output, width), ==,
                     TC_FFI_ARGUMENT);
    munit_assert_int(TC_FFI_an10922_diversify(id, master, width, input, 0, output, width), ==,
                     TC_FFI_ARGUMENT);
    munit_assert_int(TC_FFI_an10922_diversify(id, master, width, input, maximum + 1, output, width),
                     ==, TC_FFI_ARGUMENT);
    munit_assert_int(TC_FFI_an10922_diversify(id, NULL, width, input, 1, output, width), ==,
                     TC_FFI_ARGUMENT);
    munit_assert_int(TC_FFI_an10922_diversify(id, master, width, NULL, 1, output, width), ==,
                     TC_FFI_ARGUMENT);
    munit_assert_int(TC_FFI_an10922_diversify(id, master, width, input, 1, NULL, width), ==,
                     TC_FFI_ARGUMENT);
    munit_assert_int(TC_FFI_an10922_diversify(id, output, width, input, 1, output + 1, width), ==,
                     TC_FFI_ARGUMENT);
    munit_assert_int(
        TC_FFI_an10922_diversify(id, master, width, output + width - 1, 1, output, width), ==,
        TC_FFI_ARGUMENT);
    munit_assert_memory_equal(sizeof output, output, sentinel);
    for (size_t length = 1; length <= maximum; ++length) {
      munit_assert_int(TC_AN10922_diversify(cases[i].native, (TC_bytes){master, width},
                                            (TC_bytes){input, length},
                                            (TC_buffer){expected, sizeof expected}),
                       ==, TC_OK);
      munit_assert_int(
          TC_FFI_an10922_diversify(id, master, width, input, length, output, sizeof output), ==,
          TC_FFI_OK);
      munit_assert_memory_equal(width, output, expected);
      munit_assert_memory_equal(sizeof output - width, output + width, sentinel + width);
    }
  }
  return MUNIT_OK;
}

TC_TEST(osdp_results)
{
  TC_OSDP_SC_session session = {{0}};
  const TC_OSDP_SC_session empty = {{0}};
  const TC_FFI_workspace state = {&session, sizeof session};
  const uint8_t a[8] = {1}, b[8] = {2}, wrong[16] = {0};
  const TC_FFI_bytes key = {NULL, 0}, acu = {a, sizeof a}, pd = {b, sizeof b};
  const TC_FFI_bytes bad_proof = {wrong, sizeof wrong};
  uint8_t proof[16] = {0}, rmac[16] = {0};
  TC_FFI_workspace out = {proof, sizeof proof - 1};
  const TC_FFI_workspace response = {rmac, sizeof rmac};
  size_t size = 17;

  munit_assert_int(TC_FFI_osdp_sc_ciphertext_size(SIZE_MAX, &size), ==, TC_FFI_ARGUMENT);
  munit_assert_size(size, ==, 17);
  munit_assert_int(TC_FFI_osdp_sc_pd_start(&state, TC_FFI_OSDP_SC_INSTALLATION, key, acu, pd, out),
                   ==, TC_FFI_LIMIT);
  munit_assert_memory_equal(sizeof session, &session, &empty);
  out.capacity = sizeof proof;
  munit_assert_int(TC_FFI_osdp_sc_pd_start(&state, TC_FFI_OSDP_SC_INSTALLATION, key, acu, pd, out),
                   ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_osdp_sc_pd_complete(&state, bad_proof, response), ==, TC_FFI_AUTH);
  munit_assert_memory_equal(sizeof session, &session, &empty);
  munit_assert_int(TC_FFI_osdp_sc_pd_complete(&state, bad_proof, response), ==, TC_FFI_STATE);
  return MUNIT_OK;
}

TC_TEST(apdu_framing)
{
  uint8_t input[] = {0x12, 0x34};
  const TC_FFI_bytes data = {input, sizeof input};
  uint8_t bytes[12] = {0};
  const TC_FFI_workspace output = {bytes, sizeof bytes};
  size_t n = 23;
  munit_assert_int(TC_FFI_apdu_command_size(0, data, 256, UINT32_MAX, 0, &n), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_apdu_command_size(0, data, 256, 0, 2, &n), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_apdu_command_size(0, data, 256, 0, 0, NULL), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_apdu_command_size(0x80, data, 256, 0, 0, &n), ==, TC_FFI_UNSUPPORTED);
  munit_assert_int(
      TC_FFI_apdu_command_encode(0, 1, 2, 3, data, 256, 0, 0, (TC_FFI_workspace){bytes, 7}, &n), ==,
      TC_FFI_LIMIT);
  munit_assert_int(
      TC_FFI_apdu_command_encode(0, 1, 2, 3, data, 256, 0, 0, (TC_FFI_workspace){input, 2}, &n), ==,
      TC_FFI_ARGUMENT);
  munit_assert_int(
      TC_FFI_apdu_command_encode(0, 1, 2, 3, data, 256, 0, 0, (TC_FFI_workspace){&n, sizeof n}, &n),
      ==, TC_FFI_ARGUMENT);
  munit_assert_size(n, ==, 23);
  munit_assert_uint8(bytes[1], ==, 0);
  munit_assert_int(TC_FFI_apdu_command_size(0x90, data, 65536, 1, 1, &n), ==, TC_FFI_OK);
  munit_assert_size(n, ==, 11);
  munit_assert_int(TC_FFI_apdu_command_encode(0x90, 1, 2, 3, data, 65536, 1, 1, output, &n), ==,
                   TC_FFI_OK);
  const uint8_t expected[] = {0x90, 1, 2, 3, 0, 0, 2, 0x12, 0x34, 0, 0};
  munit_assert_size(n, ==, sizeof expected);
  munit_assert_memory_equal(n, bytes, expected);
  uint16_t sw = 0x1234;
  munit_assert_int(TC_FFI_apdu_response_read(data, &sw), ==, TC_FFI_INVALID);
  munit_assert_int(TC_FFI_apdu_response_read((TC_FFI_bytes){(const uint8_t*)&sw, 2}, &sw), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_uint16(sw, ==, 0x1234);
  input[0] = 0x61;
  munit_assert_int(TC_FFI_apdu_response_read(data, &sw), ==, TC_FFI_OK);
  munit_assert_uint16(sw, ==, 0x6134);
  uint32_t result;
  munit_assert_int(TC_FFI_apdu_status_classify(sw, NULL), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_apdu_status_classify(sw, &result), ==, TC_FFI_OK);
  munit_assert_uint32(result, ==, TC_FFI_APDU_SW_MORE_DATA);
  return MUNIT_OK;
}

TC_TEST(apdu_channel)
{
  uint8_t raw[1024];
  const size_t alignment = TC_FFI_apdu_channel_alignment();
  const size_t size = TC_FFI_apdu_channel_size(TC_FFI_APDU_SHORT, 256, 8);
  munit_assert_size(alignment, >, 0);
  munit_assert_size(size, >, 0);
  munit_assert_size(size + alignment, <=, sizeof raw);
  const size_t offset = (alignment - (uintptr_t)raw % alignment) % alignment;
  TC_FFI_workspace channel = {raw + offset, size - 1};
  munit_assert_size(TC_FFI_apdu_channel_size(256, 256, 8), ==, 0);
  munit_assert_size(TC_FFI_apdu_channel_size(0, 256, SIZE_MAX), ==, 0);
  munit_assert_int(TC_FFI_apdu_channel_init(&channel, 0, 4, 256, 8), ==, TC_FFI_LIMIT);
  channel.capacity = size;
  munit_assert_int(TC_FFI_apdu_channel_init(&channel, 0, 4, 256, 8), ==, TC_FFI_OK);
  size_t offered = 0;
  TC_FFI_bytes frame = {0};
  uint8_t payload[256] = {0};
  payload[255] = 0x42;
  TC_FFI_bytes data = {payload, sizeof payload};
  munit_assert_int(
      TC_FFI_apdu_exchange_begin(&channel, 0, 1, 2, 3, data, 1, 0, &frame, channel.data), ==,
      TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_apdu_exchange_begin(&channel, 0, 1, 2, 3, data, 1, 0, &frame, &offered),
                   ==, TC_FFI_OK);
  munit_assert_size(frame.length, ==, 260);
  munit_assert_uint8(frame.data[0], ==, 0x10);
  munit_assert_size(offered, ==, 8);
  munit_assert_int(TC_FFI_apdu_channel_restrict(&channel, 4, 0, 0), ==, TC_FFI_STATE);
  payload[255] = 0;
  const uint8_t ok[] = {0x90, 0};
  uint16_t sw = 0x1234;
  munit_assert_int(TC_FFI_apdu_exchange_resume(&channel, frame, &frame, &offered, &sw), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_int(
      TC_FFI_apdu_exchange_resume(&channel, (TC_FFI_bytes){ok, 2}, &frame, &offered, &sw), ==,
      TC_FFI_OK);
  const uint8_t final[] = {0, 1, 2, 3, 1, 0x42, 1};
  munit_assert_size(frame.length, ==, sizeof final);
  munit_assert_memory_equal(sizeof final, frame.data, final);
  munit_assert_uint16(sw, ==, 0x1234);
  munit_assert_int(TC_FFI_apdu_exchange_abort(&channel), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_apdu_exchange_begin(&channel, 0, 1, 2, 3, data, 1, 0, &frame, &offered),
                   ==, TC_FFI_ERROR);
  munit_assert_int(TC_FFI_apdu_channel_clear(&channel), ==, TC_FFI_OK);
  for (size_t i = 0; i < size; ++i)
    munit_assert_uint8(raw[offset + i], ==, 0);
  return MUNIT_OK;
}

TC_TEST(result_codes)
{
  /* Foreign callers bind the numeric values independently of the C enum. */
  static const struct {
    TC_result native;
    int32_t expected;
  } cases[] = {
      {TC_RESULT_OK, 0},          {TC_RESULT_ARGUMENT, 1},
      {TC_RESULT_LIMIT, 2},       {TC_RESULT_UNSUPPORTED, 3},
      {TC_RESULT_INVALID, 4},     {TC_RESULT_ERROR, 5},
      {TC_RESULT_STATE, 6},       {TC_RESULT_AUTH, 7},
      {TC_RESULT_IO, 8},          {TC_RESULT_END, 9},
      {TC_RESULT_MORE, 10},       {TC_RESULT_IN_PROGRESS, 11},
      {TC_RESULT_CANCELLED, 12},  {TC_RESULT_CARD_STATUS, 13},
      {TC_RESULT_REFUSED, 14},    {TC_RESULT_ENTROPY, 15},
      {TC_RESULT_REVOKED, 16},    {TC_RESULT_UNAVAILABLE, 17},
      {TC_RESULT_STALE, 18},      {TC_RESULT_CHECKSUM_MISMATCH, 19},
      {TC_RESULT_SINK_ERROR, 20}, {TC_RESULT_SOURCE_ERROR, 21},
  };
  munit_assert_uint32(TC_FFI_ABI_VERSION, ==, 3);
  munit_assert_int(TC_FFI_STATE, ==, 6);
  munit_assert_int(TC_FFI_AUTH, ==, 7);
  for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i)
    munit_assert_int32(ffi_result(cases[i].native), ==, cases[i].expected);
  munit_assert_int32(ffi_result((TC_result)1000), ==, TC_FFI_ERROR);
  return MUNIT_OK;
}

int main(int argc, char* argv[MUNIT_ARRAY_PARAM(argc + 1)])
{
  static MunitTest tests[] = {
      {"/cipher-state", cipher_state, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/stream-selection", stream_selection, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/mac-stream-selection", mac_stream_selection, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/custom-mac-selection", custom_mac_selection, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/primitive-arguments", primitive_arguments, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/aamva", aamva, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/aamva-arguments", aamva_arguments, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/twic-privacy", twic_privacy, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/twic-uuid", twic_uuid, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/an10922", an10922, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/osdp-results", osdp_results, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/result-codes", result_codes, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/apdu-framing", apdu_framing, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/apdu-channel", apdu_channel, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  const MunitSuite suite = {"/ffi", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
