/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Byte fixtures are transcribed from Samsung/OpenSCP-Java at commit
 * b9876fc36a5b18fb90ce03d0894f39edb08a905b, files Scp11TestData.java,
 * Scp11Nist256TestData.java, and SmartCardScp11aP256Aes128S8ModeEmulation.java.
 * The source project is Apache-2.0. Only fixture bytes were used. */
#include <tiny_crypto/scp.h>
#include "munit.h"
#include <string.h>

/* These inventories are independent of the fixture tables. A reduced build
 * registers only the groups for which it can run a complete transcript. */
#define SCP11_AES128 TC_AES_WIDTH_ALLOWED(TC_SCP11_AES_MASK, 16)
#define SCP11_WIDE_CURVES                                                                          \
  ((TC_SCP11_ENABLE_A && SCP11_AES128)                                                             \
       ? (TC_SCP11_CURVE_MASK & (TC_EC_CURVE_P521_BIT | TC_EC_CURVE_BRAINPOOL_P384_BIT |           \
                                 TC_EC_CURVE_BRAINPOOL_P512_BIT))                                  \
       : 0)
#define SCP11_PUBLISHED_CURVES                                                                     \
  ((TC_SCP11_ENABLE_HOST && SCP11_AES128)                                                          \
       ? (TC_SCP11_CURVE_MASK &                                                                    \
          ((TC_SCP11_ENABLE_A ? (TC_EC_CURVE_BRAINPOOL_P256_BIT | TC_EC_CURVE_P384_BIT) : 0) |     \
           (TC_SCP11_ENABLE_C ? TC_EC_CURVE_P256_BIT : 0)))                                        \
       : 0)
#define SCP11_P256_HOST                                                                            \
  (TC_SCP11_ENABLE_HOST && SCP11_AES128 && (TC_SCP11_CURVE_MASK & TC_EC_CURVE_P256_BIT))
#define SCP11_P256_ROUNDTRIP                                                                       \
  (SCP11_P256_HOST && TC_SCP11_ENABLE_CARD && (TC_EC_PUBLIC_MASK & TC_EC_CURVE_P256_BIT))
#define SCP11_STORAGE_REUSE                                                                        \
  (TC_SCP11_ENABLE_HOST && TC_SCP11_ENABLE_A && SCP11_AES128 &&                                    \
   TC_AES_WIDTH_ALLOWED(TC_SCP11_AES_MASK, 32))

#if TC_SCP_ENABLE_11
#if SCP11_WIDE_CURVES
#include "scp11_wide_curve_vectors.h"
#endif
#if SCP11_PUBLISHED_CURVES
#include "scp11_curves_vectors.h"
#endif

static const uint8_t shared_secret[64] = {
    0x3f, 0xba, 0x9c, 0xc3, 0xaa, 0xd3, 0xf5, 0x77, 0x36, 0xe3, 0xc3, 0x39, 0xf2, 0x8f, 0x84, 0xfc,
    0xcc, 0x9e, 0xcf, 0x78, 0xbd, 0xe3, 0x3a, 0xcb, 0xe7, 0x83, 0xa4, 0x3c, 0x7f, 0xde, 0xe7, 0x1a,
    0x7c, 0x73, 0x06, 0xe0, 0x2b, 0x16, 0x7a, 0x06, 0x1d, 0xbd, 0x9e, 0xa1, 0xf0, 0x43, 0x8c, 0x4c,
    0x38, 0x95, 0xd3, 0x75, 0x38, 0x9e, 0xd2, 0xce, 0xd7, 0xc2, 0xa1, 0x11, 0x5b, 0x46, 0x08, 0x4c};
static const uint8_t shared_info[3] = {0x3c, 0x88, 0x10};
static const uint8_t expected_key_data[80] = {
    0x72, 0xc5, 0x4b, 0x9c, 0x68, 0xa1, 0x96, 0xb6, 0xed, 0xa4, 0xb0, 0xf9, 0xcf, 0x77, 0x33, 0xfe,
    0x4c, 0x6b, 0x3e, 0x83, 0x96, 0x5b, 0x67, 0x6f, 0x0a, 0x52, 0xb4, 0x2f, 0xce, 0xb3, 0xb2, 0xd3,
    0x4c, 0xbb, 0xf2, 0xf3, 0x43, 0x59, 0x68, 0x05, 0xb4, 0x7d, 0x8d, 0xfb, 0xef, 0x76, 0x6c, 0x43,
    0x79, 0x22, 0xcc, 0xfb, 0x7d, 0xed, 0x08, 0x06, 0xb5, 0x3d, 0x81, 0xee, 0xa2, 0x9a, 0x01, 0xd8,
    0x6d, 0x65, 0x9c, 0x4a, 0xd5, 0x57, 0xc2, 0xce, 0x40, 0x0e, 0xb3, 0x8b, 0xf7, 0xfd, 0x17, 0x25};

static const uint8_t mutual_authenticate_crt[] = {0xa6, 0x0d, 0x90, 0x02, 0x11, 0x01, 0x95, 0x01,
                                                  0x3c, 0x80, 0x01, 0x88, 0x81, 0x01, 0x10};
static const uint8_t oce_ephemeral_public[] = {
    0x04, 0x70, 0xb0, 0xbd, 0x78, 0x63, 0xe9, 0x0e, 0x32, 0xda, 0x54, 0x01, 0x18,
    0x83, 0x54, 0xd1, 0xf4, 0x19, 0x99, 0x44, 0x2f, 0xdf, 0xdc, 0xba, 0x74, 0x72,
    0xb7, 0xf1, 0xe5, 0xdb, 0xbf, 0x8a, 0x32, 0xf9, 0x2d, 0x9d, 0x4f, 0x9d, 0x55,
    0xc6, 0x0d, 0x57, 0xd3, 0x9b, 0xd6, 0xd7, 0x97, 0x33, 0x06, 0xce, 0xa5, 0x5f,
    0x7a, 0x86, 0x88, 0x40, 0x96, 0x65, 0x1a, 0x9c, 0xca, 0xc8, 0x23, 0x9c, 0x92};
static const uint8_t sd_ephemeral_public[] = {
    0x04, 0x92, 0xca, 0xfd, 0x79, 0xd7, 0xe3, 0x9e, 0xa4, 0x33, 0x61, 0x1e, 0x9a,
    0xad, 0x97, 0x42, 0xd8, 0x5b, 0x3b, 0xd0, 0x6f, 0x3d, 0x60, 0x55, 0xd7, 0xcd,
    0xe2, 0x8f, 0xc4, 0x4d, 0x0a, 0xb5, 0x56, 0xbc, 0x0f, 0x94, 0xd2, 0x10, 0x0d,
    0x87, 0x72, 0x7f, 0xdf, 0xa2, 0xb4, 0x90, 0x33, 0xc7, 0x8f, 0x07, 0xa3, 0x0a,
    0xa8, 0xd5, 0xa6, 0xa5, 0x05, 0xe5, 0x9f, 0x99, 0xfc, 0xdf, 0xb2, 0x52, 0x66};
static const uint8_t expected_receipt[16] = {0x0b, 0x63, 0xc4, 0x2c, 0x2d, 0x51, 0x38, 0x93,
                                             0x6f, 0xf5, 0x89, 0x4f, 0x10, 0xc1, 0x23, 0x4f};
#if SCP11_P256_HOST && (TC_SCP11_ENABLE_A || TC_SCP11_ENABLE_C || SCP11_P256_ROUNDTRIP)
static const uint8_t oce_static_private[32] = {
    0xa5, 0x11, 0x6b, 0x84, 0x8d, 0x41, 0xbd, 0x93, 0x73, 0x7f, 0x18, 0x7a, 0xbc, 0x03, 0x88, 0x6b,
    0xf7, 0xa8, 0x04, 0x22, 0xd1, 0x50, 0x02, 0x51, 0x09, 0xc6, 0x74, 0x9f, 0x45, 0xbb, 0x9b, 0x6d};
static const uint8_t oce_ephemeral_private[32] = {
    0xb6, 0x9d, 0x2d, 0x4a, 0x25, 0x44, 0xb5, 0x93, 0x8e, 0xd3, 0xc4, 0xf6, 0x31, 0x98, 0x10, 0x83,
    0x7e, 0x4d, 0xbb, 0xef, 0xf1, 0x15, 0xbd, 0x99, 0x55, 0x60, 0x7e, 0x8c, 0xdb, 0xbb, 0xac, 0xe5};
#endif

static const uint8_t sd_static_public[] = {
    0x04, 0x4f, 0x92, 0xa0, 0x7d, 0x16, 0x8c, 0x30, 0x99, 0x59, 0xee, 0xd9, 0x9e,
    0x28, 0x83, 0x81, 0xdd, 0x19, 0x29, 0x79, 0xcd, 0x45, 0x2d, 0x8f, 0xbe, 0x1f,
    0x16, 0x34, 0x47, 0x97, 0x92, 0x07, 0xc5, 0xe6, 0xcd, 0x1f, 0x4d, 0xd1, 0x16,
    0x09, 0xe2, 0x10, 0x0c, 0x03, 0x3b, 0xbd, 0x72, 0x3b, 0xe7, 0x8b, 0x71, 0x47,
    0x7e, 0x64, 0x88, 0x3e, 0xb4, 0x1e, 0xc3, 0x66, 0x71, 0x3e, 0x44, 0xaf, 0x1e};

#if !TC_SCP11_ENABLE_HOST || !TC_SCP11_ENABLE_CARD
static MunitResult scp11_disabled_role(const MunitParameter params[], void* data)
{
  const TC_SCP_role disabled = TC_SCP11_ENABLE_HOST ? TC_SCP_ROLE_CARD : TC_SCP_ROLE_HOST;
  uint8_t storage[5][16];
  uint8_t scratch[64];
  TC_SCP11_session_keys keys;
  TC_EC_workspace workspace;
  TC_work_budget work = {UINT32_MAX};
  const TC_bytes empty = {0};
  const TC_bytes info = {shared_info, sizeof shared_info};
  (void)params;
  (void)data;
  munit_assert_int(TC_SCP11_session_keys_init(&keys, (TC_buffer){storage[0], sizeof storage[0]},
                                              (TC_buffer){storage[1], sizeof storage[1]},
                                              (TC_buffer){storage[2], sizeof storage[2]},
                                              (TC_buffer){storage[3], sizeof storage[3]},
                                              (TC_buffer){storage[4], sizeof storage[4]}),
                   ==, TC_SCP_OK);
  memset(scratch, 0xa5, sizeof scratch);
  munit_assert_int(TC_SCP11_session_keys_derive(
                       &(TC_SCP11_key_agreement_request){.variant = TC_SCP11_A,
                                                         .role = disabled,
                                                         .curve = TC_EC_P256,
                                                         .local_static_private = empty,
                                                         .local_ephemeral_private = empty,
                                                         .peer_static_public = empty,
                                                         .peer_ephemeral_public = empty,
                                                         .shared_info = info},
                       &keys, &workspace, &work, (TC_buffer){scratch, sizeof scratch}),
                   ==, TC_SCP_UNSUPPORTED);
  munit_assert_uint(work.remaining, ==, UINT32_MAX);
  munit_assert_uint(scratch[0], ==, 0xa5);
  return MUNIT_OK;
}
#endif

static MunitResult scp11_curve_selection(const MunitParameter params[], void* data)
{
  const TC_EC_curve curves[] = {TC_EC_P256, TC_EC_P384};
  const unsigned bits[] = {TC_EC_CURVE_P256_BIT, TC_EC_CURVE_P384_BIT};
  const unsigned mask = TC_SCP11_CURVE_MASK;
  uint8_t point[97] = {0x04};
  uint8_t wire[118] = {0x5f, 0x49};
  (void)params;
  (void)data;

  for (size_t i = 0; i < sizeof curves / sizeof curves[0]; ++i) {
    const size_t point_length = 1 + 2 * TC_EC_coordinate_bytes(curves[i]);
    const size_t response_length = 3 + point_length + 2 + sizeof expected_receipt;
    const TC_SCP_result expected = (mask & bits[i]) ? TC_SCP_OK : TC_SCP_UNSUPPORTED;
    munit_assert_size(TC_SCP11_auth_response_size(curves[i]), ==,
                      expected == TC_SCP_OK ? response_length : 0);
    TC_SCP11_auth_response response;
    size_t written = 0;
    munit_assert_int(
        TC_SCP11_auth_response_data(curves[i], (TC_bytes){point, point_length},
                                    (TC_bytes){expected_receipt, sizeof expected_receipt},
                                    (TC_buffer){wire, sizeof wire}, &written),
        ==, expected);
    if (expected == TC_SCP_OK)
      munit_assert_size(written, ==, response_length);
    wire[2] = (uint8_t)point_length;
    memcpy(wire + 3, point, point_length);
    wire[3 + point_length] = 0x86;
    wire[4 + point_length] = sizeof expected_receipt;
    memcpy(wire + 5 + point_length, expected_receipt, sizeof expected_receipt);
    munit_assert_int(
        TC_SCP11_auth_response_parse(curves[i], (TC_bytes){wire, response_length}, &response), ==,
        expected);
  }
  return MUNIT_OK;
}

static const int variant_enabled[] = {TC_SCP11_ENABLE_A, TC_SCP11_ENABLE_B, TC_SCP11_ENABLE_C};

static MunitResult scp11_variant_selection(const MunitParameter params[], void* data)
{
  const TC_SCP11_variant variants[] = {TC_SCP11_A, TC_SCP11_B, TC_SCP11_C};
  const uint8_t wire[] = {1, 0, 3};
  const TC_bytes point = {oce_ephemeral_public, sizeof oce_ephemeral_public};
  uint8_t command[sizeof mutual_authenticate_crt + 3 + sizeof oce_ephemeral_public];
  (void)params;
  (void)data;

  for (size_t i = 0; i < sizeof variants / sizeof variants[0]; ++i) {
    const TC_SCP_result expected = variant_enabled[i] ? TC_SCP_OK : TC_SCP_UNSUPPORTED;
    const TC_SCP11_auth_parameters auth = {variants[i], 0x3c, 16, 0x11, {0}, {0}};
    TC_SCP11_auth_command decoded;
    size_t written = 0;
    size_t crt_length = 0;
    munit_assert_int(TC_SCP11_auth_command_data(TC_EC_P256, &auth, point,
                                                (TC_buffer){command, sizeof command}, &written,
                                                &crt_length),
                     ==, expected);
    memcpy(command, mutual_authenticate_crt, sizeof mutual_authenticate_crt);
    command[5] = wire[i];
    command[sizeof mutual_authenticate_crt] = 0x5f;
    command[sizeof mutual_authenticate_crt + 1] = 0x49;
    command[sizeof mutual_authenticate_crt + 2] = sizeof oce_ephemeral_public;
    memcpy(command + sizeof mutual_authenticate_crt + 3, point.data, point.length);
    munit_assert_int(TC_SCP11_auth_command_parse(TC_EC_P256, 0x11,
                                                 (TC_bytes){command, sizeof command}, &decoded),
                     ==, expected);
  }
  return MUNIT_OK;
}

#if SCP11_STORAGE_REUSE
static MunitResult scp11_messaging_storage_reuse(const MunitParameter params[], void* data)
{
  (void)params;
  (void)data;
  uint64_t words[32];
  uint8_t saved[sizeof words], zeros[sizeof words] = {0};
  uint8_t key_bytes[5][32], receipt[16] = {0};
  const size_t wide_size = TC_SCP11_session_size(32);
  const size_t narrow_size = TC_SCP11_session_size(16);
  const TC_buffer session = {(uint8_t*)words, wide_size};
  TC_SCP11_auth_parameters parameters = {TC_SCP11_A, 0x3c, 32, 0x11, {0}, {0}};
  TC_SCP11_session_keys keys;

  munit_assert_size(wide_size, >, 0);
  munit_assert_size(narrow_size, >, 0);
  munit_assert_size(wide_size, <=, sizeof words);
  munit_assert_size(narrow_size + sizeof receipt, <=, wide_size);
  munit_assert_int(
      TC_SCP11_session_keys_init(&keys, (TC_buffer){key_bytes[0], 32},
                                 (TC_buffer){key_bytes[1], 32}, (TC_buffer){key_bytes[2], 32},
                                 (TC_buffer){key_bytes[3], 32}, (TC_buffer){key_bytes[4], 32}),
      ==, TC_SCP_OK);
  memset(key_bytes, 0xa5, sizeof key_bytes);
  munit_assert_int(
      TC_SCP11_messaging_init_with_policy(session, TC_SCP_ROLE_HOST, TC_SCP03_S8, &parameters,
                                          &keys, (TC_bytes){receipt, sizeof receipt}, NULL, NULL),
      ==, TC_SCP_OK);
  const size_t tail_size = wide_size - narrow_size;
  munit_assert_int(memcmp(session.data + narrow_size, zeros, tail_size), !=, 0);
  memcpy(saved, session.data, wide_size);

  parameters.key_length = 16;
  munit_assert_int(
      TC_SCP11_session_keys_init(&keys, (TC_buffer){key_bytes[0], 16},
                                 (TC_buffer){key_bytes[1], 16}, (TC_buffer){key_bytes[2], 16},
                                 (TC_buffer){key_bytes[3], 16}, (TC_buffer){key_bytes[4], 16}),
      ==, TC_SCP_OK);
  munit_assert_int(TC_SCP11_messaging_init_with_policy(
                       session, TC_SCP_ROLE_HOST, TC_SCP03_S8, &parameters, &keys,
                       (TC_bytes){session.data + narrow_size, sizeof receipt}, NULL, NULL),
                   ==, TC_SCP_ARGUMENT);
  munit_assert_memory_equal(wide_size, saved, session.data);
  munit_assert_int(
      TC_SCP11_messaging_init_with_policy(session, TC_SCP_ROLE_HOST, TC_SCP03_S8, &parameters,
                                          &keys, (TC_bytes){receipt, sizeof receipt}, NULL, NULL),
      ==, TC_SCP_OK);
  munit_assert_memory_equal(tail_size, zeros, session.data + narrow_size);
  TC_SCP11_session_keys_clear(&keys);
  TC_SCP11_session_clear(session);
  return MUNIT_OK;
}
#endif

static MunitResult scp11_key_width_selection(const MunitParameter params[], void* data)
{
  const TC_bytes point = {oce_ephemeral_public, sizeof oce_ephemeral_public};
  const TC_bytes crt = {mutual_authenticate_crt, sizeof mutual_authenticate_crt};
  const uint8_t key[32] = {0};
  uint8_t key_storage[5][32];
  uint8_t receipt[16];
  uint8_t command[128];
  const size_t widths[] = {16, 24, 32};
  (void)params;
  (void)data;
  for (size_t i = 0; i < sizeof widths / sizeof widths[0]; ++i) {
    const size_t width = widths[i];
    const unsigned mask = TC_AES_SELECT_WIDTHS(TC_SCP11_AES_WIDTHS, TC_AES_DYNAMIC_CMAC_MASK);
    const TC_SCP_result expected =
        TC_AES_WIDTH_ALLOWED(mask, width) ? TC_SCP_OK : TC_SCP_UNSUPPORTED;
    TC_SCP11_auth_parameters auth = {TC_SCP11_A, 0x3c, (uint8_t)width, 0x11, {0}, {0}};
    TC_SCP11_session_keys keys;
    size_t written = 0;
    size_t crt_length = 0;
    munit_assert_int(TC_SCP11_session_keys_init(
                         &keys, (TC_buffer){key_storage[0], width},
                         (TC_buffer){key_storage[1], width}, (TC_buffer){key_storage[2], width},
                         (TC_buffer){key_storage[3], width}, (TC_buffer){key_storage[4], width}),
                     ==, expected);
    munit_assert_int(TC_SCP11_receipt((TC_bytes){key, width}, crt, point, point,
                                      (TC_buffer){receipt, sizeof receipt}),
                     ==, expected);
    munit_assert_int(TC_SCP11_auth_command_data(TC_EC_P256, &auth, point,
                                                (TC_buffer){command, sizeof command}, &written,
                                                &crt_length),
                     ==, expected);
    memcpy(command, mutual_authenticate_crt, sizeof mutual_authenticate_crt);
    command[sizeof mutual_authenticate_crt - 1] = (uint8_t)width;
    command[sizeof mutual_authenticate_crt] = 0x5f;
    command[sizeof mutual_authenticate_crt + 1] = 0x49;
    command[sizeof mutual_authenticate_crt + 2] = sizeof oce_ephemeral_public;
    memcpy(command + sizeof mutual_authenticate_crt + 3, point.data, point.length);
    TC_SCP11_auth_command decoded;
    munit_assert_int(TC_SCP11_auth_command_parse(
                         TC_EC_P256, 0x11,
                         (TC_bytes){command, sizeof mutual_authenticate_crt + 3 + point.length},
                         &decoded),
                     ==, expected);
    if (expected == TC_SCP_OK)
      TC_SCP11_session_keys_clear(&keys);
  }
  return MUNIT_OK;
}

static MunitResult scp11_gp_certificate_signature(const MunitParameter params[], void* data)
{
  /* Synthetic GP certificate signed independently with LibreSSL 3.3.6. */
  const uint8_t fixture[] = {
      0x7f, 0x21, 0x81, 0xa1, 0x93, 0x01, 0x01, 0x42, 0x01, 0x02, 0x5f, 0x20, 0x01, 0x03, 0x95,
      0x02, 0x00, 0x80, 0x5f, 0x24, 0x04, 0x20, 0x31, 0x12, 0x31, 0x7f, 0x49, 0x46, 0xb0, 0x41,
      0x04, 0x3a, 0xfb, 0x1a, 0x6a, 0x8b, 0xef, 0x27, 0x0e, 0x67, 0xc7, 0x32, 0xd3, 0xfa, 0xb1,
      0x07, 0x02, 0x2f, 0x91, 0x3e, 0xa9, 0xf2, 0x8d, 0x45, 0x2e, 0x21, 0xa8, 0x37, 0x30, 0x5f,
      0x57, 0x78, 0x75, 0x3d, 0x5e, 0xbc, 0xf7, 0x0e, 0xcb, 0x88, 0x5a, 0x00, 0x86, 0xb5, 0x40,
      0xe3, 0xb7, 0xf2, 0x94, 0x3c, 0x22, 0x60, 0x44, 0x48, 0x8c, 0xb3, 0xd9, 0xa2, 0x51, 0x68,
      0x6d, 0x3c, 0x88, 0x48, 0xe1, 0xf0, 0x01, 0x00, 0x5f, 0x37, 0x40, 0x43, 0xf2, 0xa5, 0xfb,
      0x36, 0x41, 0x23, 0xb0, 0x7b, 0x0e, 0x36, 0x21, 0x23, 0xff, 0x43, 0x0e, 0xf2, 0x37, 0x30,
      0x57, 0xbc, 0x03, 0x1c, 0xb6, 0x50, 0xcc, 0x84, 0xdc, 0x63, 0xb6, 0x4c, 0xd3, 0x09, 0x2b,
      0x1a, 0x7d, 0xd1, 0x21, 0xfb, 0x35, 0x27, 0x7a, 0x3f, 0xdf, 0xf4, 0x7e, 0x2a, 0x4c, 0xfc,
      0x25, 0x3d, 0x7f, 0x64, 0x4c, 0xa7, 0x1e, 0xda, 0x6d, 0xbf, 0x2c, 0xc5, 0xa4, 0xf8, 0x75,
  };
  const uint8_t issuer_public[] = {
      0x04, 0x3a, 0xfb, 0x1a, 0x6a, 0x8b, 0xef, 0x27, 0x0e, 0x67, 0xc7, 0x32, 0xd3,
      0xfa, 0xb1, 0x07, 0x02, 0x2f, 0x91, 0x3e, 0xa9, 0xf2, 0x8d, 0x45, 0x2e, 0x21,
      0xa8, 0x37, 0x30, 0x5f, 0x57, 0x78, 0x75, 0x3d, 0x5e, 0xbc, 0xf7, 0x0e, 0xcb,
      0x88, 0x5a, 0x00, 0x86, 0xb5, 0x40, 0xe3, 0xb7, 0xf2, 0x94, 0x3c, 0x22, 0x60,
      0x44, 0x48, 0x8c, 0xb3, 0xd9, 0xa2, 0x51, 0x68, 0x6d, 0x3c, 0x88, 0x48, 0xe1,
  };
  TC_ECDSA_workspace workspace;
  TC_work_budget work = {UINT32_MAX};
  uint8_t modified[sizeof fixture];
  const TC_bytes issuer = {issuer_public, sizeof issuer_public};
  (void)params;
  (void)data;
  munit_assert_int(TC_SCP11_gp_certificate_verify_signature((TC_bytes){fixture, sizeof fixture},
                                                            TC_EC_P256, TC_HASH_SHA256, issuer,
                                                            &workspace, &work),
                   ==, TC_SCP_OK);
  /* Re-encode the same two scalars as a DER SEQUENCE. GP tag 5F37
   * carries the fixed-width signature, so this encoding is invalid. */
  uint8_t der_fixture[sizeof fixture + 6];
  const size_t signature = sizeof fixture - 64;
  memcpy(der_fixture, fixture, signature);
  der_fixture[3] += 6;
  der_fixture[signature - 1] += 6;
  memcpy(der_fixture + signature, (const uint8_t[]){0x30, 0x44, 0x02, 0x20}, 4);
  memcpy(der_fixture + signature + 4, fixture + signature, 32);
  memcpy(der_fixture + signature + 36, (const uint8_t[]){0x02, 0x20}, 2);
  memcpy(der_fixture + signature + 38, fixture + signature + 32, 32);
  munit_assert_int(TC_SCP11_gp_certificate_verify_signature(
                       (TC_bytes){der_fixture, sizeof der_fixture}, TC_EC_P256, TC_HASH_SHA256,
                       issuer, &workspace, &work),
                   ==, TC_SCP_INVALID);
  memcpy(modified, fixture, sizeof modified);
  modified[6] ^= 1;
  munit_assert_int(TC_SCP11_gp_certificate_verify_signature((TC_bytes){modified, sizeof modified},
                                                            TC_EC_P256, TC_HASH_SHA256, issuer,
                                                            &workspace, &work),
                   ==, TC_SCP_INVALID);
  uint8_t store[sizeof fixture + 4] = {0xbf, 0x21, 0x81, sizeof fixture};
  const uint8_t issuer_id[] = {2};
  const uint8_t subject_id[] = {3};
  const TC_SCP11_gp_anchor anchor = {{issuer_id, sizeof issuer_id}, issuer, TC_EC_P256};
  TC_SCP11_gp_certificate authorized;
  memcpy(store + 4, fixture, sizeof fixture);
  munit_assert_int(TC_SCP11_gp_store_authorize((TC_bytes){store, sizeof store}, 1, &anchor,
                                               (TC_bytes){subject_id, sizeof subject_id}, 20311231,
                                               &workspace, &work, &authorized),
                   ==, TC_SCP_OK);
  munit_assert_int(authorized.usage, ==, TC_SCP11_GP_KEY_AGREEMENT);
  munit_assert_int(TC_SCP11_gp_store_authorize((TC_bytes){store, sizeof store}, 1, &anchor,
                                               (TC_bytes){subject_id, sizeof subject_id}, 20320101,
                                               &workspace, &work, &authorized),
                   ==, TC_SCP_INVALID);
  munit_assert_int(TC_SCP11_gp_store_authorize((TC_bytes){store, sizeof store}, 1, &anchor,
                                               (TC_bytes){issuer_id, sizeof issuer_id}, 20311231,
                                               &workspace, &work, &authorized),
                   ==, TC_SCP_INVALID);
  work.remaining = 0;
  munit_assert_int(TC_SCP11_gp_certificate_verify_signature((TC_bytes){fixture, sizeof fixture},
                                                            TC_EC_P256, TC_HASH_SHA256, issuer,
                                                            &workspace, &work),
                   ==, TC_SCP_LIMIT);
  return MUNIT_OK;
}

static MunitResult scp11_gp_chain(const MunitParameter params[], void* data)
{
  /* Synthetic P-384 anchor and P-256 chain signed with LibreSSL 3.3.6. */
  const uint8_t root[] = {
      0x04, 0xe9, 0x3c, 0x32, 0xb2, 0xaf, 0xe5, 0x9d, 0xf6, 0x0d, 0xd8, 0xf3, 0x04, 0x13,
      0x89, 0x08, 0x7a, 0x6b, 0xec, 0x52, 0x32, 0x6a, 0xa7, 0xef, 0xb6, 0x21, 0x2d, 0x34,
      0x98, 0xf6, 0x1b, 0x93, 0x68, 0xb9, 0x90, 0x4b, 0xd8, 0x7f, 0xcf, 0x4a, 0xbc, 0x1b,
      0x4e, 0x5e, 0xc5, 0x2f, 0x56, 0xaf, 0x70, 0xfe, 0xdc, 0xcb, 0x75, 0x42, 0x49, 0xb9,
      0x0f, 0xcf, 0xcb, 0xcd, 0x93, 0x20, 0xd2, 0x20, 0x87, 0x5c, 0x04, 0xdc, 0x97, 0x33,
      0x5f, 0x9e, 0x9d, 0xcc, 0xf1, 0x0f, 0x01, 0xc3, 0x8c, 0x82, 0xcf, 0xa5, 0x37, 0x70,
      0xf5, 0x47, 0x84, 0xb7, 0x18, 0xfb, 0x38, 0x7b, 0x48, 0x55, 0xd8, 0xba, 0xe1,
  };
  const uint8_t fixture[] = {
      0xbf, 0x21, 0x82, 0x01, 0x69, 0x7f, 0x21, 0x81, 0xc0, 0x93, 0x01, 0x02, 0x42, 0x01, 0x01,
      0x5f, 0x20, 0x01, 0x02, 0x95, 0x01, 0x82, 0x5f, 0x24, 0x04, 0x20, 0x31, 0x12, 0x31, 0x7f,
      0x49, 0x46, 0xb0, 0x41, 0x04, 0x6e, 0xb8, 0xbc, 0x7a, 0x00, 0x92, 0x6f, 0x84, 0x59, 0x64,
      0x43, 0x83, 0xbb, 0x36, 0x14, 0x09, 0x9c, 0xba, 0xa8, 0xcb, 0x28, 0xa8, 0x00, 0x68, 0xfc,
      0x53, 0x69, 0xd7, 0x9d, 0xb9, 0xc7, 0x01, 0x00, 0x03, 0x0d, 0x41, 0xd8, 0x32, 0xe1, 0xee,
      0x8d, 0x99, 0xd9, 0xc7, 0x99, 0x33, 0xce, 0x5c, 0x1f, 0x39, 0x4e, 0x28, 0x5c, 0x5e, 0x67,
      0xbc, 0x88, 0xdc, 0xf2, 0xfd, 0x79, 0xaf, 0x20, 0x0e, 0xf0, 0x01, 0x00, 0x5f, 0x37, 0x60,
      0x71, 0xa9, 0x5d, 0x77, 0x06, 0x15, 0x1c, 0xf2, 0xf3, 0x2d, 0xcf, 0xbb, 0x51, 0x57, 0x11,
      0x63, 0x35, 0x06, 0xe0, 0x5b, 0xf2, 0x8f, 0x6e, 0x68, 0x86, 0x74, 0x8b, 0x0b, 0x12, 0xb1,
      0x76, 0x00, 0xe6, 0xe6, 0xa6, 0x0f, 0x89, 0xb0, 0x4a, 0x99, 0xf5, 0xad, 0x12, 0x98, 0x7b,
      0xaa, 0x21, 0xb8, 0x54, 0xeb, 0x25, 0xea, 0x25, 0x19, 0x52, 0x83, 0xcf, 0xa3, 0x5a, 0x82,
      0xc2, 0xda, 0xee, 0x97, 0x78, 0x65, 0x83, 0x3d, 0x5a, 0x66, 0x94, 0x25, 0xa6, 0xdc, 0xee,
      0x45, 0xd3, 0x5b, 0xf7, 0x03, 0x97, 0xa9, 0x1f, 0x94, 0x6c, 0x0d, 0xd8, 0x78, 0xf0, 0xac,
      0x9e, 0xe3, 0xbf, 0x55, 0xb4, 0xb1, 0x7f, 0x21, 0x81, 0xa1, 0x93, 0x01, 0x03, 0x42, 0x01,
      0x02, 0x5f, 0x20, 0x01, 0x03, 0x95, 0x02, 0x00, 0x80, 0x5f, 0x24, 0x04, 0x20, 0x31, 0x12,
      0x31, 0x7f, 0x49, 0x46, 0xb0, 0x41, 0x04, 0x3a, 0x6a, 0xb9, 0x10, 0xe4, 0x8f, 0x1c, 0xaa,
      0x90, 0xc3, 0xc2, 0x8e, 0x42, 0x0c, 0x23, 0x0d, 0xf9, 0x45, 0x62, 0x90, 0xe2, 0x59, 0x75,
      0x2d, 0x25, 0x3f, 0x8c, 0x68, 0xb9, 0x2c, 0x4a, 0xcd, 0xbd, 0x92, 0xfb, 0x47, 0x5d, 0xcd,
      0x55, 0xf7, 0x06, 0x4f, 0x86, 0x4b, 0x47, 0xcb, 0x3e, 0xc1, 0x7e, 0xdd, 0xc8, 0x57, 0x7f,
      0xd5, 0xe2, 0xfa, 0x86, 0xc6, 0x9d, 0x30, 0x55, 0x6b, 0xe7, 0xa0, 0xf0, 0x01, 0x00, 0x5f,
      0x37, 0x40, 0xc7, 0xdb, 0xb8, 0x6c, 0x0b, 0x79, 0xfa, 0xca, 0xa4, 0xbc, 0x3c, 0x9c, 0x87,
      0xf8, 0x49, 0x8e, 0x22, 0x2b, 0xf4, 0x8f, 0xc4, 0xe0, 0x8f, 0x69, 0xf7, 0x9c, 0x6f, 0xb0,
      0x55, 0x3b, 0x1a, 0xd7, 0x9c, 0x4c, 0xf4, 0x73, 0xf2, 0x74, 0x42, 0x0a, 0x34, 0xac, 0x3f,
      0xfe, 0xaf, 0x1d, 0x9f, 0x6d, 0x70, 0xae, 0x81, 0x44, 0x84, 0x5c, 0x44, 0x4c, 0x0b, 0xe2,
      0xb2, 0xc4, 0x12, 0x14, 0xba, 0x69,
  };
  const uint8_t root_id[] = {1};
  const uint8_t expected_subject[] = {3};
  const TC_SCP11_gp_anchor anchor = {{root_id, sizeof root_id}, {root, sizeof root}, TC_EC_P384};
  const TC_bytes subject = {expected_subject, sizeof expected_subject};
  const TC_bytes wire = {fixture, sizeof fixture};
  uint8_t changed[sizeof fixture];
  TC_ECDSA_workspace workspace;
  TC_work_budget work = {UINT32_MAX};
  TC_SCP11_gp_certificate leaf;
  (void)params;
  (void)data;

  munit_assert_int(
      TC_SCP11_gp_store_authorize(wire, 2, &anchor, subject, 20261207, &workspace, &work, &leaf),
      ==, TC_SCP_OK);
  munit_assert_size(leaf.point.length, ==, 65);
  munit_assert_int(
      TC_SCP11_gp_store_authorize(wire, 1, &anchor, subject, 20261207, &workspace, &work, &leaf),
      ==, TC_SCP_LIMIT);
  memcpy(changed, fixture, sizeof changed);
  changed[sizeof changed - 1] ^= 1;
  munit_assert_int(TC_SCP11_gp_store_authorize((TC_bytes){changed, sizeof changed}, 2, &anchor,
                                               subject, 20261207, &workspace, &work, &leaf),
                   ==, TC_SCP_INVALID);
  const uint32_t first_signature = TC_EC_operation_work(TC_EC_P384, TC_EC_OPERATION_VERIFY);
  work.remaining = first_signature;
  munit_assert_int(
      TC_SCP11_gp_store_authorize(wire, 2, &anchor, subject, 20261207, &workspace, &work, &leaf),
      ==, TC_SCP_LIMIT);
  return MUNIT_OK;
}

static MunitResult scp11_gp_certificate(const MunitParameter params[], void* data)
{
  uint8_t encoded[100] = {0x7f, 0x21, 97,   0x93, 1,    1,    0x42, 1,    2,    0x5f,
                          0x20, 1,    3,    0x95, 2,    0,    0x80, 0x5f, 0x24, 4,
                          0x20, 0x31, 0x12, 0x31, 0x7f, 0x49, 70,   0xb0, 65};
  TC_SCP11_gp_certificate certificate;
  (void)params;
  (void)data;
  memcpy(encoded + 29, sd_static_public, sizeof sd_static_public);
  memcpy(encoded + 94, (const uint8_t[]){0xf0, 1, 0, 0x5f, 0x37, 0}, 6);
  munit_assert_int(TC_SCP11_gp_certificate_parse((TC_bytes){encoded, sizeof encoded}, &certificate),
                   ==, TC_SCP_INVALID);

  uint8_t complete[101];
  memcpy(complete, encoded, sizeof encoded);
  complete[2] = 98;
  complete[99] = 1;
  complete[100] = 0x30;
  munit_assert_int(
      TC_SCP11_gp_certificate_parse((TC_bytes){complete, sizeof complete}, &certificate), ==,
      TC_SCP_OK);
  munit_assert_int(certificate.usage, ==, TC_SCP11_GP_KEY_AGREEMENT);
  munit_assert_ptr_equal(certificate.signed_data.data, complete + 3);
  munit_assert_size(certificate.signed_data.length, ==, 94);
  munit_assert_ptr_equal(certificate.point.data, complete + 29);
  munit_assert_ptr_equal(certificate.signature.data, complete + 100);
  const uint8_t authorization[] = {0xbf, 0x20, 7, 0x8a, 5, 0xa0, 0, 0, 0, 1};
  const size_t key_offset = 24;
  uint8_t with_authorization[sizeof complete + sizeof authorization];
  memcpy(with_authorization, complete, key_offset);
  memcpy(with_authorization + key_offset, authorization, sizeof authorization);
  memcpy(with_authorization + key_offset + sizeof authorization, complete + key_offset,
         sizeof complete - key_offset);
  with_authorization[2] += sizeof authorization;
  munit_assert_int(TC_SCP11_gp_certificate_parse(
                       (TC_bytes){with_authorization, sizeof with_authorization}, &certificate),
                   ==, TC_SCP_OK);
  munit_assert_size(certificate.authorizations.length, ==, sizeof authorization - 3);

  /* Change key agreement (95 02 00 80) to signature verification (95 01 82). */
  const size_t usage_length_offset = 14;
  with_authorization[2]--;
  with_authorization[usage_length_offset] = 1;
  with_authorization[usage_length_offset + 1] = 0x82;
  memmove(with_authorization + usage_length_offset + 2,
          with_authorization + usage_length_offset + 3,
          sizeof with_authorization - usage_length_offset - 3);
  munit_assert_int(TC_SCP11_gp_certificate_parse(
                       (TC_bytes){with_authorization, sizeof with_authorization - 1}, &certificate),
                   ==, TC_SCP_INVALID);

  complete[22] = 0x3f;
  munit_assert_int(
      TC_SCP11_gp_certificate_parse((TC_bytes){complete, sizeof complete}, &certificate), ==,
      TC_SCP_INVALID);
  return MUNIT_OK;
}

static MunitResult scp11_certificate_store(const MunitParameter params[], void* data)
{
  const uint8_t x509[] = {0xbf, 0x21, 6, 0x30, 1, 0, 0x30, 1, 1};
  const uint8_t gp[] = {0xbf, 0x21, 4, 0x7f, 0x21, 1, 0};
  const uint8_t mixed[] = {0xbf, 0x21, 7, 0x30, 1, 0, 0x7f, 0x21, 1, 0};
  const uint8_t empty[] = {0xbf, 0x21, 0};
  TC_SCP11_certificate_store store;
  (void)params;
  (void)data;

  munit_assert_int(TC_SCP11_certificate_store_parse((TC_bytes){x509, sizeof x509}, 2, &store), ==,
                   TC_SCP_OK);
  munit_assert_int(store.format, ==, TC_SCP11_CERTIFICATE_X509);
  munit_assert_size(store.count, ==, 2);
  munit_assert_ptr_equal(store.intermediates.data, x509 + 3);
  munit_assert_size(store.intermediates.length, ==, 3);
  munit_assert_ptr_equal(store.leaf.data, x509 + 6);
  munit_assert_size(store.leaf.length, ==, 3);
  TC_bytes chain[2] = {{NULL, 0}, {NULL, 0}};
  size_t count = 0;
  munit_assert_int(
      TC_SCP11_certificate_store_chain((TC_bytes){x509, sizeof x509}, chain, 1, &count), ==,
      TC_SCP_LIMIT);
  munit_assert_size(count, ==, 0);
  munit_assert_ptr_equal(chain[0].data, NULL);
  munit_assert_int(
      TC_SCP11_certificate_store_chain((TC_bytes){x509, sizeof x509}, chain, 2, &count), ==,
      TC_SCP_OK);
  munit_assert_size(count, ==, 2);
  munit_assert_ptr_equal(chain[0].data, x509 + 3);
  munit_assert_ptr_equal(chain[1].data, x509 + 6);
  munit_assert_int(TC_SCP11_certificate_store_parse((TC_bytes){x509, sizeof x509}, 1, &store), ==,
                   TC_SCP_LIMIT);
  munit_assert_int(TC_SCP11_certificate_store_parse((TC_bytes){mixed, sizeof mixed}, 2, &store), ==,
                   TC_SCP_INVALID);
  munit_assert_int(TC_SCP11_certificate_store_parse((TC_bytes){empty, sizeof empty}, 2, &store), ==,
                   TC_SCP_INVALID);
  munit_assert_int(TC_SCP11_certificate_store_parse((TC_bytes){gp, sizeof gp - 1}, 2, &store), ==,
                   TC_SCP_INVALID);
  munit_assert_int(TC_SCP11_certificate_store_parse((TC_bytes){gp, sizeof gp}, 1, &store), ==,
                   TC_SCP_OK);
  munit_assert_int(store.format, ==, TC_SCP11_CERTIFICATE_GP);
  munit_assert_size(store.intermediates.length, ==, 0);
  munit_assert_ptr_equal(store.leaf.data, gp + 3);
  return MUNIT_OK;
}

static MunitResult scp11_x509_extensions(const MunitParameter params[], void* data)
{
  const uint8_t auth_oid[] = {0x2a, 0x86, 0x48, 0x86, 0xfc, 0x6b, 0x64, 0, 0x0a, 2, 0, 1};
  uint8_t subject_oid[sizeof auth_oid];
  const uint8_t auth[] = {0x04, 9, 0xe3, 7, 0x90, 5, 0xa0, 0, 0, 1, 0x51};
  const uint8_t subject[] = {0x04, 3, 0x11, 0x22, 0x33};
  const uint8_t bad_der[] = {0x04, 0x81, 3, 0x11, 0x22, 0x33};
  TC_SCP11_x509_extension extension;
  (void)params;
  (void)data;
  memcpy(subject_oid, auth_oid, sizeof auth_oid);
  subject_oid[sizeof subject_oid - 1] = 2;
  munit_assert_int(TC_SCP11_x509_extension_parse((TC_bytes){auth_oid, sizeof auth_oid}, 1,
                                                 (TC_bytes){auth, sizeof auth}, &extension),
                   ==, TC_SCP_OK);
  munit_assert_int(extension.kind, ==, TC_SCP11_X509_AUTHORIZATION);
  munit_assert_ptr_equal(extension.authorizations.registry.data, auth + 4);
  munit_assert_int(TC_SCP11_x509_extension_parse((TC_bytes){subject_oid, sizeof subject_oid}, 1,
                                                 (TC_bytes){subject, sizeof subject}, &extension),
                   ==, TC_SCP_OK);
  munit_assert_int(extension.kind, ==, TC_SCP11_X509_SUBJECT_ID);
  munit_assert_ptr_equal(extension.subject_id.data, subject + 2);
  munit_assert_int(TC_SCP11_x509_extension_parse((TC_bytes){subject_oid, sizeof subject_oid}, 0,
                                                 (TC_bytes){subject, sizeof subject}, &extension),
                   ==, TC_SCP_INVALID);
  munit_assert_int(TC_SCP11_x509_extension_parse((TC_bytes){subject_oid, sizeof subject_oid}, 1,
                                                 (TC_bytes){bad_der, sizeof bad_der}, &extension),
                   ==, TC_SCP_INVALID);
  subject_oid[sizeof subject_oid - 1] = 3;
  munit_assert_int(TC_SCP11_x509_extension_parse((TC_bytes){subject_oid, sizeof subject_oid}, 1,
                                                 (TC_bytes){subject, sizeof subject}, &extension),
                   ==, TC_SCP_UNSUPPORTED);
  return MUNIT_OK;
}

static MunitResult scp11_authorization_templates(const MunitParameter params[], void* data)
{
  const uint8_t value[] = {0xe3, 9, 0x90, 5, 0xa0, 0x00, 0x00, 0x01, 0x51,
                           0x99, 0, 0xef, 4, 0x82, 2,    0x01, 0x00};
  const uint8_t duplicate[] = {0xe3, 0, 0xe3, 0};
  const uint8_t overrun[] = {0xe3, 2, 0x90, 5};
  TC_SCP11_authorizations rules;
  (void)params;
  (void)data;
  munit_assert_int(TC_SCP11_authorizations_parse((TC_bytes){value, sizeof value}, &rules), ==,
                   TC_SCP_OK);
  munit_assert_ptr_equal(rules.registry.data, value + 2);
  munit_assert_size(rules.registry.length, ==, 9);
  munit_assert_ptr_equal(rules.system.data, value + 13);
  munit_assert_size(rules.system.length, ==, 4);
  munit_assert_int(TC_SCP11_authorizations_parse((TC_bytes){duplicate, sizeof duplicate}, &rules),
                   ==, TC_SCP_INVALID);
  munit_assert_int(TC_SCP11_authorizations_parse((TC_bytes){overrun, sizeof overrun}, &rules), ==,
                   TC_SCP_INVALID);
  munit_assert_ptr_equal(rules.registry.data, value + 2);
  return MUNIT_OK;
}

static MunitResult scp11_authorization_aid_prefixes(const MunitParameter params[], void* data)
{
  const uint8_t good[] = {0xa0, 0, 0, 1, 0x51, 0x42};
  const uint8_t unrelated[] = {0xa0, 0, 0, 1, 0x52};
  const uint8_t registry[] = {0x90, 5, 0xa0, 0, 0, 1, 0x51, 0x91, 5, 0xa0, 0, 0, 1, 0x52};
  const uint8_t system[] = {0x8e, 5, 0xa0, 0, 0, 1, 0x51};
  const uint8_t malformed[] = {0x90, 5, 0xa0, 0, 0, 1, 0x51, 0x90, 4, 0xa0, 0, 0, 1};
  TC_SCP11_authorizations rules = {{registry, sizeof registry}, {system, sizeof system}};
  const TC_bytes aid = {good, sizeof good};
  (void)params;
  (void)data;
  munit_assert_int(TC_SCP11_authorizations_match_aid(&rules, TC_SCP11_AID_APPLICATION, aid), ==,
                   TC_SCP_OK);
  munit_assert_int(TC_SCP11_authorizations_match_aid(&rules, TC_SCP11_AID_LOAD_FILE, aid), ==,
                   TC_SCP_INVALID);
  munit_assert_int(TC_SCP11_authorizations_match_aid(&rules, TC_SCP11_AID_LOAD_FILE,
                                                     (TC_bytes){unrelated, sizeof unrelated}),
                   ==, TC_SCP_OK);
  munit_assert_int(TC_SCP11_authorizations_match_aid(&rules, TC_SCP11_AID_DELETE, aid), ==,
                   TC_SCP_OK);
  munit_assert_int(TC_SCP11_authorizations_match_aid(&rules, TC_SCP11_AID_UPGRADE, aid), ==,
                   TC_SCP_INVALID);
  rules.registry = (TC_bytes){malformed, sizeof malformed};
  munit_assert_int(TC_SCP11_authorizations_match_aid(&rules, TC_SCP11_AID_APPLICATION, aid), ==,
                   TC_SCP_INVALID);
  return MUNIT_OK;
}

static MunitResult scp11_authorization_privileges(const MunitParameter params[], void* data)
{
  const uint8_t registry[] = {0xc5, 3, 0x80, 0x20, 0x01};
  const uint8_t malformed[] = {0xc5, 2, 0x80, 0x20};
  const uint8_t duplicate[] = {0xc5, 3, 0x80, 0x20, 0x01, 0xc5, 3, 0x80, 0x20, 0x01};
  const uint8_t allowed[] = {0x80, 0x00, 0x01};
  const uint8_t denied[] = {0x80, 0x10, 0x00};
  TC_SCP11_authorizations rules = {{registry, sizeof registry}, {NULL, 0}};
  const TC_bytes requested = {allowed, sizeof allowed};
  (void)params;
  (void)data;

  munit_assert_int(TC_SCP11_authorizations_check_privileges(&rules, requested), ==, TC_SCP_OK);
  munit_assert_int(
      TC_SCP11_authorizations_check_privileges(&rules, (TC_bytes){denied, sizeof denied}), ==,
      TC_SCP_INVALID);
  rules.registry = (TC_bytes){NULL, 0};
  munit_assert_int(TC_SCP11_authorizations_check_privileges(&rules, requested), ==, TC_SCP_INVALID);
  rules.registry = (TC_bytes){malformed, sizeof malformed};
  munit_assert_int(TC_SCP11_authorizations_check_privileges(&rules, requested), ==, TC_SCP_INVALID);
  const uint8_t mandated_dap[] = {0xc5, 3, 0xc1, 0x00, 0x00};
  const uint8_t optional_dap[] = {0xc0, 0x00, 0x00};
  rules.registry = (TC_bytes){mandated_dap, sizeof mandated_dap};
  munit_assert_int(TC_SCP11_authorizations_check_privileges(
                       &rules, (TC_bytes){optional_dap, sizeof optional_dap}),
                   ==, TC_SCP_INVALID);
  munit_assert_int(
      TC_SCP11_authorizations_check_privileges(&rules, (TC_bytes){mandated_dap + 2, 3}), ==,
      TC_SCP_OK);
  rules.registry = (TC_bytes){duplicate, sizeof duplicate};
  munit_assert_int(TC_SCP11_authorizations_check_privileges(&rules, requested), ==, TC_SCP_INVALID);
  return MUNIT_OK;
}

static MunitResult scp11_authorization_memory(const MunitParameter params[], void* data)
{
  const uint8_t system[] = {0x82, 2, 0x01, 0x00, 0x83, 4, 0x00, 0x01, 0x00, 0x00};
  const uint8_t malformed[] = {0x82, 1, 0xff};
  const uint8_t duplicate[] = {0x82, 2, 0x01, 0x00, 0x82, 2, 0x01, 0x00};
  TC_SCP11_authorizations rules = {{NULL, 0}, {system, sizeof system}};
  const uint32_t at_limit = 256;
  const uint32_t over_limit = 257;
  (void)params;
  (void)data;

  munit_assert_int(
      TC_SCP11_authorizations_check_memory(&rules, TC_SCP11_MEMORY_VOLATILE, &at_limit), ==,
      TC_SCP_OK);
  munit_assert_int(
      TC_SCP11_authorizations_check_memory(&rules, TC_SCP11_MEMORY_VOLATILE, &over_limit), ==,
      TC_SCP_INVALID);
  munit_assert_int(
      TC_SCP11_authorizations_check_memory(&rules, TC_SCP11_MEMORY_NONVOLATILE, &over_limit), ==,
      TC_SCP_OK);
  munit_assert_int(TC_SCP11_authorizations_check_memory(&rules, TC_SCP11_MEMORY_NONVOLATILE, NULL),
                   ==, TC_SCP_INVALID);
  rules.system = (TC_bytes){malformed, sizeof malformed};
  munit_assert_int(
      TC_SCP11_authorizations_check_memory(&rules, TC_SCP11_MEMORY_VOLATILE, &at_limit), ==,
      TC_SCP_INVALID);
  rules.system = (TC_bytes){duplicate, sizeof duplicate};
  munit_assert_int(
      TC_SCP11_authorizations_check_memory(&rules, TC_SCP11_MEMORY_VOLATILE, &at_limit), ==,
      TC_SCP_INVALID);
  rules.system = (TC_bytes){NULL, 0};
  munit_assert_int(TC_SCP11_authorizations_check_memory(&rules, TC_SCP11_MEMORY_NONVOLATILE, NULL),
                   ==, TC_SCP_OK);
  return MUNIT_OK;
}

static MunitResult scp11_store_data_authorizations(const MunitParameter params[], void* data)
{
  const uint8_t system[] = {0x8b, 4, 0x00, 0xde, 0x00, 0xa6, 0x8c, 3, 0x7f, 0x49, 0x53};
  const uint8_t dgi[] = {0x00, 0xde, 1, 0x01, 0x00, 0xa6, 1, 0x02};
  const uint8_t tlv[] = {0x7f, 0x49, 0, 0x53, 1, 0xab};
  const uint8_t unknown[] = {0x7f, 0x49, 0, 0x54, 1, 0xab};
  const uint8_t malformed_rules[] = {0x8c, 2, 0x53, 0x7f};
  TC_SCP11_authorizations rules = {{NULL, 0}, {system, sizeof system}};
  (void)params;
  (void)data;
  munit_assert_int(TC_SCP11_authorizations_store_data(&rules, TC_SCP11_STORE_DATA_DGI,
                                                      (TC_bytes){dgi, sizeof dgi}),
                   ==, TC_SCP_OK);
  munit_assert_int(TC_SCP11_authorizations_store_data(&rules, TC_SCP11_STORE_DATA_TLV,
                                                      (TC_bytes){tlv, sizeof tlv}),
                   ==, TC_SCP_OK);
  munit_assert_int(TC_SCP11_authorizations_store_data(&rules, TC_SCP11_STORE_DATA_TLV,
                                                      (TC_bytes){unknown, sizeof unknown}),
                   ==, TC_SCP_INVALID);
  munit_assert_int(TC_SCP11_authorizations_store_data(&rules, TC_SCP11_STORE_DATA_DGI,
                                                      (TC_bytes){dgi, sizeof dgi - 1}),
                   ==, TC_SCP_INVALID);
  rules.system = (TC_bytes){malformed_rules, sizeof malformed_rules};
  munit_assert_int(TC_SCP11_authorizations_store_data(&rules, TC_SCP11_STORE_DATA_TLV,
                                                      (TC_bytes){tlv + 3, sizeof tlv - 3}),
                   ==, TC_SCP_INVALID);
  return MUNIT_OK;
}

static MunitResult scp11_implementation_options(const MunitParameter params[], void* data)
{
  TC_SCP11_implementation options;
  const uint8_t single[] = {0x02};
  const uint8_t extended[] = {0xfb, 0x07};
  const uint8_t reserved[] = {0x81, 0x08};
  const uint8_t no_variant[] = {0x08};
  (void)params;
  (void)data;

  munit_assert_int(TC_SCP11_implementation_parse((TC_bytes){single, sizeof single}, &options), ==,
                   TC_SCP_OK);
  munit_assert_int(options.mode, ==, TC_SCP03_S8);
  munit_assert_int(options.variants, ==, TC_SCP11_SUPPORT_B);
  munit_assert_int(options.capabilities, ==, TC_SCP11_GP_CERTIFICATES);

  munit_assert_int(TC_SCP11_implementation_parse((TC_bytes){extended, sizeof extended}, &options),
                   ==, TC_SCP_OK);
  munit_assert_int(options.mode, ==, TC_SCP03_S16);
  munit_assert_int(options.variants, ==,
                   TC_SCP11_SUPPORT_A | TC_SCP11_SUPPORT_B | TC_SCP11_SUPPORT_C);
  munit_assert_int(options.capabilities, ==,
                   TC_SCP11_CERTIFICATE_CHAIN | TC_SCP11_BF20_A | TC_SCP11_BF20_C |
                       TC_SCP11_X509_CERTIFICATES);

  munit_assert_int(TC_SCP11_implementation_parse((TC_bytes){extended, 1}, &options), ==,
                   TC_SCP_INVALID);
  munit_assert_int(TC_SCP11_implementation_parse((TC_bytes){reserved, sizeof reserved}, &options),
                   ==, TC_SCP_UNSUPPORTED);
  munit_assert_int(
      TC_SCP11_implementation_parse((TC_bytes){no_variant, sizeof no_variant}, &options), ==,
      TC_SCP_INVALID);
  const uint8_t invalid[][2] = {
      {0x82, 0x04}, /* No supported certificate format. */
      {0xa2, 0x00}, /* BF20 for SCP11c without SCP11c. */
      {0x82, 0x01}, /* BF20 for SCP11a without SCP11a. */
  };
  for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; ++i) {
    munit_assert_int(
        TC_SCP11_implementation_parse((TC_bytes){invalid[i], sizeof invalid[i]}, &options), ==,
        TC_SCP_INVALID);
    munit_assert_int(options.variants, ==, 0);
  }
  return MUNIT_OK;
}

static void check_command_lengths(TC_SCP11_auth_parameters identified, TC_bytes point)
{
  TC_SCP11_auth_command decoded_command;
  size_t written, crt_length;
  /* Exercise both long-form boundaries and the one-octet identifier limit. */
  uint8_t identifier[256] = {0};
  uint8_t encoded[640];
  const size_t lengths[] = {127, 128, 255};
  identified.key_version = 0;
  for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; ++i) {
    const size_t n = lengths[i];
    identified.host_id = (TC_bytes){identifier, n};
    identified.ca_klcc_id = (TC_bytes){identifier, n};
    size_t total, crt;
    munit_assert_int(TC_SCP11_auth_command_data(TC_EC_P256, &identified, point,
                                                (TC_buffer){NULL, 0}, &total, &crt),
                     ==, TC_SCP_OK);
    munit_assert_size(crt, ==, 4 + 13 + 2 * (n + (n < 128 ? 2 : 3)));
    munit_assert_size(total, ==, crt + 3 + point.length);
    munit_assert_size(total, <=, sizeof encoded);
    memset(encoded, 0xa5, sizeof encoded);
    size_t actual = 0, actual_crt = 0;
    munit_assert_int(TC_SCP11_auth_command_data(TC_EC_P256, &identified, point,
                                                (TC_buffer){encoded, total - 1}, &actual,
                                                &actual_crt),
                     ==, TC_SCP_LIMIT);
    munit_assert_uint8(encoded[0], ==, 0xa5);
    munit_assert_int(TC_SCP11_auth_command_data(TC_EC_P256, &identified, point,
                                                (TC_buffer){encoded, total}, &actual, &actual_crt),
                     ==, TC_SCP_OK);
    munit_assert_size(actual, ==, total);
    munit_assert_size(actual_crt, ==, crt);
    munit_assert_int(
        TC_SCP11_auth_command_parse(TC_EC_P256, 0, (TC_bytes){encoded, total}, &decoded_command),
        ==, TC_SCP_OK);
    munit_assert_size(decoded_command.parameters.host_id.length, ==, n);
    munit_assert_size(decoded_command.parameters.ca_klcc_id.length, ==, n);
  }
  identified.host_id.length = sizeof identifier;
  munit_assert_int(TC_SCP11_auth_command_data(TC_EC_P256, &identified, point,
                                              (TC_buffer){encoded, sizeof encoded}, &written,
                                              &crt_length),
                   ==, TC_SCP_LIMIT);
}

static MunitResult scp11_x963_and_receipt_kat(const MunitParameter params[], void* data)
{
  uint8_t key_data[80];
  uint8_t receipt[16];
  uint8_t command[83];
  size_t written = 0;
  size_t crt_length = 0;
  const TC_SCP11_auth_parameters parameters = {TC_SCP11_A, 0x3c, 16, 0x11, {NULL, 0}, {NULL, 0}};
  (void)params;
  (void)data;
  const TC_bytes point = {oce_ephemeral_public, sizeof oce_ephemeral_public};
  const TC_buffer output = {command, sizeof command};
  memset(command, 0xa5, sizeof command);
  munit_assert_int(TC_SCP11_auth_command_data(TC_EC_P256, &parameters, (TC_bytes){NULL, 0}, output,
                                              &written, &crt_length),
                   ==, TC_SCP_INVALID);
  munit_assert_int(
      TC_SCP11_auth_command_data(TC_EC_P192, &parameters, point, output, &written, &crt_length), ==,
      TC_SCP_UNSUPPORTED);
  munit_assert_int(
      TC_SCP11_auth_command_data(TC_EC_P384, &parameters, point, output, &written, &crt_length), ==,
      (TC_SCP11_CURVE_MASK & TC_EC_CURVE_P384_BIT) ? TC_SCP_INVALID : TC_SCP_UNSUPPORTED);
  munit_assert_uint8(command[0], ==, 0xa5);
  munit_assert_size(written, ==, 0);
  munit_assert_size(crt_length, ==, 0);
  munit_assert_int(
      TC_SCP11_auth_command_data(TC_EC_P256, &parameters,
                                 (TC_bytes){oce_ephemeral_public, sizeof oce_ephemeral_public},
                                 (TC_buffer){command, sizeof command - 1}, &written, &crt_length),
      ==, TC_SCP_LIMIT);
  munit_assert_int(
      TC_SCP11_auth_command_data(TC_EC_P256, &parameters,
                                 (TC_bytes){oce_ephemeral_public, sizeof oce_ephemeral_public},
                                 (TC_buffer){command, sizeof command}, &written, &crt_length),
      ==, TC_SCP_OK);
  munit_assert_size(crt_length, ==, sizeof mutual_authenticate_crt);
  munit_assert_size(written, ==, sizeof command);
  munit_assert_memory_equal(crt_length, mutual_authenticate_crt, command);
  munit_assert_memory_equal(3, ((uint8_t[]){0x5f, 0x49, 0x41}), command + crt_length);
  munit_assert_memory_equal(sizeof oce_ephemeral_public, oce_ephemeral_public,
                            command + crt_length + 3);
  TC_SCP11_auth_command decoded_command;
  munit_assert_int(
      TC_SCP11_auth_command_parse(TC_EC_P256, 0x11, (TC_bytes){command, written}, &decoded_command),
      ==, TC_SCP_OK);
  munit_assert_int(decoded_command.parameters.variant, ==, TC_SCP11_A);
  munit_assert_int(decoded_command.parameters.key_usage, ==, 0x3c);
  munit_assert_ptr_equal(decoded_command.crt.data, command);
  munit_assert_size(decoded_command.crt.length, ==, crt_length);
  munit_assert_ptr_equal(decoded_command.oce_ephemeral_public.data, command + crt_length + 3);
  munit_assert_int(TC_SCP11_auth_command_parse(TC_EC_P256, 0x11, (TC_bytes){command, written - 1},
                                               &decoded_command),
                   ==, TC_SCP_INVALID);
  command[5] |= 0x04;
  munit_assert_int(
      TC_SCP11_auth_command_parse(TC_EC_P256, 0x11, (TC_bytes){command, written}, &decoded_command),
      ==, TC_SCP_INVALID);
  command[5] &= (uint8_t)(UINT8_MAX ^ 0x04u);
  check_command_lengths(parameters, point);
  TC_SCP11_auth_parameters invalid = parameters;
  invalid.key_usage = 0x1c;
  munit_assert_int(
      TC_SCP11_auth_command_data(TC_EC_P256, &invalid,
                                 (TC_bytes){oce_ephemeral_public, sizeof oce_ephemeral_public},
                                 (TC_buffer){command, sizeof command}, &written, &crt_length),
      ==, TC_SCP_INVALID);
  invalid = parameters;
  invalid.key_version = 0;
  munit_assert_int(
      TC_SCP11_auth_command_data(TC_EC_P256, &invalid,
                                 (TC_bytes){oce_ephemeral_public, sizeof oce_ephemeral_public},
                                 (TC_buffer){command, sizeof command}, &written, &crt_length),
      ==, TC_SCP_INVALID);
  munit_assert_memory_equal(crt_length, mutual_authenticate_crt, command);
  munit_assert_int(TC_SCP11_x963_sha256((TC_bytes){shared_secret, sizeof shared_secret},
                                        (TC_bytes){shared_info, sizeof shared_info},
                                        (TC_buffer){key_data, sizeof key_data}),
                   ==, TC_SCP_OK);
  munit_assert_memory_equal(sizeof expected_key_data, expected_key_data, key_data);
  memset(receipt, 0xa5, sizeof receipt);
  const TC_buffer outputs[] = {{NULL, 1}, {NULL, 0}, {receipt, sizeof receipt - 1}};
  const TC_SCP_result results[] = {TC_SCP_ARGUMENT, TC_SCP_LIMIT, TC_SCP_LIMIT};
  for (size_t i = 0; i < sizeof outputs / sizeof outputs[0]; ++i) {
    munit_assert_int(
        TC_SCP11_receipt((TC_bytes){key_data, 16},
                         (TC_bytes){mutual_authenticate_crt, sizeof mutual_authenticate_crt},
                         (TC_bytes){oce_ephemeral_public, sizeof oce_ephemeral_public},
                         (TC_bytes){sd_ephemeral_public, sizeof sd_ephemeral_public}, outputs[i]),
        ==, results[i]);
    for (size_t j = 0; j < sizeof receipt; ++j)
      munit_assert_uint8(receipt[j], ==, 0xa5);
  }
  munit_assert_int(
      TC_SCP11_receipt((TC_bytes){key_data, 16},
                       (TC_bytes){mutual_authenticate_crt, sizeof mutual_authenticate_crt},
                       (TC_bytes){oce_ephemeral_public, sizeof oce_ephemeral_public},
                       (TC_bytes){sd_ephemeral_public, sizeof sd_ephemeral_public},
                       (TC_buffer){receipt, sizeof receipt}),
      ==, TC_SCP_OK);
  munit_assert_memory_equal(sizeof expected_receipt, expected_receipt, receipt);
  uint8_t response[86];
  TC_SCP11_auth_response decoded;
  const TC_buffer destination = {response, sizeof response};
  const TC_bytes sd_point = {sd_ephemeral_public, sizeof sd_ephemeral_public};
  const TC_bytes tag = {receipt, sizeof receipt};
  const TC_bytes empty = {NULL, 0};
  memset(response, 0xa5, sizeof response);
  written = 0;
  munit_assert_int(TC_SCP11_auth_response_data(TC_EC_P256, empty, tag, destination, &written), ==,
                   TC_SCP_INVALID);
  munit_assert_size(written, ==, 0);
  munit_assert_int(TC_SCP11_auth_response_data(TC_EC_P256, sd_point, empty, destination, &written),
                   ==, TC_SCP_INVALID);
  munit_assert_size(written, ==, 0);
  for (size_t i = 0; i < sizeof response; ++i)
    munit_assert_uint8(response[i], ==, 0xa5);
  munit_assert_int(TC_SCP11_auth_response_data(TC_EC_P256, sd_point, tag, destination, &written),
                   ==, TC_SCP_OK);
  munit_assert_size(written, ==, sizeof response);
  munit_assert_memory_equal(3, ((uint8_t[]){0x5f, 0x49, 0x41}), response);
  munit_assert_memory_equal(2, ((uint8_t[]){0x86, 0x10}), response + 68);
  munit_assert_int(
      TC_SCP11_auth_response_parse(TC_EC_P256, (TC_bytes){response, sizeof response}, &decoded), ==,
      TC_SCP_OK);
  munit_assert_ptr_equal(decoded.sd_public.data, response + 3);
  munit_assert_ptr_equal(decoded.receipt.data, response + 70);
  munit_assert_int(
      TC_SCP11_receipt_verify((TC_bytes){key_data, 16}, (TC_bytes){command, crt_length},
                              (TC_bytes){oce_ephemeral_public, sizeof oce_ephemeral_public},
                              decoded.sd_public, decoded.receipt),
      ==, TC_SCP_OK);
  munit_assert_int(
      TC_SCP11_auth_response_parse(TC_EC_P256, (TC_bytes){response, sizeof response - 1}, &decoded),
      ==, TC_SCP_INVALID);
  response[68] = 0x87;
  munit_assert_int(
      TC_SCP11_auth_response_parse(TC_EC_P256, (TC_bytes){response, sizeof response}, &decoded), ==,
      TC_SCP_INVALID);
  receipt[0] ^= 1u;
  munit_assert_int(
      TC_SCP11_receipt_verify((TC_bytes){key_data, 16},
                              (TC_bytes){mutual_authenticate_crt, sizeof mutual_authenticate_crt},
                              (TC_bytes){oce_ephemeral_public, sizeof oce_ephemeral_public},
                              (TC_bytes){sd_ephemeral_public, sizeof sd_ephemeral_public},
                              (TC_bytes){receipt, sizeof receipt}),
      ==, TC_SCP_INVALID);
  return MUNIT_OK;
}

static MunitResult scp11_shared_info_encoding(const MunitParameter params[], void* data)
{
  const uint8_t host[] = {0x11, 0x22};
  const uint8_t card[] = {0x33};
  const uint8_t image[] = {0x44, 0x55};
  const uint8_t expected_ab[] = {0x3c, 0x88, 16, 2, 0x11, 0x22, 1, 0x33, 2, 0x44, 0x55};
  const uint8_t expected_c[] = {0x3c, 0x88, 16, 2, 0x11, 0x22, 1, 0x33};
  const TC_bytes empty = {NULL, 0};
  const TC_bytes sin_or_group = {card, sizeof card};
  const TC_bytes sdin = {image, sizeof image};
  TC_SCP11_auth_parameters auth = {TC_SCP11_A, 0x3c, 16, 0x11, {NULL, 0}, {NULL, 0}};
  uint8_t output[sizeof expected_ab];
  size_t written = 0;
  (void)params;
  (void)data;

  size_t required = 0;
  munit_assert_int(TC_SCP11_handshake_scratch_size(TC_EC_P256, TC_SCP11_A, 0, 0, 0, &required), ==,
                   TC_SCP_OK);
  munit_assert_size(required, >=, 64);
  munit_assert_int(TC_SCP11_shared_info_encode(&auth, empty, empty,
                                               (TC_buffer){output, sizeof output}, &written),
                   ==, TC_SCP_OK);
  munit_assert_size(written, ==, sizeof shared_info);
  munit_assert_memory_equal(written, shared_info, output);
  auth.host_id = (TC_bytes){host, sizeof host};
  munit_assert_int(TC_SCP11_shared_info_encode(&auth, sin_or_group, empty,
                                               (TC_buffer){output, sizeof output}, &written),
                   ==, TC_SCP_INVALID);
  munit_assert_int(TC_SCP11_shared_info_encode(&auth, sin_or_group, sdin,
                                               (TC_buffer){output, sizeof output}, &written),
                   ==, TC_SCP_OK);
  munit_assert_size(written, ==, sizeof expected_ab);
  munit_assert_memory_equal(written, expected_ab, output);
  auth.variant = TC_SCP11_C;
  munit_assert_int(TC_SCP11_shared_info_encode(&auth, sin_or_group, sdin,
                                               (TC_buffer){output, sizeof output}, &written),
                   ==, TC_SCP_INVALID);
  munit_assert_int(TC_SCP11_shared_info_encode(&auth, sin_or_group, empty,
                                               (TC_buffer){output, sizeof output}, &written),
                   ==, TC_SCP_OK);
  munit_assert_size(written, ==, sizeof expected_c);
  munit_assert_memory_equal(written, expected_c, output);
  return MUNIT_OK;
}

#if SCP11_WIDE_CURVES
static MunitResult scp11a_wide_curve_key_agreement(const MunitParameter params[], void* data)
{
  const TC_SCP11_auth_parameters auth = {TC_SCP11_A, 0x3c, 16, 0x11, {NULL, 0}, {NULL, 0}};
  const uint8_t scalar_values[] = {3, 5, 7, 11};
  const TC_bytes empty = {0};
  uint8_t info[sizeof shared_info];
  size_t info_length;
  (void)params;
  (void)data;
  munit_assert_int(TC_SCP11_shared_info_encode(&auth, empty, empty, (TC_buffer){info, sizeof info},
                                               &info_length),
                   ==, TC_SCP_OK);

  munit_assert_size(sizeof wide_curve_vectors / sizeof wide_curve_vectors[0], ==, 3);
  unsigned tested[2] = {0};
  for (size_t i = 0; i < sizeof wide_curve_vectors / sizeof wide_curve_vectors[0]; ++i) {
    const unsigned bit = wide_curve_vectors[i].bit;
    if (!(SCP11_WIDE_CURVES & bit))
      continue;
    const size_t width = wide_curve_vectors[i].scalar_width;
    const size_t point_length = 2 * width + 1;
    uint8_t scalars[4][66] = {{0}};
    for (size_t key = 0; key < sizeof scalar_values; ++key)
      scalars[key][width - 1] = scalar_values[key];

    for (size_t local = 0; local <= 2; local += 2) {
      if ((local == 0 && !TC_SCP11_ENABLE_HOST) || (local == 2 && !TC_SCP11_ENABLE_CARD))
        continue;
      const size_t peer = 2 - local;
      uint8_t key_data[5][16];
      uint8_t scratch[132];
      uint8_t receipt[16];
      TC_EC_workspace workspace;
      TC_work_budget work = {UINT32_MAX};
      TC_SCP11_session_keys keys;
      const TC_SCP11_key_agreement_request request = {
          .variant = TC_SCP11_A,
          .role = local == 0 ? TC_SCP_ROLE_HOST : TC_SCP_ROLE_CARD,
          .curve = wide_curve_vectors[i].curve,
          .local_static_private = {scalars[local], width},
          .local_ephemeral_private = {scalars[local + 1], width},
          .peer_static_public = {wide_curve_vectors[i].points[peer], point_length},
          .peer_ephemeral_public = {wide_curve_vectors[i].points[peer + 1], point_length},
          .shared_info = {info, info_length},
      };
      munit_assert_int(
          TC_SCP11_session_keys_init(&keys, (TC_buffer){key_data[0], 16},
                                     (TC_buffer){key_data[1], 16}, (TC_buffer){key_data[2], 16},
                                     (TC_buffer){key_data[3], 16}, (TC_buffer){key_data[4], 16}),
          ==, TC_SCP_OK);
      munit_assert_int(TC_SCP11_session_keys_derive(&request, &keys, &workspace, &work,
                                                    (TC_buffer){scratch, sizeof scratch}),
                       ==, TC_SCP_OK);
      munit_assert_memory_equal(sizeof key_data, wide_curve_vectors[i].key_data, key_data);
      munit_assert_int(
          TC_SCP11_receipt((TC_bytes){key_data[0], 16},
                           (TC_bytes){mutual_authenticate_crt, sizeof mutual_authenticate_crt},
                           (TC_bytes){wide_curve_vectors[i].points[1], point_length},
                           (TC_bytes){wide_curve_vectors[i].points[3], point_length},
                           (TC_buffer){receipt, sizeof receipt}),
          ==, TC_SCP_OK);
      munit_assert_memory_equal(sizeof receipt, wide_curve_vectors[i].receipt, receipt);
      TC_SCP11_session_keys_clear(&keys);
      munit_assert_uint(tested[local / 2] & bit, ==, 0);
      tested[local / 2] |= bit;
    }
  }
  munit_assert_uint(tested[0], ==, TC_SCP11_ENABLE_HOST ? SCP11_WIDE_CURVES : 0);
  munit_assert_uint(tested[1], ==, TC_SCP11_ENABLE_CARD ? SCP11_WIDE_CURVES : 0);
  return MUNIT_OK;
}
#endif

#if SCP11_P256_HOST && TC_SCP11_ENABLE_A
static MunitResult scp11a_key_agreement_kat(const MunitParameter params[], void* data)
{
  uint8_t receipt[16], enc[16], mac[16], rmac[16], dek[16], scratch[64];
  const TC_SCP11_auth_parameters auth = {TC_SCP11_A, 0x3c, 16, 0x11, {NULL, 0}, {NULL, 0}};
  uint8_t derived_info[sizeof shared_info];
  size_t info_length = 0;
  TC_SCP11_session_keys keys;
  TC_EC_workspace workspace;
  TC_work_budget work = {UINT32_MAX};
  (void)params;
  (void)data;
  munit_assert_int(TC_SCP11_shared_info_encode(&auth, (TC_bytes){NULL, 0}, (TC_bytes){NULL, 0},
                                               (TC_buffer){derived_info, sizeof derived_info},
                                               &info_length),
                   ==, TC_SCP_OK);
  munit_assert_int(
      TC_SCP11_session_keys_init(&keys, (TC_buffer){(uint8_t*)&keys, sizeof receipt},
                                 (TC_buffer){enc, sizeof enc}, (TC_buffer){mac, sizeof mac},
                                 (TC_buffer){rmac, sizeof rmac}, (TC_buffer){dek, sizeof dek}),
      ==, TC_SCP_ARGUMENT);
  munit_assert_int(
      TC_SCP11_session_keys_init(&keys, (TC_buffer){receipt, sizeof receipt},
                                 (TC_buffer){enc, sizeof enc}, (TC_buffer){mac, sizeof mac},
                                 (TC_buffer){rmac, sizeof rmac}, (TC_buffer){dek, sizeof dek}),
      ==, TC_SCP_OK);
  TC_SCP11_key_agreement_request request = {
      .variant = TC_SCP11_A,
      .role = TC_SCP_ROLE_HOST,
      .curve = TC_EC_P256,
      .local_static_private = (TC_bytes){oce_static_private, sizeof oce_static_private},
      .local_ephemeral_private = (TC_bytes){oce_ephemeral_private, sizeof oce_ephemeral_private},
      .peer_static_public = (TC_bytes){sd_static_public, sizeof sd_static_public},
      .peer_ephemeral_public = (TC_bytes){sd_ephemeral_public, sizeof sd_ephemeral_public},
      .shared_info = (TC_bytes){derived_info, info_length}};
  munit_assert_int(TC_SCP11_session_keys_derive(&request, &keys, &workspace, &work,
                                                (TC_buffer){scratch, sizeof scratch}),
                   ==, TC_SCP_OK);
  munit_assert_memory_equal(16, expected_key_data, receipt);
  munit_assert_memory_equal(16, expected_key_data + 16, enc);
  munit_assert_memory_equal(16, expected_key_data + 32, mac);
  munit_assert_memory_equal(16, expected_key_data + 48, rmac);
  munit_assert_memory_equal(16, expected_key_data + 64, dek);
  munit_assert_memory_equal(sizeof scratch, (uint8_t[64]){0}, scratch);
  munit_assert_int(TC_SCP11_session_keys_derive(NULL, &keys, &workspace, &work,
                                                (TC_buffer){scratch, sizeof scratch}),
                   ==, TC_SCP_ARGUMENT);
  munit_assert_int(TC_SCP11_session_keys_derive(&request, &keys, &workspace, &work,
                                                (TC_buffer){(uint8_t*)&request, sizeof request}),
                   ==, TC_SCP_ARGUMENT);
  request.shared_info = (TC_bytes){scratch, sizeof shared_info};
  munit_assert_int(TC_SCP11_session_keys_derive(&request, &keys, &workspace, &work,
                                                (TC_buffer){scratch, sizeof scratch}),
                   ==, TC_SCP_ARGUMENT);
  munit_assert_memory_equal(16, expected_key_data, receipt);
  uint8_t command[83], response[86], handshake_scratch[67];
  size_t command_length, response_length, crt_length;
  const TC_bytes trusted_key = {sd_static_public, sizeof sd_static_public};
  const TC_bytes static_private = {oce_static_private, sizeof oce_static_private};
  const TC_bytes ephemeral_private = {oce_ephemeral_private, sizeof oce_ephemeral_private};
  const TC_bytes empty = {NULL, 0};
  munit_assert_int(TC_SCP11_auth_command_data(
                       TC_EC_P256, &auth,
                       (TC_bytes){oce_ephemeral_public, sizeof oce_ephemeral_public},
                       (TC_buffer){command, sizeof command}, &command_length, &crt_length),
                   ==, TC_SCP_OK);
  munit_assert_int(TC_SCP11_auth_response_data(
                       TC_EC_P256, (TC_bytes){sd_ephemeral_public, sizeof sd_ephemeral_public},
                       (TC_bytes){expected_receipt, sizeof expected_receipt},
                       (TC_buffer){response, sizeof response}, &response_length),
                   ==, TC_SCP_OK);
  TC_SCP11_configuration configuration = {
      .curve = TC_EC_P256, .key_version = 0x11, .sin_or_group = empty, .sdin = empty};
  const TC_SCP11_host_confirm_request confirmation = {
      .command = {command, command_length},
      .response = {response, response_length},
      .trusted_sd_public = trusted_key,
      .local_static_private = static_private,
      .local_ephemeral_private = ephemeral_private,
  };
  const TC_buffer handshake_output = {handshake_scratch, sizeof handshake_scratch};
  munit_assert_int(
      TC_SCP11_host_confirm(NULL, &confirmation, &keys, &workspace, &work, handshake_output, NULL),
      ==, TC_SCP_ARGUMENT);
  munit_assert_int(
      TC_SCP11_host_confirm(&configuration, &confirmation, &keys, &workspace, &work,
                            (TC_buffer){(uint8_t*)&configuration, sizeof configuration}, NULL),
      ==, TC_SCP_ARGUMENT);
  munit_assert_memory_equal(16, expected_key_data, receipt);
  for (unsigned attempt = 0; attempt < 2; ++attempt) {
    TC_bytes verified = {NULL, 0};
    munit_assert_int(TC_SCP11_host_confirm(&configuration, &confirmation, &keys, &workspace, &work,
                                           handshake_output, &verified),
                     ==, (attempt == 0 ? TC_SCP_OK : TC_SCP_INVALID));
    if (attempt == 0) {
      munit_assert_ptr_equal(verified.data, response + response_length - sizeof expected_receipt);
      munit_assert_size(verified.length, ==, sizeof expected_receipt);
      munit_assert_memory_equal(sizeof expected_receipt, verified.data, expected_receipt);
    } else {
      munit_assert_null(verified.data);
      munit_assert_size(verified.length, ==, 0);
    }
    munit_assert_memory_equal(16, ((uint8_t[16]){0}), receipt);
    munit_assert_memory_equal(16, (attempt == 0 ? expected_key_data + 16 : (uint8_t[16]){0}), enc);
    if (attempt == 0) {
      uint64_t storage[32];
      uint8_t protected_data[32];
      const uint8_t list_packages[] = {0x4f, 0x00};
      const uint8_t expected[] = {0xe1, 0xee, 0x3a, 0x92, 0xef, 0x45, 0x55, 0x1e,
                                  0x84, 0x64, 0xa2, 0x52, 0xf9, 0x97, 0x23, 0x0d,
                                  0xc4, 0xe8, 0x4f, 0x41, 0xba, 0x69, 0x24, 0x05};
      const TC_buffer session = {(uint8_t*)storage, sizeof storage};
      const TC_SCP_command clear = {0x80, 0xf2, 0x20, 0x00, {list_packages, sizeof list_packages}};
      TC_SCP_command protected_command;
      size_t protected_length;
      munit_assert_int(
          TC_SCP11_messaging_init(session, TC_SCP_ROLE_HOST, TC_SCP03_S8, &auth, &keys,
                                  (TC_bytes){expected_receipt, sizeof expected_receipt}),
          ==, TC_SCP_OK);
      size_t required = 0;
      munit_assert_int(TC_SCP11_message_capacity(session, TC_SCP_COMMAND_PROTECT, 0,
                                                 clear.data.length, &required),
                       ==, TC_SCP_OK);
      munit_assert_size(required, ==, sizeof expected);
      uint32_t protected_ne = 0;
      munit_assert_int(TC_SCP11_session_response_ne(session, 32, &protected_ne), ==, TC_SCP_OK);
      munit_assert_uint32(protected_ne, >, 32);
      munit_assert_int(TC_SCP11_session_command_protect(
                           session, clear, (TC_buffer){protected_data, sizeof protected_data},
                           &protected_command, &protected_length),
                       ==, TC_SCP_OK);
      munit_assert_int(protected_command.cla, ==, 0x84);
      munit_assert_size(protected_length, ==, sizeof expected);
      munit_assert_memory_equal(sizeof expected, expected, protected_data);
      uint8_t wire_reply[] = {
          0xdc, 0x8d, 0x7d, 0x92, 0xf7, 0x7b, 0xb2, 0x0f, 0x4a, 0xea, 0x2c, 0x2e, 0xb7, 0x0a, 0x7d,
          0x93, 0xc5, 0xf0, 0xea, 0x0f, 0x27, 0xd1, 0x93, 0x67, 0x9c, 0x3d, 0x1c, 0x97, 0x0b, 0xed,
          0x8f, 0x73, 0xc3, 0x94, 0xc6, 0x3a, 0x20, 0x1c, 0x8d, 0x36, 0x7a, 0x9f, 0x09, 0x90, 0x14,
          0x6d, 0x1f, 0xf5, 0xce, 0xc2, 0xe5, 0xf9, 0x0f, 0x69, 0x56, 0xef, 0x24, 0x1d, 0x2c, 0xc8,
          0x99, 0xba, 0x25, 0xb9, 0x64, 0xff, 0xfb, 0x79, 0x9f, 0x4c, 0x42, 0x46};
      /* Decrypted independently with openssl enc and the published S-ENC. */
      const uint8_t expected_reply[] = {
          0x08, 0xa0, 0x00, 0x00, 0x01, 0x51, 0x41, 0x43, 0x4c, 0x01, 0x00, 0x10, 0xa0, 0x00, 0x00,
          0x02, 0x20, 0x20, 0x03, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x01, 0x00,
          0x10, 0xa0, 0x00, 0x00, 0x02, 0x20, 0x20, 0x03, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00,
          0x00, 0x11, 0x01, 0x00, 0x05, 0xa0, 0x00, 0x00, 0x02, 0x48, 0x01, 0x00};
      uint8_t clear_reply[64];
      size_t clear_length;
      munit_assert_int(TC_SCP11_session_response_unprotect(
                           session, (TC_bytes){wire_reply, sizeof wire_reply}, 0x9000,
                           (TC_buffer){clear_reply, sizeof clear_reply - 1}, &clear_length),
                       ==, TC_SCP_LIMIT);
      munit_assert_int(TC_SCP11_session_response_unprotect(
                           session, (TC_bytes){wire_reply, sizeof wire_reply}, 0x9000,
                           (TC_buffer){clear_reply, sizeof clear_reply}, &clear_length),
                       ==, TC_SCP_OK);
      munit_assert_size(clear_length, ==, sizeof expected_reply);
      munit_assert_memory_equal(clear_length, expected_reply, clear_reply);

      TC_SCP11_session_abort(session);
      munit_assert_int(TC_SCP11_message_capacity(session, TC_SCP_COMMAND_PROTECT, 0,
                                                 clear.data.length, &required),
                       !=, TC_SCP_OK);
      TC_SCP11_session_clear(session);
      munit_assert_int(
          TC_SCP11_messaging_init(session, TC_SCP_ROLE_HOST, TC_SCP03_S8, &auth, &keys,
                                  (TC_bytes){expected_receipt, sizeof expected_receipt}),
          ==, TC_SCP_OK);
      munit_assert_int(TC_SCP11_session_command_protect(
                           session, clear, (TC_buffer){protected_data, sizeof protected_data},
                           &protected_command, &protected_length),
                       ==, TC_SCP_OK);
      wire_reply[sizeof wire_reply - 1] ^= 1;
      munit_assert_int(TC_SCP11_session_response_unprotect(
                           session, (TC_bytes){wire_reply, sizeof wire_reply}, 0x9000,
                           (TC_buffer){clear_reply, sizeof clear_reply}, &clear_length),
                       ==, TC_SCP_INVALID);
      munit_assert_memory_equal(sizeof clear_reply, ((uint8_t[64]){0}), clear_reply);
      munit_assert_int(TC_SCP11_session_command_protect(
                           session, clear, (TC_buffer){protected_data, sizeof protected_data},
                           &protected_command, &protected_length),
                       ==, TC_SCP_INVALID);
      TC_SCP11_session_clear(session);
    }
    response[response_length - 1] ^= 1;
  }
  TC_SCP11_session_keys_clear(&keys);
  return MUNIT_OK;
}

#endif

#if SCP11_P256_ROUNDTRIP
static TC_SCP_result accept_card_command(void* context, const TC_SCP_command* command)
{
  unsigned* calls = context;
  ++*calls;
  return command->ins == 0xca ? TC_SCP_OK : TC_SCP_INVALID;
}

static void scp11c_check_protected_commands(const TC_SCP11_auth_parameters* auth,
                                            const TC_SCP11_session_keys* host_keys,
                                            const TC_SCP11_session_keys* card_keys,
                                            TC_bytes receipt)
{
  uint64_t host_storage[32], card_storage[32];
  const TC_buffer host = {(uint8_t*)host_storage, sizeof host_storage};
  const TC_buffer card = {(uint8_t*)card_storage, sizeof card_storage};
  const uint8_t instructions[] = {0xca, 0xe2, 0xd8, 0xf0, 0xe4};
  const uint8_t delete_key[] = {0xd0, 1, 1, 0xd2, 1, 1};
  munit_assert_size(TC_SCP11_session_size(15), ==, 0);
  munit_assert_size(TC_SCP11_session_size(host_keys->key_length), <=, host.capacity);
  munit_assert_size((uintptr_t)host.data % TC_SCP11_session_alignment(), ==, 0);
  unsigned calls = 0;
  munit_assert_int(TC_SCP11_messaging_init_with_policy(card, TC_SCP_ROLE_CARD, TC_SCP03_S8, auth,
                                                       card_keys, receipt, NULL, NULL),
                   ==, TC_SCP_ARGUMENT);
  for (size_t i = 0; i < sizeof instructions; ++i) {
    const TC_bytes data =
        instructions[i] == 0xe4 ? (TC_bytes){delete_key, sizeof delete_key} : (TC_bytes){NULL, 0};
    const TC_SCP_command command = {0x80, instructions[i], 0, 0, data};
    TC_SCP_command protected_command, decoded;
    uint8_t wire[32], plain[32];
    size_t written;
    munit_assert_int(TC_SCP11_messaging_init_with_policy(host, TC_SCP_ROLE_HOST, TC_SCP03_S8, auth,
                                                         host_keys, receipt, NULL, NULL),
                     ==, TC_SCP_OK);
    munit_assert_int(TC_SCP11_messaging_init_with_policy(card, TC_SCP_ROLE_CARD, TC_SCP03_S8, auth,
                                                         card_keys, receipt, accept_card_command,
                                                         &calls),
                     ==, TC_SCP_OK);
#if TC_SCP03_ENABLE_HOST
    munit_assert_int(TC_SCP03_session_command_protect(host, command, (TC_buffer){wire, sizeof wire},
                                                      &protected_command, &written),
                     ==, TC_SCP_ARGUMENT);
    TC_SCP03_session_clear(host);
#endif
    munit_assert_int(TC_SCP11_session_command_protect(host, command, (TC_buffer){wire, sizeof wire},
                                                      &protected_command, &written),
                     ==, TC_SCP_OK);
    if (i == 0) {
      const uint8_t mutations[] = {0x20, 0x08};
      for (size_t mutation = 0; mutation < sizeof mutations; ++mutation) {
        uint64_t mutated_card_words[32];
        unsigned mutation_calls = 0;
        const TC_buffer mutated_card = {(uint8_t*)mutated_card_words, sizeof mutated_card_words};
        TC_SCP_command changed = protected_command;
        changed.cla ^= mutations[mutation];
        munit_assert_int(TC_SCP11_messaging_init_with_policy(mutated_card, TC_SCP_ROLE_CARD,
                                                             TC_SCP03_S8, auth, card_keys, receipt,
                                                             accept_card_command, &mutation_calls),
                         ==, TC_SCP_OK);
        munit_assert_int(TC_SCP11_session_command_unprotect(
                             mutated_card, changed, (TC_buffer){plain, sizeof plain}, &decoded),
                         ==, TC_SCP_INVALID);
        munit_assert_int(TC_SCP11_session_command_unprotect(
                             mutated_card, changed, (TC_buffer){plain, sizeof plain}, &decoded),
                         ==, TC_SCP_INVALID);
        munit_assert_uint(mutation_calls, ==, 0);
        TC_SCP11_session_clear(mutated_card);
      }
    }
    munit_assert_int(TC_SCP11_session_command_unprotect(card, protected_command,
                                                        (TC_buffer){plain, sizeof plain}, &decoded),
                     ==, (i == 0 ? TC_SCP_OK : TC_SCP_INVALID));
    if (i == 0) {
      const uint8_t answer[] = {0x12, 0x34};
      munit_assert_int(TC_SCP11_session_response_protect(card, (TC_bytes){answer, sizeof answer},
                                                         0x9000, (TC_buffer){wire, sizeof wire},
                                                         &written),
                       ==, TC_SCP_OK);
      munit_assert_int(TC_SCP11_session_response_unprotect(host, (TC_bytes){wire, written}, 0x9000,
                                                           (TC_buffer){plain, sizeof plain},
                                                           &written),
                       ==, TC_SCP_OK);
      munit_assert_size(written, ==, sizeof answer);
      munit_assert_memory_equal(sizeof answer, plain, answer);
    } else {
      munit_assert_int(TC_SCP11_session_command_unprotect(
                           card, protected_command, (TC_buffer){plain, sizeof plain}, &decoded),
                       ==, TC_SCP_INVALID);
    }
    TC_SCP11_session_clear(host);
    TC_SCP11_session_clear(card);
  }
  munit_assert_uint(calls, ==, 2);
}

static MunitResult scp11_card_and_host_agree(const MunitParameter params[], void* data)
{
  /* Synthetic SCP11b vector derived with OpenSSL ECDH and CMAC and Python hashlib. */
  static const uint8_t expected_scp11b_keys[64] = {
      0x04, 0x24, 0xee, 0x3e, 0xba, 0xc1, 0xf4, 0x9f, 0x45, 0x53, 0x3c, 0x9a, 0x49,
      0x4c, 0x31, 0xde, 0xbb, 0x5d, 0xa9, 0x2b, 0xe4, 0xff, 0xc1, 0x28, 0x26, 0x0f,
      0x74, 0x1c, 0x57, 0x1a, 0xec, 0x73, 0x56, 0xd3, 0xe5, 0xf3, 0x26, 0x56, 0x90,
      0x57, 0xdc, 0xa4, 0xd4, 0xf0, 0x7f, 0xf3, 0xc3, 0xa7, 0xb9, 0x48, 0x6b, 0xbb,
      0x9e, 0x27, 0x45, 0x54, 0x5b, 0x8e, 0xce, 0xe1, 0x39, 0x04, 0x96, 0x45,
  };
  static const uint8_t expected_scp11b_receipt[16] = {
      0x7b, 0x33, 0xa6, 0x9e, 0x88, 0xdc, 0x84, 0x84,
      0xa5, 0xfb, 0x14, 0x2d, 0x8c, 0x5d, 0xb8, 0xde,
  };
  const uint8_t card_static_scalar[32] = {[31] = 1};
  const uint8_t card_ephemeral_scalar[32] = {[31] = 2};
  const TC_SCP11_variant variants[] = {TC_SCP11_A, TC_SCP11_B, TC_SCP11_C};
  unsigned checked[sizeof variant_enabled / sizeof variant_enabled[0]] = {0};
  const TC_bytes empty = {NULL, 0};
  uint8_t card_static_point[65], card_ephemeral_point[65], oce_static_point[65];
  uint8_t command[83], response[86], scratch[67];
  uint8_t host_keys[5][16], card_keys[5][16];
  TC_SCP11_session_keys host, card;
  TC_EC_workspace workspace;
  TC_work_budget work = {UINT32_MAX};
  size_t command_length, response_length, crt_length;
  (void)params;
  (void)data;

  const TC_bytes card_static = {card_static_scalar, sizeof card_static_scalar};
  const TC_bytes card_ephemeral = {card_ephemeral_scalar, sizeof card_ephemeral_scalar};
  const TC_bytes oce_static = {oce_static_private, sizeof oce_static_private};
  const TC_bytes oce_ephemeral = {oce_ephemeral_private, sizeof oce_ephemeral_private};
  const TC_bytes trusted_card = {card_static_point, sizeof card_static_point};
  const TC_bytes trusted_oce = {oce_static_point, sizeof oce_static_point};
  munit_assert_int(TC_EC_public_key(TC_EC_P256, card_static,
                                    (TC_buffer){card_static_point, sizeof card_static_point},
                                    &workspace, &work),
                   ==, TC_EC_OK);
  munit_assert_int(TC_EC_public_key(TC_EC_P256, card_ephemeral,
                                    (TC_buffer){card_ephemeral_point, sizeof card_ephemeral_point},
                                    &workspace, &work),
                   ==, TC_EC_OK);
  munit_assert_int(TC_EC_public_key(TC_EC_P256, oce_static,
                                    (TC_buffer){oce_static_point, sizeof oce_static_point},
                                    &workspace, &work),
                   ==, TC_EC_OK);
  munit_assert_int(
      TC_SCP11_session_keys_init(&host, (TC_buffer){host_keys[0], 16},
                                 (TC_buffer){host_keys[1], 16}, (TC_buffer){host_keys[2], 16},
                                 (TC_buffer){host_keys[3], 16}, (TC_buffer){host_keys[4], 16}),
      ==, TC_SCP_OK);
  munit_assert_int(
      TC_SCP11_session_keys_init(&card, (TC_buffer){card_keys[0], 16},
                                 (TC_buffer){card_keys[1], 16}, (TC_buffer){card_keys[2], 16},
                                 (TC_buffer){card_keys[3], 16}, (TC_buffer){card_keys[4], 16}),
      ==, TC_SCP_OK);
  for (size_t i = 0; i < sizeof variants / sizeof variants[0]; ++i) {
    const size_t variant = (size_t)(variants[i] - TC_SCP11_A);
    munit_assert_size(variant, <, sizeof variant_enabled / sizeof variant_enabled[0]);
    if (!variant_enabled[variant])
      continue;
    const TC_SCP11_auth_parameters auth = {variants[i], 0x3c, 16, 0x11, {NULL, 0}, {NULL, 0}};
    const TC_bytes sd_public = variants[i] == TC_SCP11_C
                                   ? trusted_card
                                   : (TC_bytes){card_ephemeral_point, sizeof card_ephemeral_point};
    munit_assert_int(TC_SCP11_auth_command_data(
                         TC_EC_P256, &auth,
                         (TC_bytes){oce_ephemeral_public, sizeof oce_ephemeral_public},
                         (TC_buffer){command, sizeof command}, &command_length, &crt_length),
                     ==, TC_SCP_OK);
    const TC_SCP11_configuration reply_configuration = {
        .curve = TC_EC_P256, .key_version = 0x11, .sin_or_group = empty, .sdin = empty};
    const TC_SCP11_card_reply_request reply_request = {
        .command = {command, command_length},
        .peer_static_public = variants[i] == TC_SCP11_B ? empty : trusted_oce,
        .local_static_private = card_static,
        .local_ephemeral_private = variants[i] == TC_SCP11_C ? empty : card_ephemeral,
        .local_public = sd_public};
    TC_SCP11_card_response reply = {
        .output = {response, 1}, .encoded = {command, 1}, .receipt = {command + 1, 1}};
    response[0] = 0xa5;
    munit_assert_int(TC_SCP11_card_reply(&reply_configuration, &reply_request, &card, &workspace,
                                         &work, (TC_buffer){scratch, sizeof scratch}, &reply),
                     ==, TC_SCP_LIMIT);
    munit_assert_ptr_equal(reply.encoded.data, command);
    munit_assert_ptr_equal(reply.receipt.data, command + 1);
    munit_assert_size(reply.encoded.length, ==, 1);
    munit_assert_size(reply.receipt.length, ==, 1);
    munit_assert_uint8(response[0], ==, 0xa5);
    reply.output = (TC_buffer){response, sizeof response};
    munit_assert_int(TC_SCP11_card_reply(&reply_configuration, &reply_request, &card, &workspace,
                                         &work, (TC_buffer){scratch, sizeof scratch}, &reply),
                     ==, TC_SCP_OK);
    response_length = reply.encoded.length;
    munit_assert_ptr_equal(reply.encoded.data, response);
    munit_assert_ptr_equal(reply.receipt.data,
                           response + response_length - sizeof expected_receipt);
    munit_assert_size(reply.receipt.length, ==, sizeof expected_receipt);
    munit_assert_int(
        TC_SCP11_host_confirm(
            &(TC_SCP11_configuration){
                .curve = TC_EC_P256, .key_version = 0x11, .sin_or_group = empty, .sdin = empty},
            &(TC_SCP11_host_confirm_request){.command = (TC_bytes){command, command_length},
                                             .response = (TC_bytes){response, response_length},
                                             .trusted_sd_public = trusted_card,
                                             .local_static_private =
                                                 variants[i] == TC_SCP11_B ? empty : oce_static,
                                             .local_ephemeral_private = oce_ephemeral},
            &host, &workspace, &work, (TC_buffer){scratch, sizeof scratch}, NULL),
        ==, TC_SCP_OK);
    munit_assert_memory_equal(sizeof card_keys, card_keys, host_keys);
    if (variants[i] == TC_SCP11_B || variants[i] == TC_SCP11_C) {
      TC_SCP11_auth_response decoded_response;
      munit_assert_int(TC_SCP11_auth_response_parse(
                           TC_EC_P256, (TC_bytes){response, response_length}, &decoded_response),
                       ==, TC_SCP_OK);
      if (variants[i] == TC_SCP11_B) {
        for (size_t key = 1; key < 5; ++key)
          munit_assert_memory_equal(16, host_keys[key], expected_scp11b_keys + 16 * (key - 1));
        munit_assert_memory_equal(sizeof expected_scp11b_receipt, decoded_response.receipt.data,
                                  expected_scp11b_receipt);
      } else {
        scp11c_check_protected_commands(&auth, &host, &card, decoded_response.receipt);
      }
    }
    ++checked[variant];
  }
  for (size_t i = 0; i < sizeof checked / sizeof checked[0]; ++i)
    munit_assert_uint(checked[i], ==, (unsigned)variant_enabled[i]);
  TC_SCP11_session_keys_clear(&host);
  TC_SCP11_session_keys_clear(&card);
  return MUNIT_OK;
}
#endif

#endif

#if TC_SCP_ENABLE_11 && SCP11_PUBLISHED_CURVES
static MunitResult scp11_published_transcripts(const MunitParameter params[], void* data)
{
  static const struct {
    TC_EC_curve curve;
    unsigned bit;
    uint8_t key_version;
    TC_bytes host_static, host_ephemeral, sd_public, command, response, protected_command;
  } vectors[] = {
#if TC_SCP11_ENABLE_A
      {TC_EC_BRAINPOOL_P256,
       TC_EC_CURVE_BRAINPOOL_P256_BIT,
       0x11,
       {bp256_host_static, sizeof bp256_host_static},
       {bp256_host_ephemeral, sizeof bp256_host_ephemeral},
       {bp256_sd_public, sizeof bp256_sd_public},
       {bp256_command, sizeof bp256_command},
       {bp256_response, sizeof bp256_response},
       {bp256_protected_command, sizeof bp256_protected_command}},
      {TC_EC_P384,
       TC_EC_CURVE_P384_BIT,
       0x11,
       {p384_host_static, sizeof p384_host_static},
       {p384_host_ephemeral, sizeof p384_host_ephemeral},
       {p384_sd_public, sizeof p384_sd_public},
       {p384_command, sizeof p384_command},
       {p384_response, sizeof p384_response},
       {p384_protected_command, sizeof p384_protected_command}},
#endif
#if TC_SCP11_ENABLE_C
      {TC_EC_P256,
       TC_EC_CURVE_P256_BIT,
       0x15,
       {oce_static_private, sizeof oce_static_private},
       {oce_ephemeral_private, sizeof oce_ephemeral_private},
       {sd_static_public, sizeof sd_static_public},
       {scp11c_command, sizeof scp11c_command},
       {scp11c_response, sizeof scp11c_response},
       {scp11c_protected_command, sizeof scp11c_protected_command}},
#endif
  };
  const TC_bytes empty = {NULL, 0};
  const uint8_t packages[] = {0x4f, 0};
  const TC_SCP_command clear = {0x80, 0xf2, 0x20, 0, {packages, sizeof packages}};
  (void)params;
  (void)data;

  munit_assert_size(sizeof vectors / sizeof vectors[0], ==,
                    2 * TC_SCP11_ENABLE_A + TC_SCP11_ENABLE_C);
  unsigned checked = 0;
  for (size_t i = 0; i < sizeof vectors / sizeof vectors[0]; ++i) {
    if (!(SCP11_PUBLISHED_CURVES & vectors[i].bit))
      continue;
    uint8_t scratch[99], key[5][16], output[32];
    uint64_t storage[32];
    const TC_buffer session = {(uint8_t*)storage, sizeof storage};
    TC_EC_workspace workspace;
    TC_work_budget work = {UINT32_MAX};
    TC_SCP11_session_keys keys;
    TC_SCP11_auth_command auth;
    TC_SCP11_auth_response response;
    TC_SCP_command protected_command;
    size_t result_length;

    munit_assert_int(TC_SCP11_session_keys_init(&keys, (TC_buffer){key[0], 16},
                                                (TC_buffer){key[1], 16}, (TC_buffer){key[2], 16},
                                                (TC_buffer){key[3], 16}, (TC_buffer){key[4], 16}),
                     ==, TC_SCP_OK);
    munit_assert_int(
        TC_SCP11_host_confirm(
            &(TC_SCP11_configuration){.curve = vectors[i].curve,
                                      .key_version = vectors[i].key_version,
                                      .sin_or_group = empty,
                                      .sdin = empty},
            &(TC_SCP11_host_confirm_request){.command = vectors[i].command,
                                             .response = vectors[i].response,
                                             .trusted_sd_public = vectors[i].sd_public,
                                             .local_static_private = vectors[i].host_static,
                                             .local_ephemeral_private = vectors[i].host_ephemeral},
            &keys, &workspace, &work, (TC_buffer){scratch, sizeof scratch}, NULL),
        ==, TC_SCP_OK);
    munit_assert_int(TC_SCP11_auth_command_parse(vectors[i].curve, vectors[i].key_version,
                                                 vectors[i].command, &auth),
                     ==, TC_SCP_OK);
    munit_assert_int(auth.parameters.variant, ==,
                     vectors[i].curve == TC_EC_P256 ? TC_SCP11_C : TC_SCP11_A);
    munit_assert_int(TC_SCP11_auth_response_parse(vectors[i].curve, vectors[i].response, &response),
                     ==, TC_SCP_OK);
    munit_assert_int(TC_SCP11_messaging_init_with_policy(session, TC_SCP_ROLE_HOST, TC_SCP03_S8,
                                                         &auth.parameters, &keys, response.receipt,
                                                         NULL, NULL),
                     ==, TC_SCP_OK);
    munit_assert_int(TC_SCP11_session_command_protect(session, clear,
                                                      (TC_buffer){output, sizeof output},
                                                      &protected_command, &result_length),
                     ==, TC_SCP_OK);
    munit_assert_size(result_length, ==, vectors[i].protected_command.length);
    munit_assert_memory_equal(result_length, output, vectors[i].protected_command.data);
    if (auth.parameters.variant == TC_SCP11_C) {
      /* Offline scripts use command-only messaging. */
      auth.parameters.key_usage = 0x1c;
      munit_assert_int(TC_SCP11_messaging_init_with_policy(session, TC_SCP_ROLE_HOST, TC_SCP03_S8,
                                                           &auth.parameters, &keys,
                                                           response.receipt, NULL, NULL),
                       ==, TC_SCP_OK);
      for (size_t j = 0; j < 2; ++j)
        munit_assert_int(TC_SCP11_session_command_protect(session, clear,
                                                          (TC_buffer){output, sizeof output},
                                                          &protected_command, &result_length),
                         ==, TC_SCP_OK);
    }
    TC_SCP11_session_keys_clear(&keys);
    TC_SCP11_session_clear(session);
    munit_assert_uint(checked & vectors[i].bit, ==, 0);
    checked |= vectors[i].bit;
  }
  munit_assert_uint(checked, ==, SCP11_PUBLISHED_CURVES);
  return MUNIT_OK;
}

#endif

int main(int argc, char* argv[])
{
  static MunitTest tests[] = {
#if TC_SCP_ENABLE_11
#if !TC_SCP11_ENABLE_HOST || !TC_SCP11_ENABLE_CARD
      {"/disabled_role", scp11_disabled_role, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
      {"/curve_selection", scp11_curve_selection, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/variant_selection", scp11_variant_selection, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#if SCP11_STORAGE_REUSE
      {"/messaging_storage_reuse", scp11_messaging_storage_reuse, NULL, NULL,
       MUNIT_TEST_OPTION_NONE, NULL},
#endif
      {"/key_width_selection", scp11_key_width_selection, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/gp_chain", scp11_gp_chain, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/gp_certificate_signature", scp11_gp_certificate_signature, NULL, NULL,
       MUNIT_TEST_OPTION_NONE, NULL},
      {"/gp_certificate", scp11_gp_certificate, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/certificate_store", scp11_certificate_store, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/authorization_memory", scp11_authorization_memory, NULL, NULL, MUNIT_TEST_OPTION_NONE,
       NULL},
      {"/authorization_privileges", scp11_authorization_privileges, NULL, NULL,
       MUNIT_TEST_OPTION_NONE, NULL},
      {"/store_data_authorizations", scp11_store_data_authorizations, NULL, NULL,
       MUNIT_TEST_OPTION_NONE, NULL},
      {"/authorization_aid_prefixes", scp11_authorization_aid_prefixes, NULL, NULL,
       MUNIT_TEST_OPTION_NONE, NULL},
      {"/x509_extensions", scp11_x509_extensions, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/authorization_templates", scp11_authorization_templates, NULL, NULL,
       MUNIT_TEST_OPTION_NONE, NULL},
#if SCP11_P256_ROUNDTRIP
      {"/card_and_host_agree", scp11_card_and_host_agree, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
#endif
      {"/shared_info_encoding", scp11_shared_info_encoding, NULL, NULL, MUNIT_TEST_OPTION_NONE,
       NULL},
      {"/implementation_options", scp11_implementation_options, NULL, NULL, MUNIT_TEST_OPTION_NONE,
       NULL},
      {"/x963_and_receipt_kat", scp11_x963_and_receipt_kat, NULL, NULL, MUNIT_TEST_OPTION_NONE,
       NULL},
#if SCP11_WIDE_CURVES
      {"/scp11a_wide_curve_key_agreement", scp11a_wide_curve_key_agreement, NULL, NULL,
       MUNIT_TEST_OPTION_NONE, NULL},
#endif
#if SCP11_PUBLISHED_CURVES
      {"/scp11_published_transcripts", scp11_published_transcripts, NULL, NULL,
       MUNIT_TEST_OPTION_NONE, NULL},
#endif
#if SCP11_P256_HOST && TC_SCP11_ENABLE_A
      {"/scp11a_key_agreement_kat", scp11a_key_agreement_kat, NULL, NULL, MUNIT_TEST_OPTION_NONE,
       NULL},
#endif
#endif
      {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  static const MunitSuite suite = {"/scp11", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
