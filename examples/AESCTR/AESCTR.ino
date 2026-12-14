/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/aes.h>
#include <string.h>

static bool self_test()
{
  // NIST SP 800-38A F.5.1, first two blocks of CTR-AES128.
  const uint8_t key[] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                         0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
  const uint8_t iv[] = {0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
                        0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff};
  const uint8_t original[] = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e,
                              0x11, 0x73, 0x93, 0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03,
                              0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51};
  const uint8_t expected[] = {0x87, 0x4d, 0x61, 0x91, 0xb6, 0x20, 0xe3, 0x26, 0x1b, 0xef, 0x68,
                              0x64, 0x99, 0x0d, 0xb6, 0xce, 0x98, 0x06, 0xf6, 0x6b, 0x79, 0x70,
                              0xfd, 0xff, 0x86, 0x17, 0x18, 0x7b, 0xb9, 0xff, 0xfd, 0xff};
  uint8_t data[sizeof original];
  const TC_bytes counter = {iv, sizeof iv};
  const TC_buffer message = {data, sizeof data};
  struct TC_AES_ctx context;
  memcpy(data, original, sizeof data);
  if (TC_AES_init(&context, TC_bytes{key, sizeof key}) != TC_OK ||
      TC_AES_set_iv(&context, counter) != TC_OK || TC_AES_CTR_crypt(&context, message) != TC_OK ||
      memcmp(data, expected, sizeof data) != 0 || TC_AES_set_iv(&context, counter) != TC_OK ||
      TC_AES_CTR_crypt(&context, message) != TC_OK) {
    TC_AES_ctx_clear(&context);
    return false;
  }
  TC_AES_ctx_clear(&context);
  return memcmp(data, original, sizeof data) == 0;
}

void setup()
{
  Serial.begin(115200);
#if TC_AES_SBOX_RUNTIME_TABLES
  TC_AES_init_sbox();
#endif
  Serial.println(self_test() ? "AES-CTR self-test passed" : "AES-CTR self-test failed");
}

void loop()
{}
