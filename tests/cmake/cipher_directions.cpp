/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/aes.hpp>
#include <tiny_crypto/aes_dynamic.hpp>
#include <tiny_crypto/des.hpp>
#include <utility>

using tiny_crypto::AES;
using tiny_crypto::AESDynamic;
using tiny_crypto::DES;

template <class Cipher>
constexpr auto has_decrypt_ecb(int)
    -> decltype(std::declval<Cipher&>().decrypt_ecb(tiny_crypto::buffer{}), bool{})
{
  return true;
}
template <class Cipher> constexpr bool has_decrypt_ecb(...)
{
  return false;
}

static_assert(!has_decrypt_ecb<AES>(0), "AES ECB decrypt must be excluded");

int main()
{
  AES aes;
  uint8_t ablock[16] = {}, aiv[16] = {}, akey[16] = {};
  if (aes.init(akey) != TC_OK || aes.encrypt_ecb(ablock) != TC_OK || aes.set_iv(aiv) != TC_OK ||
      aes.decrypt_cbc(ablock) != TC_OK)
    return 1;

  AESDynamic dynamic;
  const uint8_t storage_only_key[24] = {};
  if (dynamic.init(akey) != TC_OK || dynamic.encrypt(ablock) != TC_OK ||
      dynamic.cbc_encrypt(aiv, ablock) != TC_OK ||
      dynamic.verify_cmac(tiny_crypto::bytes{nullptr, 0}, tiny_crypto::bytes{ablock, 16}) !=
          TC_ERROR)
    return 2;
  if (dynamic.init(storage_only_key) != TC_ERROR || dynamic.encrypt(ablock) != TC_ERROR)
    return 3;

  DES des;
  uint8_t dblock[8] = {}, div[8] = {};
  const uint8_t dkey[8] = {0x13, 0x34, 0x57, 0x79, 0x9b, 0xbc, 0xdf, 0xf1};
  if (des.init(dkey) != TC_OK || des.decrypt_ecb(dblock) != TC_OK || des.set_iv(div) != TC_OK ||
      des.decrypt_cbc_inverse(dblock) != TC_OK || des.encrypt_cfb1(dblock, 3) != TC_OK ||
      des.decrypt_cfb8(dblock) != TC_OK || des.decrypt_cfb64(dblock) != TC_OK)
    return 4;
  return 0;
}
