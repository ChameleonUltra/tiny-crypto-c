/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "doctest.h"
#include <tiny_crypto/tiny_crypto.hpp>

namespace scp = tiny_crypto::scp11;
using tiny_crypto::bytes;

TEST_CASE("SCP11 certificate store framing returns borrowed spans in wire order")
{
  const uint8_t option[] = {0xfb, 0x07};
  scp::implementation capabilities{};
  REQUIRE(scp::read_implementation({option, sizeof option}, capabilities) == TC_SCP_OK);
  CHECK(capabilities.mode == TC_SCP03_S16);
  CHECK((capabilities.capabilities & TC_SCP11_X509_CERTIFICATES) != 0);
  CHECK(scp::read_implementation({option, 1}, capabilities) == TC_SCP_INVALID);
  CHECK(capabilities.variants == 0);

  // Two framed SEQUENCEs suffice for store parsing. Neither is a certificate.
  const uint8_t encoded[] = {0xbf, 0x21, 6, 0x30, 1, 0, 0x30, 1, 1};
  const bytes input{encoded, sizeof encoded};
  scp::certificate_store store{};
  REQUIRE(scp::read_certificate_store(input, 2, store) == TC_SCP_OK);
  CHECK(store.format == TC_SCP11_CERTIFICATE_X509);
  CHECK(store.count == 2);
  CHECK(store.leaf.data == encoded + 6);
  size_t count = 7;
  bytes short_chain[1] = {input};
  CHECK(scp::read_certificate_chain(input, short_chain, count) == TC_SCP_LIMIT);
  CHECK(short_chain[0].data == input.data);
  CHECK(count == 7);
  bytes chain[2]{};
  REQUIRE(scp::read_certificate_chain(input, chain, count) == TC_SCP_OK);
  CHECK(count == 2);
  CHECK(chain[0].data == store.intermediates.data);
  CHECK(chain[1].data == store.leaf.data);
  CHECK(scp::read_certificate_store(input, 1, store) == TC_SCP_LIMIT);
  CHECK(store.count == 2);
}

TEST_CASE("SCP11 GP certificate views retain the original signed bytes")
{
  // This framing fixture contains a placeholder point and signature.
  uint8_t encoded[101] = {0x7f, 0x21, 98,   0x93, 1,    1,    0x42, 1,    2,    0x5f,
                          0x20, 1,    3,    0x95, 2,    0,    0x80, 0x5f, 0x24, 4,
                          0x20, 0x31, 0x12, 0x31, 0x7f, 0x49, 70,   0xb0, 65,   4};
  const uint8_t tail[] = {0xf0, 1, 0, 0x5f, 0x37, 1, 0x30};
  for (size_t i = 0; i < sizeof tail; ++i)
    encoded[sizeof encoded - sizeof tail + i] = tail[i];
  scp::gp_certificate leaf{};
  REQUIRE(scp::read_gp_certificate({encoded, sizeof encoded}, leaf) == TC_SCP_OK);
  CHECK(leaf.signed_data.data == encoded + 3);
  CHECK(leaf.signed_data.length == 94);
  CHECK(leaf.signature.data == encoded + 100);
  CHECK(scp::read_gp_certificate({encoded, sizeof encoded - 1}, leaf) == TC_SCP_INVALID);
  CHECK(leaf.signature.data == encoded + 100);
}

TEST_CASE("SCP11 critical extension and BF20 views share the encoded authorization rules")
{
  const uint8_t oid[] = {0x2a, 0x86, 0x48, 0x86, 0xfc, 0x6b, 0x64, 0, 0x0a, 2, 0, 1};
  const uint8_t encoded[] = {4,    23,   0xe3, 12,   0x90, 5,    0xa0, 0, 0, 1,    0x51, 0xc5, 3,
                             0x80, 0x20, 1,    0xef, 7,    0x82, 2,    1, 0, 0x8c, 1,    0x53};
  const bytes value{encoded, sizeof encoded};
  scp::x509_extension ext{};
  REQUIRE(scp::read_x509_extension({oid, sizeof oid}, true, value, ext) == TC_SCP_OK);
  CHECK(ext.kind == TC_SCP11_X509_AUTHORIZATION);
  scp::authorizations rules{};
  REQUIRE(scp::read_authorizations({encoded + 2, sizeof encoded - 2}, rules) == TC_SCP_OK);
  CHECK(rules.registry.data == encoded + 4);
  CHECK(rules.system.data == ext.authorizations.system.data);
  CHECK(scp::read_x509_extension({oid, sizeof oid}, false, value, ext) == TC_SCP_INVALID);
  CHECK(ext.authorizations.registry.data == rules.registry.data);

  const bytes aid{encoded + 6, 5};
  CHECK(scp::match_aid(rules, TC_SCP11_AID_APPLICATION, aid) == TC_SCP_OK);
  CHECK(scp::match_aid(rules, TC_SCP11_AID_LOAD_FILE, aid) == TC_SCP_INVALID);
  const uint8_t allowed[] = {0x80, 0, 1};
  const uint8_t denied[] = {0x80, 0x10, 0};
  CHECK(scp::check_privileges(rules, {allowed, sizeof allowed}) == TC_SCP_OK);
  CHECK(scp::check_privileges(rules, {denied, sizeof denied}) == TC_SCP_INVALID);
  CHECK(scp::check_memory(rules, TC_SCP11_MEMORY_VOLATILE, 256) == TC_SCP_OK);
  CHECK(scp::check_memory(rules, TC_SCP11_MEMORY_VOLATILE, 257) == TC_SCP_INVALID);
  CHECK(scp::check_memory(rules, TC_SCP11_MEMORY_VOLATILE) == TC_SCP_INVALID);
  const uint8_t item[] = {0x53, 1, 0x11};
  CHECK(scp::check_store_data(rules, TC_SCP11_STORE_DATA_TLV, {item, sizeof item}) == TC_SCP_OK);
  CHECK(scp::check_store_data(rules, TC_SCP11_STORE_DATA_TLV, {item, 2}) == TC_SCP_INVALID);
}
