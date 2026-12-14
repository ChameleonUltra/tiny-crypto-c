/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "doctest.h"
#include <tiny_crypto/tiny_crypto.hpp>
#include <cstring>
#include <fstream>

namespace x509 = tiny_crypto::x509;
using tiny_crypto::bytes;

namespace {
const TC_TLV_limits limits{4096, 4096, 512, 16};

struct Fixture {
  uint8_t data[4096];
  TC_TLV_frame frames[16];
  bytes oids[16];
  TC_X509_workspace scratch = x509::make_workspace(frames, oids);

  bytes load(const char* path)
  {
    std::ifstream stream(path, std::ios::binary);
    REQUIRE(stream.is_open());
    stream.read(reinterpret_cast<char*>(data), sizeof data);
    REQUIRE(stream.eof());
    REQUIRE(stream.gcount() > 0);
    return {data, static_cast<size_t>(stream.gcount())};
  }
};
} // namespace

TEST_CASE("X.509 certificate views borrow DER and preserve outputs on failure")
{
  Fixture fixture;
  const bytes der = fixture.load(TC_PKITS_ROOT "/certs/GoodCACert.crt");
  x509::certificate cert{};
  REQUIRE(x509::read_certificate(der, limits, fixture.scratch, cert) == TC_OK);
  CHECK(cert.encoded.data == der.data);
  CHECK(cert.version == 3);
  REQUIRE(cert.serial.length == 1);
  CHECK(cert.serial.data[0] == 2);
  x509::public_key key{};
  REQUIRE(x509::read_subject_public_key(cert.spki, key) == TC_OK);
  CHECK(key.key.data == cert.public_key.key.data);
  int valid = 0;
  REQUIRE(x509::valid_at(cert, cert.not_before, valid) == TC_OK);
  CHECK(valid == 1);
  int order = 0;
  REQUIRE(x509::time_compare(cert.not_before, cert.not_after, order) == TC_OK);
  CHECK(order == -1);
  int64_t seconds = -1;
  REQUIRE(x509::time_to_unix({1970, 1, 1, 0, 0, 0}, seconds) == TC_OK);
  CHECK(seconds == 0);
  CHECK(x509::time_check({2023, 2, 29, 0, 0, 0}) == TC_TLV_INVALID);
  const TC_TLV_limits small{der.length - 1, 4096, 512, 16};
  CHECK(x509::read_certificate(der, small, fixture.scratch, cert) == TC_TLV_LIMIT);
  CHECK(x509::read_certificate({der.data, der.length - 1}, limits, fixture.scratch, cert) ==
        TC_TLV_INVALID);
  CHECK(cert.encoded.length == der.length);

  x509::NameReader names;
  x509::AttributeReader attributes;
  x509::name_attribute attribute{};
  bytes rdn{};
  REQUIRE(names.init(cert.subject, limits) == TC_OK);
  REQUIRE(names.next(rdn) == TC_OK);
  REQUIRE(attributes.init(rdn, limits) == TC_OK);
  REQUIRE(attributes.next(attribute) == TC_OK);
  CHECK(attribute.value.length == 4);
  CHECK(attributes.next(attribute) == TC_TLV_END);

  x509::ExtensionReader reader;
  x509::extension item{};
  CHECK(reader.next(item) == TC_TLV_ARGUMENT);
  REQUIRE(reader.init(cert.extensions, limits) == TC_OK);
  bool found = false;
  TC_result rc;
  while ((rc = reader.next(item)) == TC_OK) {
    const uint8_t oid[] = {0x55, 0x1d, 0x0f};
    if (item.oid.length == sizeof oid && !std::memcmp(item.oid.data, oid, sizeof oid)) {
      uint16_t usage = 0;
      REQUIRE(x509::read_key_usage(item.value, limits, usage) == TC_OK);
      CHECK(usage == (TC_KEY_USAGE_CERT_SIGN | TC_KEY_USAGE_CRL_SIGN));
      found = true;
    }
  }
  CHECK(rc == TC_TLV_END);
  CHECK(found);
  REQUIRE(reader.init(cert.extensions, limits) == TC_OK);
  CHECK(reader.init({nullptr, 1}, limits) == TC_TLV_ARGUMENT);
  CHECK(reader.next(item) == TC_TLV_ARGUMENT);
}

TEST_CASE("X.509 extension readers preserve borrowed values and enforce capacity")
{
  const uint8_t policies[] = {0x30, 5, 0x30, 3, 6, 1, 42};
  x509::PolicyReader reader;
  bytes seen[1]{};
  x509::policy entry{};
  REQUIRE(reader.init({policies, sizeof policies}, limits, seen) == TC_OK);
  REQUIRE(reader.next(entry) == TC_OK);
  CHECK(entry.oid.data == policies + 6);
  CHECK(reader.next(entry) == TC_TLV_END);
  x509::PolicyQualifierReader qualifiers;
  x509::policy_qualifier qualifier{};
  REQUIRE(qualifiers.init(entry.qualifiers, limits) == TC_OK);
  CHECK(qualifiers.next(qualifier) == TC_TLV_END);

  const uint8_t mapping[] = {0x30, 8, 0x30, 6, 6, 1, 42, 6, 1, 43};
  x509::PolicyMappingReader mappings;
  x509::policy_mapping pair{};
  REQUIRE(mappings.init({mapping, sizeof mapping}, limits) == TC_OK);
  REQUIRE(mappings.next(pair) == TC_OK);
  CHECK(pair.subject_policy.data == mapping + 9);
  CHECK(mappings.next(pair) == TC_TLV_END);
  const uint8_t eku[] = {0x30, 6, 6, 1, 42, 6, 1, 43};
  size_t count = 7;
  CHECK(x509::read_extended_key_usage({eku, sizeof eku}, limits, seen, count) == TC_TLV_LIMIT);
  CHECK(count == 7);
  bytes purposes[2]{};
  REQUIRE(x509::read_extended_key_usage({eku, sizeof eku}, limits, purposes, count) == TC_OK);
  CHECK(count == 2);
  CHECK(purposes[1].data == eku + 7);

  const uint8_t basic[] = {0x30, 0};
  x509::basic_constraints ca{};
  REQUIRE(x509::read_basic_constraints({basic, sizeof basic}, limits, ca) == TC_OK);
  CHECK(ca.ca == 0);
  const uint8_t keyed[] = {0x30, 3, 0x80, 1, 42};
  x509::authority_key_identifier authority{};
  REQUIRE(x509::read_authority_key_identifier({keyed, sizeof keyed}, limits, authority) == TC_OK);
  CHECK(authority.key_identifier.data == keyed + 4);
  x509::policy_constraints constraints{};
  REQUIRE(x509::read_policy_constraints({keyed, sizeof keyed}, limits, constraints) == TC_OK);
  CHECK(constraints.require_explicit_policy == 42);
  const uint8_t subject[] = {4, 1, 42};
  bytes id{};
  REQUIRE(x509::read_subject_key_identifier({subject, sizeof subject}, limits, id) == TC_OK);
  CHECK(id.data == subject + 2);
}

TEST_CASE("X.509 names distinguish encoded sequences from implicit contents")
{
  const uint8_t dns[] = {0x30, 5, 0x82, 3, 'a', '.', 'b'};
  TC_TLV_frame scratch[4]{};
  const TC_TLV_frames frames{scratch, 4};
  x509::GeneralNameReader names;
  x509::general_name item{};
  REQUIRE(names.init({dns, sizeof dns}, limits, frames) == TC_OK);
  REQUIRE(names.next(item) == TC_OK);
  CHECK(item.value.data == dns + 4);
  CHECK(names.next(item) == TC_TLV_END);
  REQUIRE(names.init_contents({dns + 2, sizeof dns - 2}, limits, frames) == TC_OK);
  REQUIRE(names.next(item) == TC_OK);
  CHECK(item.type == 2);

  const uint8_t permitted[] = {0x30, 9, 0xa0, 7, 0x30, 5, 0x82, 3, 'a', '.', 'b'};
  x509::name_constraints constraints{};
  REQUIRE(x509::read_name_constraints({permitted, sizeof permitted}, limits, constraints) == TC_OK);
  x509::GeneralSubtreeReader subtrees;
  x509::general_subtree subtree{};
  REQUIRE(subtrees.init(constraints.permitted, limits, frames) == TC_OK);
  REQUIRE(subtrees.next(subtree) == TC_OK);
  CHECK(subtree.base.type == 2);
  CHECK(subtrees.next(subtree) == TC_TLV_END);
}

TEST_CASE("CRL parsing and indexing share caller-owned frames and borrow encoded bytes")
{
  Fixture fixture;
  const bytes encoded[] = {fixture.load(TC_PKITS_ROOT "/crls/GoodCACRL.crl")};
  x509::crl list{};
  size_t work = 0;
  CHECK(x509::read_crl(encoded[0], limits, fixture.frames, work, list) == TC_TLV_LIMIT);
  CHECK(list.encoded.data == nullptr);
  work = 100000;
  REQUIRE(x509::read_crl(encoded[0], limits, fixture.frames, work, list) == TC_OK);
  CHECK(list.encoded.data == encoded[0].data);
  CHECK(work < 100000);
  x509::crl_extensions extensions{};
  REQUIRE(x509::read_crl_extensions(list.extensions, limits, fixture.scratch, work, extensions) ==
          TC_OK);
  REQUIRE(extensions.number.length == 1);
  CHECK(extensions.number.data[0] == 1);
  x509::crl_record records[1]{};
  x509::crl_index index{};
  REQUIRE(x509::index_crls(encoded, limits, fixture.scratch, work, records, index) == TC_OK);
  CHECK(index.records == records);
  CHECK(index.count == 1);
  CHECK(index.records[0].crl.encoded.data == encoded[0].data);
  CHECK(index.records[0].policy == TC_OK);
  work = 0;
  CHECK(x509::index_crls(encoded, limits, fixture.scratch, work, records, index) == TC_TLV_LIMIT);
  CHECK(index.count == 1);
}
