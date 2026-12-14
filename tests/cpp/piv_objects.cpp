/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "doctest.h"
#include <tiny_crypto/piv_objects.hpp>
#include <cstring>

namespace {
using namespace tiny_crypto;

template <size_t N> bytes view(const uint8_t (&input)[N])
{
  return {input, N};
}

TEST_CASE("PIV object readers preserve field views and selected framing")
{
  const uint8_t discovery[] = {0x7e, 18,   0x4f, 11, 0xa0, 0,    0,    3, 8,    0,
                               0,    0x10, 0,    1,  0,    0x5f, 0x2f, 2, 0x48, 0};
  TC_PIV_discovery policy{};
  REQUIRE(piv::read_discovery(view(discovery), TC_PIV_DISCOVERY_PIV, policy) == TC_TLV_OK);
  CHECK(policy.aid.data == discovery + 4);
  CHECK(piv::pin_reference(policy) == 0x80);

  const uint8_t capability[] = {0xf0, 0, 0xf1, 0, 0xf2, 0, 0xf3, 0, 0xf4, 0, 0xf5, 1, 0x10, 0xf6, 0,
                                0xf7, 0, 0xfa, 0, 0xfb, 0, 0xfc, 0, 0xfd, 0, 0xfe, 0};
  TC_PIV_CCC ccc{};
  REQUIRE(piv::read_ccc(view(capability), TC_PIV_CONTENTS, ccc) == TC_TLV_OK);
  CHECK(ccc.data_model == 0x10);
  CHECK(piv::read_ccc(view(capability), TC_PIV_CONTAINER, ccc) == TC_TLV_INVALID);
  CHECK(ccc.data_model == 0x10);

  const uint8_t history[] = {0x53, 8, 0xc1, 1, 1, 0xc2, 1, 0, 0xfe, 0};
  TC_PIV_key_history keys{};
  REQUIRE(piv::read_key_history(view(history), TC_PIV_CONTAINER, keys) == TC_TLV_OK);
  CHECK(keys.on_card == 1);
  const uint8_t group[] = {0x7f, 0x61, 3, 2, 1, 0};
  TC_PIV_bit_group bits{};
  REQUIRE(piv::read_bit_group(view(group), bits) == TC_TLV_OK);
  CHECK(bits.fingers == 0);
  const uint8_t pairing[] = {0x99, 8, '1', '4', '1', '5', '9', '2', '6', '5', 0xfe, 0};
  bytes code{};
  REQUIRE(piv::read_pairing_code(view(pairing), TC_PIV_CONTENTS, code) == TC_TLV_OK);
  CHECK(code.data == pairing + 2);
  CHECK(code.length == 8);
}

TEST_CASE("Legacy TWIC CHUID and printed date need an explicit policy")
{
  uint8_t encoded[59] = {0x53, 57, 0x30, 25};
  encoded[29] = 0x34;
  encoded[30] = 16;
  encoded[47] = 0x35;
  encoded[48] = 8;
  std::memcpy(encoded + 49, "20260910", 8);
  encoded[57] = 0xfe;
  TC_PIV_CHUID chuid{};
  CHECK(piv::read_chuid(view(encoded), TC_PIV_CHUID_CONTAINER, TC_CHUID_PROFILE_PIV, chuid) ==
        TC_TLV_INVALID);
  REQUIRE(piv::read_chuid(view(encoded), TC_PIV_CHUID_CONTAINER, TC_CHUID_PROFILE_TWIC_UNSIGNED,
                          chuid) == TC_TLV_OK);
  CHECK(chuid.signature.length == 0);
  CHECK(chuid.expiration.data == encoded + 49);

  const uint8_t text[] = {1,   1,   'X', 2,   1,   'Y', 4,   9,   '1', '0', 'S', 'E', 'P', '2',
                          '0', '2', '6', 5,   8,   '1', '2', '3', '4', '5', '6', '7', '8', 6,
                          8,   '7', '0', '9', '9', '1', '2', '3', '4', 7,   1,   'Z', 8,   0};
  TC_PIV_printed printed{};
  REQUIRE(piv::read_printed(view(text), TC_PIV_PRINTED_CONTENTS, TC_PIV_PRINTED_PROFILE_TWIC,
                            printed) == TC_TLV_OK);
  TC_X509_time at{2026, 9, 10, 23, 59, 59};
  int valid = -1;
  REQUIRE(piv::check_printed_expiration(printed, chuid.expiration, at, valid) == TC_TLV_OK);
  CHECK(valid == 1);
  at.day = 11;
  REQUIRE(piv::check_printed_expiration(printed, chuid.expiration, at, valid) == TC_TLV_OK);
  CHECK(valid == 0);
}

TEST_CASE("Plain certificate decoding borrows the original DER and keeps the work budget")
{
  const uint8_t container[] = {0x53, 12, 0x70, 5, 0x30, 3, 2, 1, 5, 0x71, 1, 0, 0xfe, 0};
  TC_PIV_certificate cert{};
  CHECK(piv::read_certificate(view(container), TC_PIV_CERTIFICATE_SLOT, 4, cert) == TC_TLV_LIMIT);
  REQUIRE(piv::read_certificate(view(container), TC_PIV_CERTIFICATE_SLOT, 5, cert) == TC_TLV_OK);
  static TC_GZIP_workspace gzip;
  uint8_t der[8] = {};
  size_t work = 0;
  REQUIRE(piv::decode_certificate(view(container), TC_PIV_CERTIFICATE_SLOT, 5, gzip, work,
                                  buffer{der, sizeof der}, cert) == TC_TLV_OK);
  CHECK(cert.certificate.data == container + 4);
  CHECK(work == 0);
}

TEST_CASE("CBEFF separates signed bytes, fingerprint record and CMS")
{
  const uint8_t fingerprint[] = {
#include "../piv/fingerprint.inc"
  };
  const uint8_t date[] = {20, 24, 2, 29, 12, 30, 0, 'Z'};
  uint8_t encoded[88 + sizeof fingerprint + 2] = {3, 0x0d, 0, 0,    0, sizeof fingerprint,
                                                  0, 2,    0, 0x1b, 2, 1};
  for (size_t offset = 12; offset <= 28; offset += sizeof date)
    std::memcpy(encoded + offset, date, sizeof date);
  encoded[38] = 8;
  encoded[39] = 0x80;
  std::memcpy(encoded + 41, "TEST", 4);
  std::memcpy(encoded + 88, fingerprint, sizeof fingerprint);
  TC_PIV_CBEFF biometric{};
  REQUIRE(piv::read_cbeff(view(encoded), biometric) == TC_TLV_OK);
  CHECK(biometric.signed_content.data == encoded);
  CHECK(biometric.signed_content.length == 88 + sizeof fingerprint);
  CHECK(biometric.signature.data == encoded + 88 + sizeof fingerprint);
  TC_PIV_CBEFF_metadata metadata{};
  REQUIRE(piv::read_cbeff_metadata(view(encoded), metadata) == TC_TLV_OK);
  CHECK(piv::identify_cbeff_format(metadata) == TC_PIV_CBEFF_FINGERPRINT_TEMPLATE);
  TC_PIV_fingerprint_record record{};
  REQUIRE(piv::read_fingerprint(biometric.record, record) == TC_TLV_OK);
  CHECK(record.encoded.data == encoded + 88);
  CHECK(record.view_count == 2);
}

TEST_CASE("TWIC face profile and image bounds")
{
  const uint8_t face[] = {'F',  'A', 'C', 0, '0', '1', '0', 0,    0,    0,    0,   50, 0,
                          1,    0,   0,   0, 36,  0,   0,   0,    0,    0,    0,   0,  0,
                          0,    0,   0,   0, 0,   0,   0,   0,    0,    0,    1,   18, 2,
                          0x58, 1,   2,   0, 0,   0,   0,   0xff, 0xd8, 0xff, 0xd9};
  TC_PIV_face_record record{};
  TC_PIV_face_image image{};
  CHECK(piv::read_face(view(face), TC_PIV_FACE_PROFILE_PIV, record) == TC_TLV_INVALID);
  REQUIRE(piv::read_face(view(face), TC_PIV_FACE_PROFILE_TWIC, record) == TC_TLV_OK);
  REQUIRE(piv::read_face_image(record, 0, image) == TC_TLV_OK);
  CHECK(image.image.data == face + sizeof face - 4);
  CHECK(piv::read_face_image(record, 1, image) == TC_TLV_ARGUMENT);
  CHECK(image.image.data == face + sizeof face - 4);
}

TEST_CASE("Security Object mapping and CMS parsing do not establish trust")
{
  const uint8_t encoded[] = {0xba, 6, 1, 0x30, 0, 16, 0x20, 3, 0xbb, 1, 0, 0xfe, 0};
  TC_PIV_security_object object{};
  REQUIRE(piv::read_security(view(encoded), TC_PIV_SECURITY_CONTENTS, object) == TC_TLV_OK);
  unsigned group = 0;
  REQUIRE(piv::find_security_group(object, 0x3000, group) == TC_TLV_OK);
  CHECK(group == 1);
  CHECK(piv::find_security_group(object, 0x3001, group) == TC_TLV_END);
  CHECK(group == 1);
  const TC_TLV_limits limits{4096, 4096, 64, 8};
  TC_TLV_frame scratch[8];
  const TC_TLV_frames frames{scratch, 8};
  TC_CMS_verification_policy policy{};
  TC_PIV_CMS_object cms{};
  size_t work = 0;
  CHECK(piv::read_cms(object.cms, TC_PIV_CMS_SECURITY, policy, limits, frames, work, cms) ==
        TC_TLV_ARGUMENT);
  policy.attribute_oids = TC_CMS_ATTRIBUTE_OIDS_PIV_TWIC;
  CHECK(piv::read_cms(object.cms, TC_PIV_CMS_SECURITY, policy, limits, frames, work, cms) ==
        TC_TLV_LIMIT);
  int matched = -1;
  work = 4096;
  CHECK(piv::match_cms_identifiers(cms, TC_PIV_CMS_SECURITY, {}, {}, limits, frames, work,
                                   matched) == TC_TLV_ARGUMENT);
  CHECK(matched == -1);

  const TC_PIV_security_signature_request request{};
  const TC_validation_context context{};
  const TC_PIV_security_validation_workspace workspace{};
  TC_PIV_security_map map{};
  CHECK(piv::authenticate_security(request, context, workspace, work, map) == TC_CREDENTIAL_ERROR);
  CHECK(piv::check_security_digest(map, {}, work) == TC_CREDENTIAL_ERROR);
  CHECK(work == 4096);
}

TEST_CASE("Biometric CMS identifier matching reports a mismatch separately from a parse error")
{
  const uint8_t fascn[27] = {4, 25, 1};
  const uint8_t uuid[18] = {4, 16, 2};
  const uint8_t different[16] = {};
  TC_PIV_CMS_object cms{};
  cms.attributes.fascn_octets = view(fascn);
  cms.attributes.entry_uuid_octets = view(uuid);
  const TC_TLV_limits limits{4096, 4096, 64, 8};
  TC_TLV_frame scratch[8];
  const TC_TLV_frames frames{scratch, 8};
  size_t work = 4096;
  int matched = -1;
  const bytes id{fascn + 2, 25};
  REQUIRE(piv::match_cms_identifiers(cms, TC_PIV_CMS_BIOMETRIC, id, {uuid + 2, 16}, limits, frames,
                                     work, matched) == TC_TLV_OK);
  CHECK(matched == 1);
  REQUIRE(piv::match_cms_identifiers(cms, TC_PIV_CMS_BIOMETRIC, id, view(different), limits, frames,
                                     work, matched) == TC_TLV_OK);
  CHECK(matched == 0);
}

TEST_CASE("A missing CVC cannot authenticate a new session or link")
{
  TC_PIV_CVC card{};
  CHECK(piv::read_cvc({}, card) == TC_TLV_INVALID);
  const TC_TLV_limits limits{4096, 4096, 64, 8};
  static TC_EC_workspace workspace;
  size_t work = 4096;
  CHECK(piv::verify_cvc_chain({}, limits, {}, workspace, work, card) == TC_X509_SIGNATURE_ERROR);
  CHECK(work == 4096);
  PIVSM session;
  PIVLink link;
  CHECK_FALSE(piv::sm_peer_matches(session, {}));
  CHECK_FALSE(piv::sm_peer_matches(link, {}));
  size_t padded = 0;
  REQUIRE(piv::sm_ciphertext_size(16, padded) == TC_OK);
  CHECK(padded == 32);
  CHECK(piv::sm_ciphertext_size(SIZE_MAX, padded) == TC_ERROR);
  CHECK(padded == 32);
}
} // namespace
