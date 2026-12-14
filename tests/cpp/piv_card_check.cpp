/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "doctest.h"
#include "fascn_fixture.h"
#include <tiny_crypto/piv_card.hpp>
#include <tiny_crypto/piv_card_check.hpp>
#include <cstring>

TEST_CASE("PIV card report find and acceptance")
{
  static tiny_crypto::piv_card_report report;
  std::memset(&report, 0, sizeof report);
  report.checks[0] = {TC_CREDENTIAL_VALID, 0x0500, 0, TC_PIV_CHECK_KEY_PROOF, TC_PIV_CHECK_PASSED,
                      TC_PIV_REASON_NONE,  0x9e};
  report.checks[1] = {
      TC_CREDENTIAL_UNAVAILABLE, 0x3000, 0, TC_PIV_CHECK_CHUID, TC_PIV_CHECK_NOT_CHECKABLE,
      TC_PIV_REASON_NO_EVIDENCE, 0};
  report.count = 2;
  const tiny_crypto::piv_check_requirement card_auth[] = {{TC_PIV_CHECK_KEY_PROOF, 0x9e, 0}};
  const tiny_crypto::piv_check_requirement chuid[] = {{TC_PIV_CHECK_CHUID, 0, 0}};
  CHECK(tiny_crypto::piv_card_report_accepts(report, card_auth));
  CHECK_FALSE(tiny_crypto::piv_card_report_accepts(report, chuid));
  CHECK_FALSE(tiny_crypto::piv_card_report_accepts(report, card_auth, 0));
  const tiny_crypto::piv_check* found = tiny_crypto::piv_card_report_find(report, chuid[0]);
  REQUIRE(found != nullptr);
  CHECK(found->reason == TC_PIV_REASON_NO_EVIDENCE);
}

TEST_CASE("PIV card check argument errors")
{
  static tiny_crypto::piv_card_report report;
  static tiny_crypto::piv_card_check_workspace workspace;
  std::memset(&report, 0xa5, sizeof report);
  const tiny_crypto::piv_card_check_request request = {};
  size_t work = 1000;
  CHECK(tiny_crypto::piv_card_check(request, workspace, work, report) == TC_PIV_ARGUMENT);
  CHECK(work == 1000);
  const uint8_t* bytes = reinterpret_cast<const uint8_t*>(&report);
  size_t changed = 0;
  for (size_t i = 0; i < sizeof report; ++i)
    changed += bytes[i] != 0xa5;
  CHECK(changed == 0);

  const tiny_crypto::piv_card_certificate_request certificate = {};
  const TC_validation_context context = {};
  tiny_crypto::piv_card_certificate_result result;
  CHECK(tiny_crypto::piv_card_certificate_validate(certificate, context, work, result) ==
        TC_CREDENTIAL_ERROR);
#if TC_X509_NEEDS_OCSP_VERIFY
  const tiny_crypto::piv_card_certificate_ocsp leaf = {};
  CHECK(tiny_crypto::piv_card_certificate_validate_with_ocsp(certificate, context, leaf, work,
                                                             result) == TC_CREDENTIAL_ERROR);
  CHECK(work == 1000);
#endif
}

TEST_CASE("TWIC subjectAltName stays bound to the selected reader profile")
{
  using namespace tiny_crypto;
  uint8_t san[45] = {0x30, 43,   0xa0, 41,   6, 10, 0x2b, 6,  1, 4,
                     1,    0x81, 0xe3, 0x52, 6, 6,  0xa0, 27, 4, 25};
  std::memcpy(san + 20, test_card_fascn, sizeof test_card_fascn);
  const bytes name{san, sizeof san}, oid{san + 6, 10}, id{test_card_fascn, sizeof test_card_fascn};
  CHECK(piv::identify_oid(oid, TC_PIV_OIDS_ONLY) == TC_PIV_OID_UNKNOWN);
  CHECK(piv::identify_oid(oid, TC_PIV_OIDS_TWIC_COMPATIBLE) == TC_PIV_OID_FASCN);
  CHECK(piv::identify_oid(piv::civ_content_signing_policy(), TC_PIV_OIDS_CIV) ==
        TC_PIV_OID_POLICY_CONTENT_SIGNING);
  TC_TLV_frame scratch[8];
  const TC_TLV_limits limits{512, 512, 64, 8};
  const TC_TLV_frames frames{scratch, 8};
  size_t work = 0;
  TC_PIV_card_identifiers ids{};
  CHECK(twic::read_card_identifiers(name, TC_TWIC_NEXGEN_CARD, limits, frames, work, ids) ==
        TC_TLV_LIMIT);
  work = 100000;
  CHECK(piv::read_card_identifiers(name, TC_PIV_CARD, limits, frames, work, ids) == TC_TLV_INVALID);
  REQUIRE(twic::read_card_identifiers(name, TC_TWIC_NEXGEN_CARD, limits, frames, work, ids) ==
          TC_TLV_OK);
  CHECK(ids.fascn_oid.data == oid.data);
  uint8_t guid[16]{};
  int matched = 0;
  REQUIRE(twic::match_card_identifiers(ids, id, {guid, sizeof guid}, work, matched) == TC_TLV_OK);
  CHECK(matched == 1);
  CHECK(piv::match_card_identifiers(ids, id, {guid, 1}, work, matched) == TC_TLV_ARGUMENT);
  CHECK(matched == 1);
  CHECK(piv::read_authentication_identifiers(name, {guid, 1}, limits, frames, work, ids) ==
        TC_TLV_ARGUMENT);
  CHECK(twic::read_authentication_identifiers(name, {guid, 1}, limits, frames, work, ids) ==
        TC_TLV_ARGUMENT);
  TC_PIV_CHUID_profile selected{};
  REQUIRE(piv_card_chuid_profile(TC_PIV_APPLICATION_TWIC, TC_TWIC_NEXGEN_CARD, TC_CHUID_PROFILE_PIV,
                                 selected) == TC_TLV_OK);
  CHECK(selected == TC_CHUID_PROFILE_TWIC_SIGNED);
}

TEST_CASE("Inventory target count and certificate identity respect invalid requests")
{
  TC_PIV_inventory inventory{};
  TC_TLV_limits limits{};
  static TC_PIV_crl_target_workspace scratch{};
  TC_X509_crl_target targets[1]{};
  size_t work = 1000, count = 7;
  inventory.count = 1;
  CHECK(tiny_crypto::piv_card_crl_targets(inventory, limits, scratch, work, targets, count) ==
        TC_PIV_ARGUMENT);
  CHECK(count == 7);
  TC_PIV_certificate_identity_request request{};
  TC_X509_workspace workspace{};
  TC_PIV_certificate_identity identity{};
  CHECK(tiny_crypto::piv::read_certificate_identity(request, limits, workspace, work, identity) ==
        TC_TLV_ARGUMENT);
  CHECK(work == 1000);
}
