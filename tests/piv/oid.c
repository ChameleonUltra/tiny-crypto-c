/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/piv_oid.h>
#include "../../src/piv_oid_internal.h"
#include "../../src/twic_oid_internal.h"
#include "munit.h"
#include "test_util.h"
#include <string.h>

/* Appendix A of the Federal PKI CITE guide. Every supported policy must
 * match exactly one namespace, even under the TWIC-compatible PIV profile. */
static void select_policy(uint8_t* encoded, size_t length, TC_PIV_oid_profile profile)
{
  if (length != 10 || encoded[6] != 2)
    return;
  static const uint8_t pairs[][2] = {{6, 8},   {8, 10},  {13, 11}, {17, 13}, {39, 86}, {18, 78},
                                     {19, 79}, {20, 80}, {45, 83}, {46, 84}, {47, 85}};
  for (size_t i = 0; i < sizeof pairs / sizeof pairs[0]; ++i) {
    if (pairs[i][0] != encoded[9])
      continue;
    const TC_bytes oid = {encoded, length};
    encoded[8] = TC_PIV_CITE_TEST_OIDS ? 3 : 48;
    encoded[9] = pairs[i][!TC_PIV_CITE_TEST_OIDS];
    munit_assert_int(TC_PIV_oid_identify(oid, profile), ==, TC_PIV_OID_UNKNOWN);
    munit_assert_int(TC_PIV_oid_identify(oid, TC_PIV_OIDS_TWIC_COMPATIBLE), ==, TC_PIV_OID_UNKNOWN);
    encoded[8] = TC_PIV_CITE_TEST_OIDS ? 48 : 3;
    encoded[9] = pairs[i][TC_PIV_CITE_TEST_OIDS];
    return;
  }
  munit_error("missing policy pair");
}

TC_TEST(identifiers)
{
  static const struct {
    uint8_t suffix[4];
    size_t length;
    TC_PIV_oid kind;
    int piv, twic;
  } cases[] = {{{2, 1, 3, 5}, 4, TC_PIV_OID_POLICY_DIGITAL_SIGNATURE, 0, 1},
               {{2, 1, 3, 6}, 4, TC_PIV_OID_POLICY_COMMON, 1, 1},
               {{2, 1, 3, 8}, 4, TC_PIV_OID_POLICY_DEVICES, 1, 1},
               {{2, 1, 3, 13}, 4, TC_PIV_OID_POLICY_AUTHENTICATION, 1, 1},
               {{2, 1, 3, 17}, 4, TC_PIV_OID_POLICY_CARD_AUTHENTICATION, 1, 1},
               {{2, 1, 3, 39}, 4, TC_PIV_OID_POLICY_CONTENT_SIGNING, 1, 0},
               {{6, 1}, 2, TC_PIV_OID_CHUID_CONTENT, 1, 0},
               {{6, 2}, 2, TC_PIV_OID_BIOMETRIC_CONTENT, 1, 0},
               {{6, 5}, 2, TC_PIV_OID_SIGNER_NAME, 1, 0},
               {{6, 6}, 2, TC_PIV_OID_FASCN, 1, 1},
               {{6, 7}, 2, TC_PIV_OID_CONTENT_SIGNING, 1, 1},
               {{6, 8}, 2, TC_PIV_OID_CARD_AUTHENTICATION, 1, 1},
               {{6, 9, 1}, 3, TC_PIV_OID_BACKGROUND_CHECK, 1, 1}};
  static const uint8_t roots[][8] = {{0x60, 0x86, 0x48, 1, 0x65, 3},
                                     {0x2b, 6, 1, 4, 1, 0x81, 0xe3, 0x52}};
  static const size_t root_lengths[] = {6, 8};
  uint8_t encoded[16];
  for (size_t i = 0; i < sizeof cases / sizeof *cases; ++i) {
    for (unsigned twic = 0; twic < 2; ++twic) {
      const size_t root = root_lengths[twic], length = root + cases[i].length;
      memcpy(encoded, roots[twic], root);
      memcpy(encoded + root, cases[i].suffix, cases[i].length);
      if (!twic && cases[i].piv)
        select_policy(encoded, length, TC_PIV_OIDS_ONLY);
      const TC_bytes oid = {encoded, length};
      munit_assert_int(TC_PIV_oid_identify(oid, TC_PIV_OIDS_ONLY), ==,
                       !twic && cases[i].piv ? cases[i].kind : TC_PIV_OID_UNKNOWN);
      munit_assert_int(TC_PIV_oid_identify(oid, TC_PIV_OIDS_TWIC_COMPATIBLE), ==,
                       (twic ? cases[i].twic : cases[i].piv) ? cases[i].kind : TC_PIV_OID_UNKNOWN);
      for (size_t prefix = 0; prefix < length; ++prefix)
        munit_assert_int(
            TC_PIV_oid_identify((TC_bytes){encoded, prefix}, TC_PIV_OIDS_TWIC_COMPATIBLE), ==,
            TC_PIV_OID_UNKNOWN);
      encoded[length] = 0;
      munit_assert_int(
          TC_PIV_oid_identify((TC_bytes){encoded, length + 1}, TC_PIV_OIDS_TWIC_COMPATIBLE), ==,
          TC_PIV_OID_UNKNOWN);
      for (size_t byte = 0; byte < root; ++byte) {
        encoded[byte] ^= 1;
        munit_assert_int(TC_PIV_oid_identify(oid, TC_PIV_OIDS_TWIC_COMPATIBLE), ==,
                         TC_PIV_OID_UNKNOWN);
        encoded[byte] ^= 1;
      }
      encoded[length - 1] |= 0x80; /* Unfinished base-128 arc. */
      munit_assert_int(TC_PIV_oid_identify(oid, TC_PIV_OIDS_TWIC_COMPATIBLE), ==,
                       TC_PIV_OID_UNKNOWN);
    }
  }
  munit_assert_int(TC_PIV_oid_identify((TC_bytes){NULL, 8}, TC_PIV_OIDS_TWIC_COMPATIBLE), ==,
                   TC_PIV_OID_UNKNOWN);
  munit_assert_int(TC_PIV_oid_identify((TC_bytes){encoded, 8}, (TC_PIV_oid_profile)99), ==,
                   TC_PIV_OID_UNKNOWN);
  return MUNIT_OK;
}

/* The static content-signing policy OID span matches and identifies cleanly. */
TC_TEST(contents)
{
  uint8_t content_signing_policy[] = {0x60, 0x86, 0x48, 1, 0x65, 3, 2, 1, 3, 39};
  select_policy(content_signing_policy, sizeof content_signing_policy, TC_PIV_OIDS_ONLY);
  const TC_bytes* oid = tc_piv_content_signing_policy_oid();
  munit_assert_not_null(oid);
  munit_assert_size(oid->length, ==, sizeof content_signing_policy);
  munit_assert_memory_equal(sizeof content_signing_policy, oid->data, content_signing_policy);
  munit_assert_int(TC_PIV_oid_identify(*oid, TC_PIV_OIDS_ONLY), ==,
                   TC_PIV_OID_POLICY_CONTENT_SIGNING);
  munit_assert_int(TC_PIV_oid_identify(*oid, TC_PIV_OIDS_TWIC_COMPATIBLE), ==,
                   TC_PIV_OID_POLICY_CONTENT_SIGNING);
  return MUNIT_OK;
}

/* PIV-I and CertiPath CIV OIDs and strict profile isolation. */
TC_TEST(pivi_and_civ)
{
  static const uint8_t piv_root[] = {0x60, 0x86, 0x48, 1, 0x65, 3};
  static const uint8_t civ_root[] = {0x2b, 6, 1, 4, 1, 0x81, 0xbb, 0x53};
  static const struct {
    uint8_t suffix[4];
    size_t length;
    TC_PIV_oid kind;
    int civ_accepts;
  } pivi_cases[] = {
      {{2, 1, 3, 18}, 4, TC_PIV_OID_POLICY_AUTHENTICATION, 0},
      {{2, 1, 3, 19}, 4, TC_PIV_OID_POLICY_CARD_AUTHENTICATION, 0},
      {{2, 1, 3, 20}, 4, TC_PIV_OID_POLICY_CONTENT_SIGNING, 0},
      {{2, 1, 3, 45}, 4, TC_PIV_OID_POLICY_AUTHENTICATION, 0},
      {{2, 1, 3, 46}, 4, TC_PIV_OID_POLICY_CARD_AUTHENTICATION, 0},
      {{2, 1, 3, 47}, 4, TC_PIV_OID_POLICY_CONTENT_SIGNING, 0},
      {{8, 7}, 2, TC_PIV_OID_CONTENT_SIGNING, 0},
  };
  static const struct {
    uint8_t suffix[4];
    size_t length;
    TC_PIV_oid kind;
  } civ_cases[] = {
      {{1, 1, 2, 1}, 4, TC_PIV_OID_POLICY_SOFTWARE},
      {{1, 1, 2, 2}, 4, TC_PIV_OID_POLICY_AUTHENTICATION},
      {{1, 1, 2, 3}, 4, TC_PIV_OID_POLICY_CARD_AUTHENTICATION},
      {{1, 1, 2, 4}, 4, TC_PIV_OID_POLICY_CONTENT_SIGNING},
  };
  uint8_t encoded[16];
  for (size_t i = 0; i < sizeof pivi_cases / sizeof *pivi_cases; ++i) {
    const size_t length = sizeof piv_root + pivi_cases[i].length;
    memcpy(encoded, piv_root, sizeof piv_root);
    memcpy(encoded + sizeof piv_root, pivi_cases[i].suffix, pivi_cases[i].length);
    select_policy(encoded, length, TC_PIV_OIDS_PIVI);
    const TC_bytes oid = {encoded, length};
    munit_assert_int(TC_PIV_oid_identify(oid, TC_PIV_OIDS_PIVI), ==, pivi_cases[i].kind);
    munit_assert_int(TC_PIV_oid_identify(oid, TC_PIV_OIDS_ONLY), ==, TC_PIV_OID_UNKNOWN);
    munit_assert_int(TC_PIV_oid_identify(oid, TC_PIV_OIDS_TWIC_COMPATIBLE), ==, TC_PIV_OID_UNKNOWN);
    munit_assert_int(TC_PIV_oid_identify(oid, TC_PIV_OIDS_CIV), ==,
                     pivi_cases[i].civ_accepts ? pivi_cases[i].kind : TC_PIV_OID_UNKNOWN);
    for (size_t prefix = 0; prefix < length; ++prefix)
      munit_assert_int(TC_PIV_oid_identify((TC_bytes){encoded, prefix}, TC_PIV_OIDS_PIVI), ==,
                       TC_PIV_OID_UNKNOWN);
  }
  for (size_t i = 0; i < sizeof civ_cases / sizeof *civ_cases; ++i) {
    const size_t length = sizeof civ_root + civ_cases[i].length;
    memcpy(encoded, civ_root, sizeof civ_root);
    memcpy(encoded + sizeof civ_root, civ_cases[i].suffix, civ_cases[i].length);
    const TC_bytes oid = {encoded, length};
    munit_assert_int(TC_PIV_oid_identify(oid, TC_PIV_OIDS_CIV), ==, civ_cases[i].kind);
    munit_assert_int(TC_PIV_oid_identify(oid, TC_PIV_OIDS_ONLY), ==, TC_PIV_OID_UNKNOWN);
    munit_assert_int(TC_PIV_oid_identify(oid, TC_PIV_OIDS_TWIC_COMPATIBLE), ==, TC_PIV_OID_UNKNOWN);
    munit_assert_int(TC_PIV_oid_identify(oid, TC_PIV_OIDS_PIVI), ==, TC_PIV_OID_UNKNOWN);
    for (size_t prefix = 0; prefix < length; ++prefix)
      munit_assert_int(TC_PIV_oid_identify((TC_bytes){encoded, prefix}, TC_PIV_OIDS_CIV), ==,
                       TC_PIV_OID_UNKNOWN);
    for (size_t byte = 0; byte < sizeof civ_root; ++byte) {
      encoded[byte] ^= 1;
      munit_assert_int(TC_PIV_oid_identify(oid, TC_PIV_OIDS_CIV), ==, TC_PIV_OID_UNKNOWN);
      encoded[byte] ^= 1;
    }
  }
  /* Shared SP 800-73 CMS/CardAuth OIDs work under PIV-I and CIV; Federal PIV
   * policy OIDs do not. */
  static const uint8_t piv_card_auth_eku[] = {0x60, 0x86, 0x48, 1, 0x65, 3, 6, 8};
  static const uint8_t piv_card_auth_policy[] = {0x60, 0x86, 0x48, 1, 0x65, 3, 2, 1, 3, 17};
  static const uint8_t piv_content_eku[] = {0x60, 0x86, 0x48, 1, 0x65, 3, 6, 7};
  munit_assert_int(TC_PIV_oid_identify((TC_bytes){piv_card_auth_eku, sizeof piv_card_auth_eku},
                                       TC_PIV_OIDS_PIVI),
                   ==, TC_PIV_OID_CARD_AUTHENTICATION);
  munit_assert_int(
      TC_PIV_oid_identify((TC_bytes){piv_card_auth_eku, sizeof piv_card_auth_eku}, TC_PIV_OIDS_CIV),
      ==, TC_PIV_OID_CARD_AUTHENTICATION);
  munit_assert_int(
      TC_PIV_oid_identify((TC_bytes){piv_card_auth_policy, sizeof piv_card_auth_policy},
                          TC_PIV_OIDS_PIVI),
      ==, TC_PIV_OID_UNKNOWN);
  munit_assert_int(
      TC_PIV_oid_identify((TC_bytes){piv_card_auth_policy, sizeof piv_card_auth_policy},
                          TC_PIV_OIDS_CIV),
      ==, TC_PIV_OID_UNKNOWN);
  munit_assert_int(
      TC_PIV_oid_identify((TC_bytes){piv_content_eku, sizeof piv_content_eku}, TC_PIV_OIDS_PIVI),
      ==, TC_PIV_OID_UNKNOWN);
  munit_assert_int(
      TC_PIV_oid_identify((TC_bytes){piv_content_eku, sizeof piv_content_eku}, TC_PIV_OIDS_CIV), ==,
      TC_PIV_OID_CONTENT_SIGNING);
  /* PIV-I content-signing policy table exposes both FBCA (.20) and Common (.47). */
  size_t count = 0;
  const TC_bytes* pivi_policies = tc_pivi_content_signing_policy_oids(&count);
  munit_assert_not_null(pivi_policies);
  munit_assert_size(count, ==, 2);
  for (size_t i = 0; i < count; ++i) {
    munit_assert_int(TC_PIV_oid_identify(pivi_policies[i], TC_PIV_OIDS_PIVI), ==,
                     TC_PIV_OID_POLICY_CONTENT_SIGNING);
    munit_assert_int(TC_PIV_oid_identify(pivi_policies[i], TC_PIV_OIDS_ONLY), ==,
                     TC_PIV_OID_UNKNOWN);
  }
  static const uint8_t expected_civ_policy[] = {0x2b, 6, 1, 4, 1, 0x81, 0xbb, 0x53, 1, 1, 2, 4};
  const TC_bytes civ_policy = TC_PIV_civ_content_signing_policy();
  munit_assert_size(civ_policy.length, ==, sizeof expected_civ_policy);
  munit_assert_memory_equal(sizeof expected_civ_policy, civ_policy.data, expected_civ_policy);
  munit_assert_int(TC_PIV_oid_identify(civ_policy, TC_PIV_OIDS_CIV), ==,
                   TC_PIV_OID_POLICY_CONTENT_SIGNING);
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {{"/identifiers", identifiers, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {"/contents", contents, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {"/pivi-and-civ", pivi_and_civ, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  MunitSuite suite = {"/piv/oid", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
