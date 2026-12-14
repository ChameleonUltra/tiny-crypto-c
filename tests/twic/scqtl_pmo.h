/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/cms.h>
#include <tiny_crypto/lds.h>
#include <tiny_crypto/piv_biometric.h>
#include <tiny_crypto/piv_cbeff.h>
#include <tiny_crypto/piv_security.h>
#include <tiny_crypto/twic_tpk.h>

static void pmo_captured_security(const char* directory);

static const capture* pmo_card(const char* directory)
{
  for (size_t i = 0; i < sizeof cards / sizeof *cards; ++i)
    if (strcmp(cards[i].directory, directory) == 0)
      return &cards[i];
  munit_errorf("Missing PMO recording %s", directory);
}

/* TWIC Part 3 (2026) section 4.4.4, notes 27 and 28. Both routes use
 * the same credential identifier. The path suite checks issuers separately. */
static void check_pmo_identity(const capture* card, TC_bytes encoded,
                               TC_PIV_certificate_profile slot)
{
  uint8_t decoded[4096], saved[8192];
  munit_assert_size(encoded.length, >, 0);
  const TC_bytes der = decode_certificate(encoded, slot, (TC_buffer){decoded, sizeof decoded});
  const TC_PIV_certificate_identity identity = nexgen_identity(der);
  const TC_bytes original = read_fixture(card->directory, "signed-chuid.bin", saved, sizeof saved);
  const TC_PIV_CHUID chuid = read_twic_chuid(original);
  size_t work = 1000000;
  int matched = 0;
  munit_assert_int(TC_TWIC_card_identifiers_match(&identity.identifiers, chuid.fascn,
                                                  chuid.card_uuid, &work, &matched),
                   ==, TC_TLV_OK);
  munit_assert_int(matched, ==, 1);
}

static void check_both_identities(const capture* card)
{
  uint8_t storage[8192];
  const TC_buffer output = {storage, sizeof storage};
  const TC_bytes piv = replay_piv(card, PIV_RECORDED_OBJECTS, output);
  check_pmo_identity(card, piv, TC_PIV_CERTIFICATE_SLOT);
  const TC_bytes twic = replay_twic(card, output);
  check_pmo_identity(card, twic, TC_PIV_CERTIFICATE_TWIC);
}

TC_TEST(pmo_dual_mode)
{
  check_both_identities(pmo_card("TC-01-all-9e-le-00"));
  return MUNIT_OK;
}

TC_TEST(pmo_nexgen_only)
{
  const capture* card = pmo_card("TC-40-all-9e-le-00");
  uint8_t storage[8192];
  const TC_buffer output = {storage, sizeof storage};
  pmo_captured_security(card->directory);
  /* Keep the successful SELECT and the seven recorded GET DATA commands.
   * Only this test models an empty PIV application. There is no certificate
   * or proof response, and the original PIV transcript stays intact. */
  tc_script_step empty[8] = {card->piv[0]};
  size_t count = 1;
  for (size_t i = 1; i < card->piv_count; ++i) {
    const char* command = card->piv[i].command;
    if (strncmp(command, "00cb", 4) == 0) {
      munit_assert_size(count, <, sizeof empty / sizeof *empty);
      empty[count++] = (tc_script_step){.command = command, .response = "9000"};
    }
  }
  munit_assert_size(count, ==, sizeof empty / sizeof *empty);
  capture synthetic = *card;
  synthetic.piv = empty;
  synthetic.piv_count = count;
  const TC_bytes missing = replay_piv(&synthetic, PIV_EMPTY_OBJECTS, output);
  munit_assert_size(missing.length, ==, 0);
  TC_PIV_certificate certificate;
  munit_assert_int(TC_PIV_certificate_read(missing, TC_PIV_CERTIFICATE_SLOT,
                                           TC_PIV_CERTIFICATE_RECOMMENDED_BYTES, &certificate),
                   ==, TC_TLV_INVALID);
  const TC_bytes twic = replay_twic(card, output);
  check_pmo_identity(card, twic, TC_PIV_CERTIFICATE_TWIC);
  return MUNIT_OK;
}

/* Check the selected SignerInfo against the envelope's digestAlgorithms
 * (RFC 5652 sections 5.1 and 5.3). Signature verification is a separate check. */
static void pmo_digest(const TC_PIV_CMS_object* object, TC_hash_algorithm expected)
{
  TC_TLV_frame frames[32];
  size_t work = 2000000;
  TC_hash_algorithm actual;
  munit_assert_int(TC_CMS_digest_algorithms_check(&object->envelope,
                                                  &object->signer.digest_algorithm, &limits,
                                                  (TC_TLV_frames){frames, 32}, &work, &actual),
                   ==, TC_TLV_OK);
  munit_assert_int(actual, ==, expected);
}

static void golden_face(const char* directory, TC_hash_algorithm expected)
{
  uint8_t data[16384];
  TC_PIV_CBEFF face;
  munit_assert_int(read_face(directory, (TC_buffer){data, sizeof data}, &face), ==, TC_OK);
  const TC_PIV_CMS_object biometric = read_cms(face.signature, TC_PIV_CMS_BIOMETRIC);
  pmo_digest(&biometric, expected);

  /* SP 800-76-2 Table 12, fields 24 and 25. These three records have a
   * single image with zero feature points. Its image information follows
   * the 14-byte record header and 20-byte facial information block. */
  const TC_bytes record = face.record;
  munit_assert_size(record.length, >=, 46);
  munit_assert_uint8(record.data[12], ==, 0);
  munit_assert_uint8(record.data[13], ==, 1);
  munit_assert_uint8(record.data[18], ==, 0);
  munit_assert_uint8(record.data[19], ==, 0);
  munit_assert_uint8(record.data[40], ==, 0);
  munit_assert_uint8(record.data[41], ==, 0);
  TC_PIV_face_record parsed;
  munit_assert_int(TC_PIV_face_read(record, TC_PIV_FACE_PROFILE_TWIC, &parsed), ==, TC_TLV_INVALID);
  TC_secure_zero(data, sizeof data);
}

TC_TEST(pmo_face_metadata)
{
  golden_face("TC-01-all-9e-le-00", TC_HASH_SHA384);
  golden_face("TC-39-all-9e-le-00", TC_HASH_SHA1);
  golden_face("TC-40-all-9e-le-00", TC_HASH_SHA256);
  return MUNIT_OK;
}

static TC_TLV_element pmo_field(TC_TLV_reader* reader, uint8_t tag)
{
  TC_TLV_element field;
  munit_assert_int(TC_TLV_next(reader, &field), ==, TC_TLV_OK);
  munit_assert_size(field.header.tag_length, ==, 1);
  munit_assert_uint8(field.header.tag[0], ==, tag);
  return field;
}

static void pmo_lds(const TC_PIV_CMS_object* object, const TC_PIV_security_object* security,
                    TC_TLV_result expected)
{
  TC_TLV_frame frames[32];
  size_t work = 2000000;
  uint8_t joined[1024];
  TC_LDS_security_object lds;
  munit_assert_int(TC_LDS_read_content(object->envelope.content, &limits,
                                       (TC_TLV_frames){frames, 32}, &work,
                                       (TC_buffer){joined, sizeof joined}, &lds),
                   ==, expected);
  if (expected == TC_TLV_OK) {
    munit_assert_int(lds.hash, ==, TC_HASH_SHA256);
    munit_assert_uint(lds.groups, ==, security->groups);
  }
}

static void tc39_twic_digest(const char* directory, unsigned id, TC_bytes digest)
{
  static const char* const files[] = {
      [4] = "fingerprint.bin", [6] = "printed.bin", [7] = "face.bin", [9] = "unsigned-chuid.bin"};
  munit_assert_uint(id, <, sizeof files / sizeof *files);
  munit_assert_not_null(files[id]);
  uint8_t data[8192], actual[TC_SHA1_DIGESTLEN];
  const TC_bytes encoded = read_fixture(directory, files[id], data, sizeof data);
  munit_assert_int(TC_SHA1_digest(fixture_value(encoded, 0x53), actual), ==, TC_OK);
  munit_assert_memory_equal(sizeof actual, digest.data, actual);
}

/* Inspect TC-39's inconsistent group lengths only after the public LDS
 * reader rejects them. These fixture checks produce no validation result. */
static void tc39_groups(const TC_PIV_security_object* security, const TC_PIV_CMS_object* object,
                        TC_bytes signed_chuid, const char* twic_directory)
{
  TC_TLV_frame frames[32];
  TC_TLV_frames scratch = {frames, 32};
  size_t work = 2000000;
  const TC_bytes content = object->envelope.content;
  pmo_lds(object, security, TC_TLV_INVALID);

  TC_TLV_reader fields, groups;
  TC_TLV_element end;
  const TC_bytes body = fixture_value(fixture_value(content, 4), 0x30);
  munit_assert_int(TC_TLV_reader_init(&fields, body, TC_TLV_DER, &limits), ==, TC_TLV_OK);
  const TC_bytes version = pmo_field(&fields, 2).value;
  munit_assert_size(version.length, ==, 1);
  munit_assert_uint8(version.data[0], ==, 0);
  TC_DER_algorithm declared;
  munit_assert_int(TC_DER_algorithm_identifier(pmo_field(&fields, 0x30).encoded, &declared), ==,
                   TC_TLV_OK);
  TC_hash_algorithm hash;
  munit_assert_int(
      TC_CMS_digest_algorithms_check(&object->envelope, &declared, &limits, scratch, &work, &hash),
      ==, TC_TLV_OK);
  munit_assert_int(hash, ==, TC_HASH_SHA1);
  const TC_bytes entries = pmo_field(&fields, 0x30).value;
  munit_assert_int(TC_TLV_next(&fields, &end), ==, TC_TLV_END);
  munit_assert_int(TC_TLV_reader_init(&groups, entries, TC_TLV_DER, &limits), ==, TC_TLV_OK);

  unsigned number;
  munit_assert_int(TC_PIV_security_group_find(security, 0x3000, &number), ==, TC_TLV_OK);
  munit_assert_uint(number, ==, 2);
  unsigned remaining = security->groups;
  while (remaining) {
    TC_TLV_reader pair;
    const TC_bytes entry = pmo_field(&groups, 0x30).value;
    munit_assert_int(TC_TLV_reader_init(&pair, entry, TC_TLV_DER, &limits), ==, TC_TLV_OK);
    const TC_bytes group = pmo_field(&pair, 2).value;
    munit_assert_size(group.length, ==, 1);
    const unsigned id = group.data[0];
    munit_assert_uint(id, >=, 1);
    munit_assert_uint(id, <=, TC_LDS_MAX_GROUPS);
    const unsigned bit = 1u << (id - 1);
    munit_assert_uint(remaining & bit, !=, 0);
    remaining &= ~bit;
    const TC_bytes digest = pmo_field(&pair, 4).value;
    munit_assert_int(TC_TLV_next(&pair, &end), ==, TC_TLV_END);
    if (id == number) {
      uint8_t actual[TC_SHA256_DIGESTLEN];
      munit_assert_int(TC_SHA256_digest(fixture_value(signed_chuid, 0x53), actual), ==, TC_OK);
      munit_assert_size(digest.length, ==, sizeof actual);
      munit_assert_memory_equal(sizeof actual, digest.data, actual);
    } else {
      munit_assert_size(digest.length, ==, TC_SHA1_DIGESTLEN);
      if (twic_directory)
        tc39_twic_digest(twic_directory, id, digest);
    }
  }
  munit_assert_int(TC_TLV_next(&groups, &end), ==, TC_TLV_END);
}

TC_TEST(pmo_golden_sha1)
{
  const capture* card = pmo_card("TC-39-all-9e-le-00");
  munit_assert_false(card->legacy);
  check_both_identities(card);
  uint8_t data[8192], signed_data[8192];
  for (int piv = 0; piv <= 1; ++piv) {
    const TC_bytes encoded =
        read_fixture(card->directory, piv ? "piv-security.bin" : "security.bin", data, sizeof data);
    TC_PIV_security_object security;
    munit_assert_int(TC_PIV_security_read(encoded, TC_PIV_SECURITY_CONTAINER, &security), ==,
                     TC_TLV_OK);
    const TC_PIV_CMS_object object = read_cms(security.cms, TC_PIV_CMS_SECURITY);
    pmo_digest(&object, TC_HASH_SHA1);
    const TC_bytes signed_chuid =
        read_fixture(card->directory, piv ? "piv-signed-chuid.bin" : "signed-chuid.bin",
                     signed_data, sizeof signed_data);
    TC_PIV_CHUID chuid;
    munit_assert_int(
        TC_PIV_CHUID_read(signed_chuid, TC_PIV_CHUID_CONTAINER,
                          piv ? TC_CHUID_PROFILE_PIV_SP800_73_4 : TC_CHUID_PROFILE_TWIC_SIGNED,
                          &chuid),
        ==, TC_TLV_OK);
    const TC_PIV_CMS_object document = read_cms(chuid.signature, TC_PIV_CMS_CHUID);
    pmo_digest(&document, TC_HASH_SHA256);
    if (piv) {
      const TC_X509_certificate signer = read_certificate(document.certificate);
      check_chuid_signature(&document, &signer.public_key, &chuid, RSA_PARAMETERS_OMITTED);
      check_signed_object(&object, &signer.public_key, (TC_bytes){0}, RSA_PARAMETERS_OMITTED);
    }
    tc39_groups(&security, &object, signed_chuid, piv ? NULL : card->directory);
  }
  return MUNIT_OK;
}

static void pmo_captured_security(const char* directory)
{
  uint8_t data[8192];
  TC_PIV_security_object security;
  const TC_bytes piv = read_fixture(directory, "piv-security.bin", data, sizeof data);
  munit_assert_int(TC_PIV_security_read(piv, TC_PIV_SECURITY_CONTAINER, &security), ==, TC_TLV_OK);
  static const uint8_t empty[] = {0x53, 0};
  munit_assert_int(
      TC_PIV_security_read((TC_bytes){empty, sizeof empty}, TC_PIV_SECURITY_CONTAINER, &security),
      ==, TC_TLV_INVALID);
  const TC_bytes twic = read_fixture(directory, "security.bin", data, sizeof data);
  munit_assert_int(TC_PIV_security_read(twic, TC_PIV_SECURITY_CONTAINER, &security), ==, TC_TLV_OK);
  const TC_PIV_CMS_object object = read_cms(security.cms, TC_PIV_CMS_SECURITY);
  pmo_digest(&object, TC_HASH_SHA256);
  pmo_lds(&object, &security, TC_TLV_OK);
}
