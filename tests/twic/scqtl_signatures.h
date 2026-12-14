/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */

static TC_status decrypt_fixture(const char* directory, const char* file, TC_buffer data,
                                 TC_bytes* contents)
{
  uint8_t tpk[64];
  TC_TWIC_tpk key;
  TC_bytes fields = fixture_value(read_fixture(directory, "tpk.bin", tpk, sizeof tpk), 0x53);
  munit_assert_int(TC_TWIC_tpk_read(fields, TC_TWIC_TPK_CONTENTS, &key), ==, TC_TLV_OK);
  TC_bytes object = read_fixture(directory, file, data.data, data.capacity);
  TC_bytes body = fixture_value(fixture_value(object, 0x53), 0xbc);
  size_t length = SIZE_MAX;
  TC_status status =
      TC_TWIC_object_decrypt(&key, (TC_buffer){(uint8_t*)body.data, body.length}, &length);
  TC_secure_zero(&key, sizeof key);
  TC_secure_zero(tpk, sizeof tpk);
  if (status != TC_OK) {
    munit_assert_size(length, ==, SIZE_MAX);
    for (size_t i = 0; i < body.length; ++i)
      munit_assert_uint8(body.data[i], ==, 0);
    return status;
  }
  *contents = (TC_bytes){body.data, length};
  return TC_OK;
}

static TC_status read_face(const char* directory, TC_buffer data, TC_PIV_CBEFF* face)
{
  TC_bytes contents;
  const TC_status status = decrypt_fixture(directory, "face.bin", data, &contents);
  if (status != TC_OK)
    return status;
  munit_assert_int(TC_PIV_CBEFF_read(contents, face), ==, TC_TLV_OK);
  return TC_OK;
}

static const TC_CMS_verification_policy cms_policy = {
    .envelope = TC_CMS_ENVELOPE_DER,
    .attribute_oids = TC_CMS_ATTRIBUTE_OIDS_PIV_TWIC,
};

static TC_PIV_CMS_object read_cms(TC_bytes encoded, TC_PIV_CMS_kind kind)
{
  TC_PIV_CMS_object object;
  TC_TLV_frame frames[32];
  size_t work = 2000000;
  munit_assert_int(TC_PIV_CMS_read(encoded, kind, &cms_policy, &limits, (TC_TLV_frames){frames, 32},
                                   &work, &object),
                   ==, TC_TLV_OK);
  return object;
}

static TC_PIV_CMS_object read_signed_chuid(TC_bytes encoded, TC_PIV_CHUID* chuid)
{
  *chuid = read_twic_chuid(encoded);
  return read_cms(chuid->signature, TC_PIV_CMS_CHUID);
}

/* RFC 5652 sections 5.4 and 5.6. Distinguish signed attributes over a
 * different content digest from a bad signature over the attributes. */
typedef enum {
  SIGNED_CONTENT_VALID,
  RSA_PARAMETERS_OMITTED,
  CONTENT_DIGEST_MISMATCH,
  ATTRIBUTE_SIGNATURE_INVALID
} expectation;

typedef struct {
  unsigned calls;
  TC_X509_signature_result result;
} verification;

static TC_X509_signature_result verify_digest(void* context, TC_bytes digest,
                                              const TC_signature_algorithm* algorithm,
                                              TC_bytes signature, const TC_X509_public_key* key,
                                              size_t* work)
{
  verification* observed = context;
  const TC_X509_signature_provider native = native_provider();
  ++observed->calls;
  observed->result = native.verify_digest(native.context, digest, algorithm, signature, key, work);
  return observed->result;
}

static void check_signed_object(const TC_PIV_CMS_object* object, const TC_X509_public_key* key,
                                TC_bytes detached, expectation expected)
{
  verification observed = {0};
  const TC_X509_signature_provider provider = {NULL, &observed, verify_digest};
  TC_CMS_signer_verify_request request = {
      &object->signer, object->envelope.content_type, cms_policy, key, &provider, &limits};
  TC_TLV_frame frames[32];
  const TC_CMS_signature_workspace scratch = {{frames, 32}, NULL, 0};
  size_t work = 2000000;
  const int attached = object->envelope.has_content;
  munit_assert_int(attached, ==, detached.length == 0);
  const TC_bytes content = attached ? object->envelope.content : detached;
  const TC_CMS_content_encoding encoding =
      attached ? TC_CMS_CONTENT_BER_OCTETS : TC_CMS_CONTENT_RAW;
  if (expected == CONTENT_DIGEST_MISMATCH || expected == ATTRIBUTE_SIGNATURE_INVALID) {
    /* All three negative recordings use SHA-384. Check the content binding
     * separately so a failure in another verification step cannot mask it. */
    uint8_t digest[TC_SHA384_DIGESTLEN];
    if (attached)
      munit_assert_int(TC_CMS_content_digest(content, TC_HASH_SHA384, &limits, scratch.frames,
                                             &work, (TC_buffer){digest, sizeof digest}),
                       ==, TC_TLV_OK);
    else
      munit_assert_int(TC_SHA384_digest(content, digest), ==, TC_OK);
    int matched = -1;
    munit_assert_int(TC_CMS_content_digest_check(&object->attributes, request.content_type,
                                                 TC_HASH_SHA384, (TC_bytes){digest, sizeof digest},
                                                 &work, &matched),
                     ==, TC_TLV_OK);
    munit_assert_int(matched, ==, expected == ATTRIBUTE_SIGNATURE_INVALID);
  }
  if (expected == RSA_PARAMETERS_OMITTED) {
    /* RFC 3370 section 3.2 calls for NULL rsaEncryption parameters. Pin
     * strict rejection before explicitly selecting the test-card exception. */
    munit_assert_int(TC_CMS_signer_verify_content(&request, content, encoding, &scratch, &work), ==,
                     TC_X509_SIGNATURE_INVALID);
    munit_assert_uint(observed.calls, ==, 0);
    request.policy.rsa_parameters = TC_CMS_RSA_PARAMETERS_ALLOW_ABSENT;
    expected = SIGNED_CONTENT_VALID;
    work = 2000000;
  }
  const TC_X509_signature_result result =
      TC_CMS_signer_verify_content(&request, content, encoding, &scratch, &work);
  munit_assert_int(result, ==,
                   expected == SIGNED_CONTENT_VALID ? TC_X509_SIGNATURE_VALID
                                                    : TC_X509_SIGNATURE_INVALID);
  if (expected == CONTENT_DIGEST_MISMATCH) {
    munit_assert_uint(observed.calls, ==, 0);
    /* Isolate the signature over the recorded attributes. This check
     * deliberately supplies their declared digest and authenticates no content. */
    work = 2000000;
    munit_assert_int(
        TC_CMS_signer_verify_digest(&request, object->attributes.message_digest, &scratch, &work),
        ==, TC_X509_SIGNATURE_VALID);
  }
  munit_assert_uint(observed.calls, ==, 1);
  munit_assert_int(observed.result, ==,
                   expected == ATTRIBUTE_SIGNATURE_INVALID ? TC_X509_SIGNATURE_INVALID
                                                           : TC_X509_SIGNATURE_VALID);
}

static void check_chuid_signature(const TC_PIV_CMS_object* document, const TC_X509_public_key* key,
                                  const TC_PIV_CHUID* chuid, expectation expected)
{
  /* Join the original spans around the CHUID signature for the contiguous
   * CMS detached-content API, preserving the trailing FE. */
  uint8_t content[512];
  size_t length = 0;
  for (size_t part = 0; part < 2; ++part) {
    const TC_bytes bytes = chuid->signed_content[part];
    munit_assert_size(bytes.length, <=, sizeof content - length);
    if (bytes.length)
      memcpy(content + length, bytes.data, bytes.length);
    length += bytes.length;
  }
  check_signed_object(document, key, (TC_bytes){content, length}, expected);
}

TC_TEST(signatures)
{
  for (size_t i = 0; i < sizeof cards / sizeof *cards; ++i) {
    const char* directory = cards[i].directory;
    if (strcmp(directory, "PR-01-le-ff") == 0)
      continue;
    const expectation normal = strncmp(directory, "TC-38-", 6) == 0 ||
                                       strncmp(directory, "TC-39-", 6) == 0 ||
                                       strncmp(directory, "TC-40-", 6) == 0
                                   ? RSA_PARAMETERS_OMITTED
                                   : SIGNED_CONTENT_VALID;
    uint8_t chuid_data[8192], other[16384];
    munit_logf(MUNIT_LOG_INFO, "%s CHUID", directory);
    const TC_bytes encoded =
        read_fixture(directory, "signed-chuid.bin", chuid_data, sizeof chuid_data);
    TC_PIV_CHUID chuid;
    const TC_PIV_CMS_object document = read_signed_chuid(encoded, &chuid);
    const TC_X509_certificate signer = read_certificate(document.certificate);
    check_chuid_signature(&document, &signer.public_key, &chuid,
                          strncmp(directory, "TC-04-", 6) == 0 ? CONTENT_DIGEST_MISMATCH : normal);

    /* Each check is independent, including on TC-04. The embedded public
     * key is a test input. No trust decision is carried across objects. */
    munit_logf(MUNIT_LOG_INFO, "%s Security Object", directory);
    TC_PIV_security_object security;
    const TC_bytes sdo = read_fixture(directory, "security.bin", other, sizeof other);
    munit_assert_int(TC_PIV_security_read(sdo, TC_PIV_SECURITY_CONTAINER, &security), ==,
                     TC_TLV_OK);
    const TC_PIV_CMS_object attached = read_cms(security.cms, TC_PIV_CMS_SECURITY);
    check_signed_object(&attached, &signer.public_key, (TC_bytes){0},
                        strncmp(directory, "TC-07-", 6) == 0 ? ATTRIBUTE_SIGNATURE_INVALID
                                                             : normal);

    if (cards[i].legacy)
      continue;
    munit_logf(MUNIT_LOG_INFO, "%s face", directory);
    TC_PIV_CBEFF face;
    const TC_status decrypted = read_face(directory, (TC_buffer){other, sizeof other}, &face);
    if (strncmp(directory, "TC-12-", 6) == 0) {
      munit_assert_int(decrypted, ==, TC_ERROR);
      continue;
    }
    munit_assert_int(decrypted, ==, TC_OK);
    const TC_PIV_CMS_object biometric = read_cms(face.signature, TC_PIV_CMS_BIOMETRIC);
    check_signed_object(&biometric, &signer.public_key, face.signed_content,
                        strncmp(directory, "TC-13-", 6) == 0 ? CONTENT_DIGEST_MISMATCH : normal);
    TC_secure_zero(other, sizeof other);
  }
  return MUNIT_OK;
}
