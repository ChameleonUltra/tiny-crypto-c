/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "doctest.h"
#include <tiny_crypto/cms.hpp>
#include <tiny_crypto/hash.h>
#include <type_traits>

using namespace tiny_crypto;

TEST_CASE("CMS views borrow the DER and signer iteration shares the work limit")
{
  static const uint8_t encoded[] = {
#include "../cms/signed_data_issuer.inc"
  };
  TC_CMS_verification_policy policy{};
  policy.envelope = TC_CMS_ENVELOPE_DER;
  TC_TLV_frame frames[12];
  size_t work = 0;
  cms::Reader reader(policy, {128, 128, 64, 12}, {frames, 12}, work);
  TC_CMS_signed_data data{};
  const bytes message{encoded, sizeof encoded};
  CHECK(reader.read_signed_data(message, data) == TC_TLV_LIMIT);
  CHECK(data.encoded.data == nullptr);
  work = 10000;
  REQUIRE(reader.read_signed_data(message, data) == TC_TLV_OK);
  CHECK(data.encoded.data == encoded);
  CHECK_FALSE(data.has_content);
  TC_TLV_reader signers{};
  TC_CMS_signer_info signer{}, copy{};
  REQUIRE(reader.init_signers(data.signers, signers) == TC_TLV_OK);
  REQUIRE(reader.next_signer(signers, signer) == TC_TLV_OK);
  REQUIRE(reader.read_signer_info(signer.encoded, copy) == TC_TLV_OK);
  CHECK(copy.signature.data == signer.signature.data);
  TC_hash_algorithm hash{};
  REQUIRE(reader.check_digest_algorithm(data, signer.digest_algorithm, hash) == TC_TLV_OK);
  CHECK(hash == TC_HASH_SHA256);
  CHECK(work < 10000);
  work = 0;
  CHECK(reader.next_signer(signers, signer) == TC_TLV_END);
  CHECK(signer.encoded.data == copy.encoded.data);
}

TEST_CASE("CMS content digest excludes framing and preserves results on failure")
{
  const uint8_t encoded[] = {4, 3, 'a', 'b', 'c'};
  const bytes content{encoded, sizeof encoded};
  TC_TLV_frame frames[4];
  size_t work = 1000;
  cms::Reader reader({}, {128, 128, 32, 4}, {frames, 4}, work);
  uint8_t digest[TC_SHA256_DIGESTLEN]{}, expected[TC_SHA256_DIGESTLEN]{};
  CHECK(reader.content_digest(content, TC_HASH_SHA256, {digest, sizeof digest - 1}) ==
        TC_TLV_LIMIT);
  CHECK(digest[0] == 0);
  REQUIRE(reader.content_digest(content, TC_HASH_SHA256, {digest, sizeof digest}) == TC_TLV_OK);
  REQUIRE(TC_SHA256_digest({encoded + 2, sizeof encoded - 2}, expected) == TC_OK);
  const bytes actual{digest, sizeof digest};
  CHECK(ct_equal(actual, {expected, sizeof expected}) == TC_OK);
  TC_CMS_signed_attributes attributes{};
  CHECK(reader.read_signed_attributes(content, attributes) == TC_TLV_INVALID);
  const uint8_t type[] = {0x2a, 3};
  attributes.content_type = {type, sizeof type};
  attributes.message_digest = {expected, sizeof expected};
  int matched = 0;
  REQUIRE(cms::check_content_digest(attributes, attributes.content_type, TC_HASH_SHA256, actual,
                                    work, matched) == TC_TLV_OK);
  CHECK(matched == 1);
  CHECK(cms::check_content_digest(attributes, attributes.content_type, TC_HASH_SHA256,
                                  {digest, sizeof digest - 1}, work, matched) == TC_TLV_ARGUMENT);
  CHECK(matched == 1);
  digest[0] ^= 1;
  REQUIRE(cms::check_content_digest(attributes, attributes.content_type, TC_HASH_SHA256, actual,
                                    work, matched) == TC_TLV_OK);
  CHECK(matched == 0);
}

TEST_CASE("Validation compatibility replaces the requested exceptions and preserves trust policy")
{
  TC_validation_options options{};
  options.verification.attribute_oids = TC_CMS_ATTRIBUTE_OIDS_PIV;
  options.verification.other_attributes = TC_CMS_OTHER_ATTRIBUTES_REJECT;
  options.delta_policy = TC_X509_CRL_DELTA_REQUIRED;
  options.revocation = TC_VALIDATION_REVOCATION_WHEN_AVAILABLE;

  REQUIRE(validation::set_compatibility(options, TC_COMPAT_CRL_THIS_UPDATE |
                                                     TC_COMPAT_CMS_BER_ATTRIBUTES) == TC_RESULT_OK);
  CHECK(options.order_policy == TC_X509_CRL_ORDER_THIS_UPDATE);
  CHECK(options.verification.attributes == TC_CMS_ATTRIBUTES_BER_DEFINITE_ORDER);
  CHECK(options.verification.envelope == TC_CMS_ENVELOPE_DER);
  CHECK(options.verification.rsa_parameters == TC_CMS_RSA_PARAMETERS_NULL);

  REQUIRE(validation::set_compatibility(options, TC_COMPAT_CMS_BER_ENVELOPE |
                                                     TC_COMPAT_CMS_ABSENT_RSA_PARAMETERS) ==
          TC_RESULT_OK);
  CHECK(validation::set_compatibility(options, UINT32_MAX) == TC_RESULT_ARGUMENT);
  CHECK(options.order_policy == TC_X509_CRL_ORDER_NUMBER);
  CHECK(options.verification.attributes == TC_CMS_ATTRIBUTES_DER);
  CHECK(options.verification.envelope == TC_CMS_ENVELOPE_BER);
  CHECK(options.verification.rsa_parameters == TC_CMS_RSA_PARAMETERS_ALLOW_ABSENT);

  REQUIRE(validation::set_compatibility(options) == TC_RESULT_OK);
  CHECK(options.order_policy == TC_X509_CRL_ORDER_NUMBER);
  CHECK(options.verification.attributes == TC_CMS_ATTRIBUTES_DER);
  CHECK(options.verification.envelope == TC_CMS_ENVELOPE_DER);
  CHECK(options.verification.rsa_parameters == TC_CMS_RSA_PARAMETERS_NULL);
  CHECK(options.verification.attribute_oids == TC_CMS_ATTRIBUTE_OIDS_PIV);
  CHECK(options.verification.other_attributes == TC_CMS_OTHER_ATTRIBUTES_REJECT);
  CHECK(options.delta_policy == TC_X509_CRL_DELTA_REQUIRED);
  CHECK(options.revocation == TC_VALIDATION_REVOCATION_WHEN_AVAILABLE);
}

TEST_CASE("Validation workspace stays at a stable address and borrows its arena")
{
  static_assert(!std::is_copy_constructible<validation::Workspace>::value, "self-reference");
  static_assert(!std::is_move_constructible<validation::Workspace>::value, "self-reference");
  static TC_validation_storage storage[4096];
  TC_validation_capacity capacity{};
  REQUIRE(validation::init_capacity(TC_VALIDATION_MICRO, capacity) == TC_RESULT_OK);
  size_t required = 0;
  REQUIRE(validation::workspace_size(capacity, required) == TC_RESULT_OK);
  REQUIRE(required > 0);
  REQUIRE(required <= sizeof storage);
  CHECK(validation::workspace_alignment() <= alignof(TC_validation_storage));
  validation::Workspace workspace;
  REQUIRE(workspace.init(capacity, storage) == TC_RESULT_OK);
  const auto* path = workspace.credential().path;
  REQUIRE(path != nullptr);
  CHECK(workspace.init(capacity, {reinterpret_cast<uint8_t*>(storage), required - 1}) ==
        TC_RESULT_LIMIT);
  CHECK(workspace.credential().path == path);
  const TC_X509_store_source source{};
  const TC_X509_crl_index crls{};
  const TC_validation_trust trust{&source, &crls};
  TC_validation_options options{};
  TC_validation_context context{};
  CHECK(validation::init_context(trust, options, workspace.credential(), context) ==
        TC_RESULT_ARGUMENT);
  REQUIRE(validation::set_compatibility(options) == TC_RESULT_OK);
  options.at = {2026, 1, 1, 0, 0, 0};
  options.max_certificates = 4;
  options.max_candidates = 8;
  options.max_input = options.max_candidate_bytes = 65536;
  REQUIRE(validation::init_context(trust, options, workspace.credential(), context) ==
          TC_RESULT_OK);
  CHECK(context.options == &options);
  CHECK(context.workspace == &workspace.credential());
  CHECK(context.trust.crls == &crls);
}

TEST_CASE("Incomplete CMS verification and path requests preserve the work budget")
{
  size_t work = 10000;
  const TC_CMS_signer_verify_request verify{};
  const TC_CMS_signature_workspace signature{};
  CHECK(cms::verify_content(verify, {}, TC_CMS_CONTENT_RAW, signature, work) ==
        TC_X509_SIGNATURE_ERROR);
  CHECK(cms::verify_digest(verify, {}, signature, work) == TC_X509_SIGNATURE_ERROR);
  const TC_X509_store_source source{};
  const TC_CMS_path_options options{};
  const TC_CMS_path_workspace scratch{};
  TC_X509_search_report report{};
  CHECK(cms::build_signer_path({}, source, options, scratch, work, report) == TC_X509_PATH_ERROR);
  CHECK(cms::build_signed_data_path({}, source, options, scratch, work, report) ==
        TC_X509_PATH_ERROR);
  CHECK(cms::validate_credential({}, source, options, {}, {}, work) == TC_CREDENTIAL_ERROR);
  CHECK(work == 10000);
}

TEST_CASE("Credential validators require a configured trust context")
{
  const TC_validation_context context{};
  size_t work = 10000;
  uint8_t checked = 7;
  CHECK(validation::validate_cms({}, context, work, checked) == TC_CREDENTIAL_ERROR);
  CHECK(checked == 7);
  TC_X509_validation_report certificate{};
  CHECK(validation::validate_certificate({}, context, work, certificate) == TC_CREDENTIAL_ERROR);
  CHECK(validation::validate_content_signer({}, TC_PIV_CARD, context, work, certificate) ==
        TC_CREDENTIAL_ERROR);
  TC_PIV_CHUID_report chuid{};
  TC_PIV_biometric_report biometric{};
  TC_PIV_security_report security{};
  static TC_EC_workspace point{};
  TC_PIV_CVC cvc{};
  CHECK(validation::validate_chuid({}, context, work, chuid) == TC_CREDENTIAL_ERROR);
  CHECK(validation::validate_biometric({}, context, work, biometric) == TC_CREDENTIAL_ERROR);
  CHECK(validation::validate_security({}, context, {}, work, security) == TC_CREDENTIAL_ERROR);
  CHECK(validation::validate_unsigned_chuid({}, context, work) == TC_CREDENTIAL_ERROR);
  CHECK(validation::validate_cvc({}, context, point, work, cvc) == TC_CREDENTIAL_ERROR);
  CHECK(work == 10000);
}
