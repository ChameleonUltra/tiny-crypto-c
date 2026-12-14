/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "doctest.h"
#include <tiny_crypto/x509_validation.hpp>
#include <tiny_crypto/hash.h>
#include <cstring>
#include <fstream>
#include <type_traits>

namespace x509 = tiny_crypto::x509;
using tiny_crypto::bytes;

namespace {
const x509::limits bounds{4096, 4096, 512, 16};

template <size_t N> bytes load(const char* file, uint8_t (&data)[N])
{
  std::ifstream stream(file, std::ios::binary);
  REQUIRE(stream.is_open());
  stream.read(reinterpret_cast<char*>(data), N);
  REQUIRE(stream.eof());
  REQUIRE(stream.gcount() > 0);
  return {data, static_cast<size_t>(stream.gcount())};
}

struct Chain {
  uint8_t root_data[2048], ca_data[2048];
  TC_TLV_frame frames[16];
  bytes oids[16];
  x509::workspace scratch = x509::make_workspace(frames, oids);
  x509::certificate root{}, ca{};
  TC_RSA_word words[TC_RSA_VERIFY_WORKSPACE_WORDS(2048)];
  TC_RSA_workspace rsa{words, sizeof words / sizeof *words};
  x509::native_workspace native{nullptr, &rsa, TC_X509_NATIVE_DEFAULT_SIGNATURE_WORK};
  x509::signature_provider provider = x509::native_provider(native);
  size_t work = 2000000;

  Chain()
  {
    auto root_der = load(TC_PKITS_ROOT "/certs/TrustAnchorRootCertificate.crt", root_data);
    auto ca_der = load(TC_PKITS_ROOT "/certs/GoodCACert.crt", ca_data);
    REQUIRE(x509::read_certificate(root_der, bounds, scratch, root) == TC_OK);
    REQUIRE(x509::read_certificate(ca_der, bounds, scratch, ca) == TC_OK);
  }
};
} // namespace

TEST_CASE_FIXTURE(Chain, "X.509 names and signatures retain their distinct results")
{
  uint32_t left[64], right[64];
  uint8_t matched[8];
  x509::name_workspace names{left, right, 64, matched, 8};
  int match = 0;
  REQUIRE(x509::name_equal(ca.issuer, root.subject, bounds, names, work, match) == TC_OK);
  CHECK(match == 1);
  REQUIRE(x509::name_within(ca.subject, root.subject, bounds, names, work, match) == TC_OK);
  CHECK(match == 0);
  x509::constraint_workspace constraints{{frames, 16}, &names};
  const TC_X509_general_name name{4, {}, ca.subject};
  const TC_X509_general_subtree subtree{name, 0, 0, 0};
  REQUIRE(x509::general_name_within(name, subtree, bounds, names, work, match) == TC_OK);
  CHECK(match == 1);
  REQUIRE(x509::check_name_constraints(name, {}, bounds, constraints, work, match) == TC_OK);
  CHECK(match == 1);
  REQUIRE(x509::check_certificate_names(ca, {}, bounds, constraints, work, match) == TC_OK);
  CHECK(match == 1);
  const auto& key = root.public_key;
  CHECK(x509::check_issuer(ca, root.subject, key, provider, bounds, names, work) ==
        TC_X509_SIGNATURE_VALID);
  CHECK(x509::check_issuer(ca, ca.subject, key, provider, bounds, names, work) ==
        TC_X509_SIGNATURE_INVALID);
  CHECK(x509::verify_signature(ca, key, provider, work) == TC_X509_SIGNATURE_VALID);
  const bytes segments[] = {{ca.tbs.data, 1}, {ca.tbs.data + 1, ca.tbs.length - 1}};
  CHECK(x509::verify_message(segments, ca.signature_algorithm, ca.signature, key, provider, work) ==
        TC_X509_SIGNATURE_VALID);
  uint8_t hash[32];
  REQUIRE(TC_SHA256_digest(ca.tbs, hash) == TC_OK);
  const TC_signature_algorithm scheme{TC_SIGNATURE_RSA_V15, TC_HASH_SHA256, TC_HASH_SHA256, 0};
  CHECK(x509::verify_digest({hash, sizeof hash}, scheme, ca.signature, key, provider, work) ==
        TC_X509_SIGNATURE_VALID);
  hash[0] ^= 1;
  CHECK(x509::verify_digest({hash, sizeof hash}, scheme, ca.signature, key, provider, work) ==
        TC_X509_SIGNATURE_INVALID);
  work = 0;
  CHECK(x509::verify_signature(ca, key, provider, work) == TC_X509_SIGNATURE_LIMIT);
}

TEST_CASE_FIXTURE(Chain, "X.509 trust anchors borrow the list and snapshots pin retired slots")
{
  static_assert(!std::is_copy_constructible<x509::StoreReader>::value, "one release per reader");
  static_assert(!std::is_move_constructible<x509::StoreSlot>::value, "stable slot addresses");
  static_assert(!std::is_move_constructible<x509::TrustAnchorReader>::value, "stable reader");
  uint8_t list[sizeof root_data + 4] = {0x30, 0x82, uint8_t(root.encoded.length >> 8),
                                        uint8_t(root.encoded.length)};
  std::memcpy(list + 4, root_data, root.encoded.length);
  x509::TrustAnchorReader reader;
  x509::store_anchor anchor{};
  CHECK(reader.next(anchor) == TC_TLV_ARGUMENT);
  REQUIRE(reader.init({list, root.encoded.length + 4}, bounds,
                      x509::make_workspace(frames, oids)) == TC_OK);
  REQUIRE(reader.next(anchor) == TC_OK);
  CHECK(anchor.trust.name.data == list + 4 + (root.subject.data - root_data));
  CHECK(reader.next(anchor) == TC_TLV_END);
  CHECK(reader.init({list, 4}, bounds, scratch) == TC_TLV_INVALID);
  CHECK(reader.next(anchor) == TC_TLV_ARGUMENT);

  const x509::store_array records{nullptr, 0, &anchor, 1};
  x509::store_source source{};
  REQUIRE(x509::array_source(records, source) == TC_OK);
  x509::StoreSlot old, current;
  x509::Store store;
  REQUIRE(old.prepare(source) == TC_OK);
  {
    x509::StoreReader pin;
    CHECK(store.acquire(pin) == TC_TLV_END);
    CHECK(pin.source() == nullptr);
    REQUIRE(store.publish(0, old) == TC_OK);
    REQUIRE(store.acquire(pin) == TC_OK);
    CHECK(store.acquire(pin) == TC_TLV_ARGUMENT);
    REQUIRE(current.prepare({}) == TC_OK);
    CHECK(store.publish(0, current) == TC_TLV_INVALID);
    REQUIRE(store.publish(store.revision(), current) == TC_OK);
    REQUIRE(pin.source() != nullptr);
    CHECK(pin.source()->context == &records);
    CHECK(old.state() == TC_SNAPSHOT_RETIRED);
  }
  CHECK(old.state() == TC_SNAPSHOT_FREE);
  REQUIRE(old.prepare(source) == TC_OK);
  CHECK(old.discard() == TC_OK);
  x509::StoreReader pin;
  REQUIRE(store.acquire(pin) == TC_OK);
  REQUIRE(pin.source() != nullptr);
  CHECK(pin.source()->anchor_count == 0);
  CHECK(pin.release() == TC_OK);
  CHECK(pin.release() == TC_TLV_ARGUMENT);
}

TEST_CASE_FIXTURE(Chain, "X.509 path building and revocation share bounded scratch")
{
  x509::path_storage arena[512];
  x509::path_capacity capacity{16, 16, 64, 8, 16, 16, 16, 16, 16, 2};
  size_t needed = 0;
  REQUIRE(x509::path_workspace_size(capacity, needed) == TC_OK);
  REQUIRE(needed <= sizeof arena);
  CHECK(x509::path_workspace_alignment() <= alignof(x509::path_storage));
  x509::path_workspace validation{};
  CHECK(x509::init_path_workspace(capacity, {reinterpret_cast<uint8_t*>(arena), needed - 1},
                                  validation) == TC_TLV_LIMIT);
  REQUIRE(x509::init_path_workspace(capacity, arena, validation) == TC_OK);
  x509::path_options options{};
  options.at = {2020, 1, 1, 0, 0, 0};
  options.parsing = bounds;
  options.max_certificates = 2;
  options.max_input = 4096;
  options.max_work = 1000000;
  options.signatures = provider;
  const bytes chain[] = {ca.encoded};
  x509::store_anchor anchor{};
  REQUIRE(x509::anchor_from_certificate(root, bounds, scratch, anchor) == TC_OK);
  x509::path_report report{};
  REQUIRE(x509::validate_path(chain, anchor.trust, options, validation, report) ==
          TC_X509_PATH_VALID);
  CHECK(report.public_key.key.data == ca.public_key.key.data);
  REQUIRE(x509::validate_path(chain, anchor, options, validation, report) == TC_X509_PATH_VALID);
  const auto used = report.work_used;
  options.max_work = used - 1;
  CHECK(x509::validate_path(chain, anchor, options, validation, report) == TC_X509_PATH_LIMIT);
  CHECK(report.work_used == used);
  options.max_work = 1000000;
  // CRL signer discovery uses the root certificate to check its key usage.
  const x509::store_array records{&root.encoded, 1, &anchor, 1};
  x509::store_source source{};
  REQUIRE(x509::array_source(records, source) == TC_OK);
  bytes found[2];
  TC_X509_search_frame search_frames[2];
  x509::search_workspace search{found, search_frames, 2};
  x509::search_report result{};
  REQUIRE(x509::build_path(ca.encoded, source, options, validation, search, result) ==
          TC_X509_PATH_VALID);
  REQUIRE(result.count == 1);
  CHECK(result.path[0].data == ca.encoded.data);

  uint8_t encoded[2048];
  const bytes crls[] = {load(TC_PKITS_ROOT "/crls/TrustAnchorRootCRL.crl", encoded)};
  x509::crl_record crl_records[1];
  x509::crl_index index{};
  REQUIRE(x509::index_crls(crls, bounds, scratch, work, crl_records, index) == TC_OK);
  x509::revocation_options policy{};
  policy.index = &index;
  policy.source = &source;
  policy.signer_policy = &options;
  policy.anchor_index = result.anchor_index;
  policy.max_candidate_bytes = 4096;
  policy.time.at = options.at;
  uint8_t states[1];
  TC_X509_revocation_node nodes[2];
  TC_X509_revocation_scope scopes[1];
  bytes path[2], policies[16];
  x509::revocation_workspace revocation{&validation, &search, states, 1, nodes,    2,
                                        scopes,      1,       path,   2, policies, 16};
  x509::revocation_report status{};
  REQUIRE(x509::check_revocation(chain, policy, revocation, work, status) == TC_OK);
  CHECK(status.status == TC_X509_REVOCATION_GOOD);
  revocation.state_capacity = 0;
  CHECK(x509::check_revocation(chain, policy, revocation, work, status) == TC_TLV_LIMIT);
  CHECK(status.status == TC_X509_REVOCATION_GOOD);
}

TEST_CASE_FIXTURE(Chain, "X.509 CRL jobs keep prepared records alive until clear")
{
  static_assert(!std::is_copy_constructible<x509::CrlPreparation>::value, "one owner per job");
  uint8_t data[2048];
  bytes der = load(TC_PKITS_ROOT "/crls/TrustAnchorRootCRL.crl", data);
  x509::crl_storage state[512];
  REQUIRE(x509::crl_prepare_size() <= sizeof state);
  CHECK(x509::crl_prepare_alignment() <= alignof(x509::crl_storage));
  uint8_t window[64], metadata[1024], entry[512], issuer[256], matched[8];
  uint32_t left[64], right[64];
  TC_X509_crl_match matches[1];
  const x509::crl_target targets[] = {{ca.serial, ca.issuer}};
  x509::crl_prepare_workspace storage{{reinterpret_cast<uint8_t*>(state), sizeof state},
                                      {window, sizeof window},
                                      {metadata, sizeof metadata},
                                      {entry, sizeof entry},
                                      {issuer, sizeof issuer},
                                      scratch,
                                      {left, right, 64, matched, 8},
                                      matches,
                                      1};
  x509::crl_prepare_options options{bounds, der.length, 16384, 1024, 8};
  x509::crl_record record{};
  {
    x509::CrlPreparation job;
    CHECK(job.finish(record) == TC_TLV_ARGUMENT);
    REQUIRE(job.prepare(der, targets, options, storage, work, record) == TC_OK);
    CHECK(job.prepare(der, targets, options, storage, work, record) == TC_TLV_ARGUMENT);
    CHECK(x509::verify_prepared_crl(record, root.public_key, provider, work) ==
          TC_X509_SIGNATURE_VALID);
    job.clear();
    TC_source source{[](void* context, uint64_t offset, uint8_t* dest, size_t length) -> TC_status {
                       std::memcpy(dest, static_cast<uint8_t*>(context) + offset, length);
                       return TC_OK;
                     },
                     data, der.length};
    REQUIRE(job.begin(source, targets, options, storage, work) == TC_OK);
    CHECK(job.finish(record) == TC_TLV_ARGUMENT);
    int complete = 0;
    while (!complete)
      REQUIRE(job.step(1, 64, work, complete) == TC_OK);
    REQUIRE(job.finish(record) == TC_OK);
    CHECK(x509::verify_prepared_crl(record, root.public_key, provider, work) ==
          TC_X509_SIGNATURE_VALID);
  }
  const uint8_t zero[sizeof state] = {};
  CHECK(std::memcmp(state, zero, x509::crl_prepare_size()) == 0);
}

TEST_CASE_FIXTURE(Chain, "X.509 OCSP distinguishes response parsing from verification")
{
  uint8_t name[32], key[32], expected[128], encoded[128];
  REQUIRE(TC_SHA256_digest(ca.issuer, name) == TC_OK);
  REQUIRE(TC_SHA256_digest(root.public_key.key, key) == TC_OK);
  const x509::ocsp_cert_id id{TC_HASH_SHA256, {name, sizeof name}, {key, sizeof key}, ca.serial};
  size_t size = 0;
  CHECK(x509::write_ocsp_request(id, {}, {}, size) == TC_TLV_LIMIT);
  REQUIRE(size <= sizeof expected);
  REQUIRE(x509::write_ocsp_request(id, {}, {expected, sizeof expected}, size) == TC_OK);
  x509::path_storage arena[256];
  x509::path_workspace validation{};
  REQUIRE(x509::init_path_workspace({16, 16, 64, 8, 0, 0, 0, 0, 0, 1}, arena, validation) == TC_OK);
  const x509::trust_anchor issuer{root.subject, root.public_key};
  const x509::ocsp_encode_request request{ca.encoded, &issuer, TC_HASH_SHA256, {}, &bounds};
  size_t length = 0;
  REQUIRE(x509::encode_ocsp_request(request, validation, work, {encoded, sizeof encoded}, length) ==
          TC_OK);
  REQUIRE(length == size);
  CHECK(std::memcmp(encoded, expected, size) == 0);
  const uint8_t response[] = {0x30, 3, 0x0a, 1, TC_X509_OCSP_TRY_LATER};
  const bytes der{response, sizeof response};
  x509::ocsp_response parsed{};
  REQUIRE(x509::read_ocsp_response(der, bounds, frames, 1, work, parsed) == TC_OK);
  CHECK(parsed.code == TC_X509_OCSP_TRY_LATER);
  x509::ocsp_verify_request query{};
  query.response = der;
  query.certificate = ca.encoded;
  query.issuer = &issuer;
  query.time.at = {2020, 1, 1, 0, 0, 0};
  query.max_responses = 1;
  query.parsing = &bounds;
  query.signatures = &provider;
  x509::ocsp_report report{};
  CHECK(x509::verify_ocsp_response(query, validation, work, report) == TC_TLV_UNSUPPORTED);
  CHECK(report.status == TC_X509_REVOCATION_UNDETERMINED);
}
