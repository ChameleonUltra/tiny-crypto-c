/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Signature checks, certificate stores, paths and revocation evidence.
 * Contracts: docs/api.md. Guide: docs/cpp-x509-validation.md. */
#ifndef TINY_CRYPTO_X509_VALIDATION_HPP_
#define TINY_CRYPTO_X509_VALIDATION_HPP_

#ifndef __cplusplus
#error Do not include x509_validation.hpp in a C project, include x509.h instead
#endif

#include <tiny_crypto/x509.hpp>
#if TC_ENABLE_X509_NATIVE_PROVIDER && TC_X509_NATIVE_OPERATIONS
#include <tiny_crypto/x509_crypto.h>
#endif
#if TC_ENABLE_TRUST_ANCHOR_FORMAT
#include <tiny_crypto/x509_trust_anchor.h>
#endif
#if TC_X509_EXPOSE_ARRAY_SOURCE || TC_ENABLE_X509_ANCHOR_CONVERSION
#include <tiny_crypto/x509_store.h>
#endif
#if TC_X509_NEEDS_PATH_WORKSPACE
#include <tiny_crypto/x509_path.h>
#endif
#if TC_X509_NEEDS_CRL_PREPARE || TC_X509_NEEDS_CRL_RESOLVE
#include <tiny_crypto/x509_crl.hpp>
#endif
#if TC_X509_NEEDS_CRL_PREPARE
#include <tiny_crypto/x509_crl_source.h>
#endif
#if TC_X509_NEEDS_CRL_RESOLVE
#include <tiny_crypto/x509_revocation.h>
#endif
#if TC_X509_NEEDS_OCSP_PARSE || TC_ENABLE_X509_OCSP_REQUEST || TC_X509_NEEDS_OCSP_REQUEST_ENCODE
#include <tiny_crypto/x509_ocsp.h>
#endif

namespace tiny_crypto {
namespace x509 {

typedef ::TC_X509_name_workspace name_workspace;
typedef ::TC_X509_constraint_workspace constraint_workspace;
typedef ::TC_X509_signature_provider signature_provider;
typedef ::TC_X509_trust_anchor trust_anchor;
#if TC_X509_NEEDS_PATH_WORKSPACE || TC_X509_EXPOSE_ARRAY_SOURCE ||                                 \
    TC_ENABLE_TRUST_ANCHOR_FORMAT || TC_ENABLE_X509_ANCHOR_CONVERSION
typedef ::TC_X509_store_anchor store_anchor;
typedef ::TC_X509_store_source store_source;
#endif
#if TC_X509_EXPOSE_ARRAY_SOURCE
typedef ::TC_X509_store_array store_array;
#endif

/* Only inspect matched or permitted after TC_OK. */
#if TC_X509_NAME_SELECTED(EQUAL)
TC_CPP_NODISCARD inline result name_equal(bytes left, bytes right, const limits& bounds,
                                          const name_workspace& scratch, size_t& work,
                                          int& matched) noexcept
{
  return ::TC_X509_name_equal(left, right, &bounds, &scratch, &work, &matched);
}
#endif

#if TC_X509_NAME_SELECTED(WITHIN)
TC_CPP_NODISCARD inline result name_within(bytes name, bytes subtree, const limits& bounds,
                                           const name_workspace& scratch, size_t& work,
                                           int& matched) noexcept
{
  return ::TC_X509_name_within(name, subtree, &bounds, &scratch, &work, &matched);
}
#endif

#if TC_X509_NAME_SELECTED(GENERAL_WITHIN)
TC_CPP_NODISCARD inline result general_name_within(const ::TC_X509_general_name& name,
                                                   const ::TC_X509_general_subtree& subtree,
                                                   const limits& bounds,
                                                   const name_workspace& scratch, size_t& work,
                                                   int& matched) noexcept
{
  return ::TC_X509_general_name_within(&name, &subtree, &bounds, &scratch, &work, &matched);
}
#endif

#if TC_X509_NAME_SELECTED(CONSTRAINTS_CHECK)
TC_CPP_NODISCARD inline result check_name_constraints(const ::TC_X509_general_name& name,
                                                      const ::TC_X509_name_constraints& constraints,
                                                      const limits& bounds,
                                                      const constraint_workspace& scratch,
                                                      size_t& work, int& permitted) noexcept
{
  return ::TC_X509_name_constraints_check(&name, &constraints, &bounds, &scratch, &work,
                                          &permitted);
}
#endif

#if TC_X509_EXPOSE_CERTIFICATE_NAMES_CHECK
TC_CPP_NODISCARD inline result
check_certificate_names(const certificate& cert, const ::TC_X509_name_constraints& constraints,
                        const limits& bounds, const constraint_workspace& scratch, size_t& work,
                        int& permitted) noexcept
{
  return ::TC_X509_certificate_names_check(&cert, &constraints, &bounds, &scratch, &work,
                                           &permitted);
}
#endif

#if TC_X509_EXPOSE_ISSUER_CHECK
/* Check the issuer name and signature. Trust and path policy are separate. */
TC_CPP_NODISCARD inline result check_issuer(const certificate& cert, bytes issuer_name,
                                            const public_key& key,
                                            const signature_provider& provider,
                                            const limits& bounds, const name_workspace& scratch,
                                            size_t& work) noexcept
{
  return ::TC_X509_issuer_check(&cert, issuer_name, &key, &provider, &bounds, &scratch, &work);
}
#endif

#if TC_ENABLE_X509_NATIVE_PROVIDER && TC_X509_NATIVE_OPERATIONS
typedef ::TC_X509_native_workspace native_workspace;
/* The provider borrows both the descriptor and its exclusive crypto scratch. */
TC_CPP_NODISCARD inline signature_provider native_provider(const native_workspace& scratch) noexcept
{
  return ::TC_X509_native_provider(&scratch);
}
signature_provider native_provider(const native_workspace&&) = delete;
#endif

#if TC_X509_SIG_SELECTED(CERTIFICATE)
TC_CPP_NODISCARD inline result verify_signature(const certificate& cert, const public_key& key,
                                                const signature_provider& provider,
                                                size_t& work) noexcept
{
  return ::TC_X509_signature_verify(&cert, &key, &provider, &work);
}
#endif

#if TC_X509_SIG_SELECTED(MESSAGE)
TC_CPP_NODISCARD inline result verify_message(const bytes* segments, size_t count,
                                              const ::TC_DER_algorithm& algorithm, bytes signature,
                                              const public_key& key,
                                              const signature_provider& provider,
                                              size_t& work) noexcept
{
  return ::TC_X509_signature_verify_message(segments, count, &algorithm, signature, &key, &provider,
                                            &work);
}
template <size_t N>
TC_CPP_NODISCARD inline result
verify_message(const bytes (&segments)[N], const ::TC_DER_algorithm& algorithm, bytes signature,
               const public_key& key, const signature_provider& provider, size_t& work) noexcept
{
  return verify_message(segments, N, algorithm, signature, key, provider, work);
}
#endif

#if TC_X509_SIG_SELECTED(DIGEST)
TC_CPP_NODISCARD inline result
verify_digest(bytes digest, const ::TC_signature_algorithm& algorithm, bytes signature,
              const public_key& key, const signature_provider& provider, size_t& work) noexcept
{
  return ::TC_X509_signature_verify_digest(digest, &algorithm, signature, &key, &provider, &work);
}
#endif

#if TC_ENABLE_X509_PATH || TC_ENABLE_X509_ANCHOR_CONVERSION
/* The resulting controls and key borrow certificate DER. */
TC_CPP_NODISCARD inline result anchor_from_certificate(const certificate& cert,
                                                       const limits& bounds,
                                                       const workspace& scratch,
                                                       store_anchor& out) noexcept
{
  return ::TC_X509_store_anchor_from_certificate(&cert, &bounds, &scratch, &out);
}
#endif

#if TC_ENABLE_TRUST_ANCHOR_FORMAT
/* The native cursor retains a pointer to scratch_. The caller supplies the
 * underlying arrays until the last next call and the DER through record use. */
class TrustAnchorReader {
  workspace scratch_{};
  detail::Cursor<::TC_X509_trust_anchor_reader> cursor_;

public:
  TrustAnchorReader() noexcept = default;
  TrustAnchorReader(const TrustAnchorReader&) = delete;
  TrustAnchorReader& operator=(const TrustAnchorReader&) = delete;

  TC_CPP_NODISCARD result init(bytes encoded, const limits& bounds,
                               const workspace& scratch) noexcept
  {
    scratch_ = scratch;
    return cursor_.init(::TC_X509_trust_anchor_list_init, encoded, bounds, &scratch_);
  }
  TC_CPP_NODISCARD result next(store_anchor& out) noexcept
  {
    return cursor_.next(::TC_X509_trust_anchor_next, out);
  }
};
#endif

#if TC_X509_EXPOSE_ARRAY_SOURCE
/* source.context points to records. Keep it and its arrays stable through
 * the last use of all snapshots and records derived from this source. */
TC_CPP_NODISCARD inline result array_source(const store_array& records, store_source& out) noexcept
{
  return ::TC_X509_store_array_source(&records, &out);
}
result array_source(const store_array&&, store_source&) = delete;
#endif

#if TC_X509_NEEDS_STORE_SNAPSHOT
/* Serialize all store operations including reader destruction. Published
 * slots must outlive the store's current reference and any readers. */
class StoreSlot {
  friend class Store;
  ::TC_X509_store_snapshot slot_{};

public:
  StoreSlot() noexcept = default;
  StoreSlot(const StoreSlot&) = delete;
  StoreSlot& operator=(const StoreSlot&) = delete;

  TC_CPP_NODISCARD result prepare(const store_source& source) noexcept
  {
    return ::TC_X509_store_prepare(&slot_, &source);
  }
  TC_CPP_NODISCARD result discard() noexcept
  {
    return ::TC_X509_store_discard(&slot_);
  }
  TC_CPP_NODISCARD ::TC_snapshot_state state() const noexcept
  {
    return slot_.state;
  }
};

class StoreReader {
  friend class Store;
  ::TC_X509_store_snapshot* held_ = nullptr;

public:
  StoreReader() noexcept = default;
  StoreReader(const StoreReader&) = delete;
  StoreReader& operator=(const StoreReader&) = delete;
  ~StoreReader() noexcept
  {
    if (held_)
      ::TC_X509_store_release(held_);
  }

  /* The source and all borrowed results expire on release or scope exit. */
  TC_CPP_NODISCARD const store_source* source() const noexcept
  {
    return held_ ? &held_->source : nullptr;
  }
  TC_CPP_NODISCARD result release() noexcept
  {
    if (!held_)
      return TC_TLV_ARGUMENT;
    const result rc = ::TC_X509_store_release(held_);
    if (rc == TC_OK)
      held_ = nullptr;
    return rc;
  }
};

class Store {
  ::TC_X509_store store_{};

public:
  Store() noexcept = default;
  Store(const Store&) = delete;
  Store& operator=(const Store&) = delete;

  TC_CPP_NODISCARD size_t revision() const noexcept
  {
    return store_.revision;
  }
  TC_CPP_NODISCARD result publish(size_t expected_revision, StoreSlot& slot) noexcept
  {
    return ::TC_X509_store_publish(&store_, expected_revision, &slot.slot_);
  }
  TC_CPP_NODISCARD result acquire(StoreReader& reader) noexcept
  {
    if (reader.held_)
      return TC_TLV_ARGUMENT;
    return ::TC_X509_store_acquire(&store_, &reader.held_);
  }
};
#endif

#if TC_X509_NEEDS_PATH_WORKSPACE
typedef ::TC_X509_path_workspace path_workspace;
typedef ::TC_X509_path_capacity path_capacity;
typedef ::TC_X509_path_storage path_storage;
typedef ::TC_X509_path_options path_options;
typedef ::TC_X509_path_report path_report;
typedef ::TC_X509_search_workspace search_workspace;
typedef ::TC_X509_search_report search_report;

TC_CPP_NODISCARD inline size_t path_workspace_alignment() noexcept
{
  return ::TC_X509_path_workspace_alignment();
}
TC_CPP_NODISCARD inline result path_workspace_size(const path_capacity& capacity,
                                                   size_t& size) noexcept
{
  return ::TC_X509_path_workspace_size(&capacity, &size);
}
/* Reserve the borrowed arena for one validation and its reports at a time. */
TC_CPP_NODISCARD inline result init_path_workspace(const path_capacity& capacity, buffer arena,
                                                   path_workspace& out) noexcept
{
  return ::TC_X509_path_workspace_init(&capacity, arena, &out);
}
template <size_t N>
TC_CPP_NODISCARD inline result init_path_workspace(const path_capacity& capacity,
                                                   path_storage (&arena)[N],
                                                   path_workspace& out) noexcept
{
  return init_path_workspace(capacity, {reinterpret_cast<uint8_t*>(arena), sizeof arena}, out);
}
#endif

#if TC_ENABLE_X509_PATH || TC_ENABLE_X509_PATH_VALIDATE
/* Order the chain from the anchor's child to the target. Keep the DER,
 * policy inputs and scratch policies stable through the last report use. */
TC_CPP_NODISCARD inline result
validate_path(const bytes* chain, size_t count, const trust_anchor& anchor,
              const path_options& options, const path_workspace& scratch, path_report& out) noexcept
{
  return ::TC_X509_path_validate(chain, count, &anchor, &options, &scratch, &out);
}
TC_CPP_NODISCARD inline result
validate_path(const bytes* chain, size_t count, const store_anchor& anchor,
              const path_options& options, const path_workspace& scratch, path_report& out) noexcept
{
  return ::TC_X509_path_validate_with_anchor(chain, count, &anchor, &options, &scratch, &out);
}
template <size_t N, typename Anchor>
TC_CPP_NODISCARD inline result
validate_path(const bytes (&chain)[N], const Anchor& anchor, const path_options& options,
              const path_workspace& scratch, path_report& out) noexcept
{
  return validate_path(chain, N, anchor, options, scratch, out);
}
#endif

#if TC_X509_EXPOSE_PATH_SEARCH
/* The selected path borrows search storage and the source snapshot. */
TC_CPP_NODISCARD inline result build_path(bytes target, const store_source& source,
                                          const path_options& options,
                                          const path_workspace& validation,
                                          const search_workspace& search,
                                          search_report& out) noexcept
{
  return ::TC_X509_path_build(target, &source, &options, &validation, &search, &out);
}
#endif

#if TC_X509_NEEDS_CRL_PREPARE
typedef ::TC_X509_crl_storage crl_storage;
typedef ::TC_X509_crl_target crl_target;
typedef ::TC_X509_crl_prepare_options crl_prepare_options;
typedef ::TC_X509_crl_prepare_workspace crl_prepare_workspace;

TC_CPP_NODISCARD inline size_t crl_prepare_size() noexcept
{
  return ::TC_X509_crl_prepare_size();
}
TC_CPP_NODISCARD inline size_t crl_prepare_alignment() noexcept
{
  return ::TC_X509_crl_prepare_alignment();
}

/* One live job per state buffer. Keep state, metadata, targets and matches
 * alive through record use. Release those records before clear or destruction. */
class CrlPreparation {
  ::TC_X509_crl_job* job_ = nullptr;

public:
  CrlPreparation() noexcept = default;
  CrlPreparation(const CrlPreparation&) = delete;
  CrlPreparation& operator=(const CrlPreparation&) = delete;
  ~CrlPreparation() noexcept
  {
    clear();
  }
  void clear() noexcept
  {
    ::TC_X509_crl_prepare_clear(job_);
    job_ = nullptr;
  }
#if TC_ENABLE_X509_CRL_PREPARE_SOURCE
  /* Keep the source immutable across steps. After an error, clear before
   * starting a fresh job. */
  TC_CPP_NODISCARD result begin(const ::TC_source& source, const crl_target* targets, size_t count,
                                const crl_prepare_options& options,
                                const crl_prepare_workspace& scratch, size_t& work) noexcept
  {
    if (job_)
      return TC_TLV_ARGUMENT;
    return ::TC_X509_crl_prepare_begin(&source, targets, count, &options, &scratch, &work, &job_);
  }
  template <size_t N>
  TC_CPP_NODISCARD result begin(const ::TC_source& source, const crl_target (&targets)[N],
                                const crl_prepare_options& options,
                                const crl_prepare_workspace& scratch, size_t& work) noexcept
  {
    return begin(source, targets, N, options, scratch, work);
  }
  template <size_t N>
  result begin(const ::TC_source&, const crl_target (&&)[N], const crl_prepare_options&,
               const crl_prepare_workspace&, size_t&) = delete;

  TC_CPP_NODISCARD result step(size_t max_entries, size_t max_bytes, size_t& work,
                               int& complete) noexcept
  {
    return ::TC_X509_crl_prepare_step(job_, max_entries, max_bytes, &work, &complete);
  }
  TC_CPP_NODISCARD result finish(crl_record& out) const noexcept
  {
    return ::TC_X509_crl_prepare_finish(job_, &out);
  }
#endif
#if TC_ENABLE_X509_CRL_PREPARE_MEMORY
  TC_CPP_NODISCARD result prepare(bytes encoded, const crl_target* targets, size_t count,
                                  const crl_prepare_options& options,
                                  const crl_prepare_workspace& scratch, size_t& work,
                                  crl_record& out) noexcept
  {
    if (job_)
      return TC_TLV_ARGUMENT;
    const result rc =
        ::TC_X509_crl_prepare_memory(encoded, targets, count, &options, &scratch, &work, &out);
    if (rc == TC_OK)
      job_ = reinterpret_cast<::TC_X509_crl_job*>(scratch.state.data);
    return rc;
  }
  template <size_t N>
  TC_CPP_NODISCARD result prepare(bytes encoded, const crl_target (&targets)[N],
                                  const crl_prepare_options& options,
                                  const crl_prepare_workspace& scratch, size_t& work,
                                  crl_record& out) noexcept
  {
    return prepare(encoded, targets, N, options, scratch, work, out);
  }
  template <size_t N>
  result prepare(bytes, const crl_target (&&)[N], const crl_prepare_options&,
                 const crl_prepare_workspace&, size_t&, crl_record&) = delete;
#endif
};
#endif

#if TC_ENABLE_X509_CRL_VERIFY_PREPARED
/* Authenticate the retained digest. The resolver handles signer policy,
 * scope and freshness. */
TC_CPP_NODISCARD inline result verify_prepared_crl(const crl_record& record, const public_key& key,
                                                   const signature_provider& provider,
                                                   size_t& work) noexcept
{
  return ::TC_X509_crl_verify_prepared(&record, &key, &provider, &work);
}
#endif

#if TC_X509_NEEDS_CRL_RESOLVE
typedef ::TC_X509_revocation_options revocation_options;
typedef ::TC_X509_revocation_workspace revocation_workspace;
typedef ::TC_X509_revocation_report revocation_report;

/* Supply the validated chain outside search scratch. On TC_OK inspect
 * out.status for GOOD or REVOKED before relying on the result. */
TC_CPP_NODISCARD inline result check_revocation(const bytes* chain, size_t count,
                                                const revocation_options& options,
                                                const revocation_workspace& scratch, size_t& work,
                                                revocation_report& out) noexcept
{
  return ::TC_X509_path_check_revocation(chain, count, &options, &scratch, &work, &out);
}
template <size_t N>
TC_CPP_NODISCARD inline result
check_revocation(const bytes (&chain)[N], const revocation_options& options,
                 const revocation_workspace& scratch, size_t& work, revocation_report& out) noexcept
{
  return check_revocation(chain, N, options, scratch, work, out);
}
#endif

#if TC_ENABLE_X509_OCSP_REQUEST
typedef ::TC_X509_ocsp_cert_id ocsp_cert_id;
TC_CPP_NODISCARD inline result write_ocsp_request(const ocsp_cert_id& id, bytes nonce,
                                                  buffer encoded, size_t& length) noexcept
{
  return ::TC_X509_ocsp_request_write(&id, nonce, encoded, &length);
}
#endif

#if TC_X509_NEEDS_OCSP_REQUEST_ENCODE
typedef ::TC_X509_ocsp_encode_request ocsp_encode_request;
TC_CPP_NODISCARD inline result encode_ocsp_request(const ocsp_encode_request& request,
                                                   const path_workspace& scratch, size_t& work,
                                                   buffer encoded, size_t& length) noexcept
{
  return ::TC_X509_ocsp_request_encode(&request, &scratch, &work, encoded, &length);
}
#endif

#if TC_ENABLE_X509_OCSP_READ
typedef ::TC_X509_ocsp_response ocsp_response;
/* The parsed response borrows encoded. Authenticate separately. */
TC_CPP_NODISCARD inline result read_ocsp_response(bytes encoded, const limits& bounds,
                                                  ::TC_TLV_frames frames, size_t max_responses,
                                                  size_t& work, ocsp_response& out) noexcept
{
  return ::TC_X509_ocsp_response_read(encoded, &bounds, frames, max_responses, &work, &out);
}
template <size_t N>
TC_CPP_NODISCARD inline result read_ocsp_response(bytes encoded, const limits& bounds,
                                                  ::TC_TLV_frame (&frames)[N], size_t max_responses,
                                                  size_t& work, ocsp_response& out) noexcept
{
  return read_ocsp_response(encoded, bounds, {frames, N}, max_responses, work, out);
}
#endif

#if TC_X509_NEEDS_OCSP_VERIFY
typedef ::TC_X509_ocsp_verify_request ocsp_verify_request;
typedef ::TC_X509_ocsp_report ocsp_report;
/* Inspect status and delegated responder obligations on success. */
TC_CPP_NODISCARD inline result verify_ocsp_response(const ocsp_verify_request& request,
                                                    const path_workspace& scratch, size_t& work,
                                                    ocsp_report& out) noexcept
{
  return ::TC_X509_ocsp_response_verify(&request, &scratch, &work, &out);
}
#endif

} // namespace x509
} // namespace tiny_crypto
#endif
