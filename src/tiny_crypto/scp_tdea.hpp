/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* C++11 GlobalPlatform SCP01 and SCP02 sessions and standalone operations.
 * Sessions borrow a workspace until clear. Standalone calls borrow it only
 * during the operation. Session and key owners wipe their state on destruction.
 * Contracts: docs/api.md, docs/cpp-scp-tdea.md and docs/scp.md. */
#ifndef TINY_CRYPTO_SCP_TDEA_HPP_
#define TINY_CRYPTO_SCP_TDEA_HPP_

#ifndef __cplusplus
#error Do not include scp_tdea.hpp in a C project, include scp.h instead
#endif

#include <tiny_crypto/scp.hpp>

#if TC_ENABLE_SCP && (TC_SCP_ENABLE_01 || TC_SCP_ENABLE_02)
namespace tiny_crypto {
using scp_tdea_workspace = ::TC_SCP_TDEA_workspace;

namespace detail {

/* Bind each protocol's enabled C entry points at compile time. All
 * cryptography and protocol state transitions stay in the C sessions. */
#if TC_SCP_ENABLE_01
struct SCP01 {
  using Session = ::TC_SCP01_session;
  using Request = ::TC_SCP01_session_request;
  using Keys = ::TC_SCP01_session_keys;
  static constexpr auto derive = ::TC_SCP01_session_keys_derive;
  static constexpr auto clear_keys = ::TC_SCP01_session_keys_clear;
  static constexpr auto check = ::TC_SCP01_implementation_check;
  static constexpr auto init = ::TC_SCP01_session_init;
  static constexpr auto abort = ::TC_SCP01_session_abort;
  static constexpr auto clear = ::TC_SCP01_session_clear;
#if TC_SCP01_ENABLE_HOST
  static constexpr auto authenticate = ::TC_SCP01_session_authenticate_peer;
  static constexpr auto external = ::TC_SCP01_host_external_command;
  static constexpr auto finish = ::TC_SCP01_host_external_finish;
  static constexpr auto protect = ::TC_SCP01_command_protect;
#endif
#if TC_SCP01_ENABLE_CARD
  static constexpr auto cryptogram = ::TC_SCP01_card_session_cryptogram;
  static constexpr auto accept = ::TC_SCP01_card_external_accept;
  static constexpr auto unprotect = ::TC_SCP01_command_unprotect;
#endif
};
#endif

#if TC_SCP_ENABLE_02
struct SCP02 {
  using Session = ::TC_SCP02_session;
  using Request = ::TC_SCP02_session_request;
  using Keys = ::TC_SCP02_session_keys;
  static constexpr auto derive = ::TC_SCP02_session_keys_derive;
  static constexpr auto clear_keys = ::TC_SCP02_session_keys_clear;
  static constexpr auto check = ::TC_SCP02_implementation_check;
  static constexpr auto init = ::TC_SCP02_session_init;
  static constexpr auto abort = ::TC_SCP02_session_abort;
  static constexpr auto clear = ::TC_SCP02_session_clear;
#if TC_SCP02_ENABLE_HOST
  static constexpr auto authenticate = ::TC_SCP02_session_authenticate_peer;
  static constexpr auto external = ::TC_SCP02_host_external_command;
  static constexpr auto finish = ::TC_SCP02_host_external_finish;
  static constexpr auto protect = ::TC_SCP02_command_protect;
#endif
#if TC_SCP02_ENABLE_CARD
  static constexpr auto cryptogram = ::TC_SCP02_card_session_cryptogram;
  static constexpr auto accept = ::TC_SCP02_card_external_accept;
  static constexpr auto unprotect = ::TC_SCP02_command_unprotect;
#endif
};
#endif

/* Keep key views stable until clear. An empty owner exposes no key bytes. */
template <class Protocol> class TDEASessionKeys {
protected:
  typename Protocol::Keys keys_{};
  bool ready_ = false;

  TDEASessionKeys() noexcept = default;
  TDEASessionKeys(const TDEASessionKeys&) = delete;
  TDEASessionKeys& operator=(const TDEASessionKeys&) = delete;
  ~TDEASessionKeys() noexcept
  {
    clear();
  }

  template <class... Inputs>
  scp_result derive_once(scp_tdea_workspace& workspace, Inputs... inputs) noexcept
  {
    if (ready_)
      return TC_SCP_INVALID;
    const auto rc = Protocol::derive(&workspace, inputs..., &keys_);
    ready_ = rc == TC_SCP_OK;
    return rc;
  }

  bytes view(const uint8_t (&key)[TC_SCP_TDEA_KEY_BYTES]) const noexcept
  {
    return ready_ ? bytes{key, sizeof key} : bytes{};
  }

public:
  TC_CPP_NODISCARD bytes encryption() const& noexcept
  {
    return view(keys_.encryption);
  }
  bytes encryption() const&& = delete;
  TC_CPP_NODISCARD bytes command_mac() const& noexcept
  {
    return view(keys_.command_mac);
  }
  bytes command_mac() const&& = delete;

  /* Wipe every key and allow a new derivation. All outstanding views expire. */
  void clear() noexcept
  {
    Protocol::clear_keys(&keys_);
    ready_ = false;
  }
};

template <class Protocol, ::TC_SCP_role Role> class TDEASession {
protected:
  typename Protocol::Session session_{};
  TDEASession() noexcept = default;
  TDEASession(const TDEASession&) = delete;
  TDEASession& operator=(const TDEASession&) = delete;
  ~TDEASession() noexcept
  {
    clear();
  }

public:
  TC_CPP_NODISCARD static scp_result check_implementation(uint8_t implementation) noexcept
  {
    return Protocol::check(implementation);
  }

  /* The request and its spans are borrowed for this call only. A failed
   * second begin leaves the original workspace and session intact. */
  TC_CPP_NODISCARD scp_result begin(scp_tdea_workspace& workspace,
                                    const typename Protocol::Request& request) noexcept
  {
    if (session_.workspace != nullptr)
      return TC_SCP_INVALID;
    if (request.role != Role)
      return TC_SCP_ARGUMENT;
    return Protocol::init(&session_, &request, &workspace);
  }

  void abort() noexcept
  {
    Protocol::abort(&session_);
  }
  void clear() noexcept
  {
    Protocol::clear(&session_);
  }
};

template <class Protocol> class TDEAHost : public TDEASession<Protocol, TC_SCP_ROLE_HOST> {
protected:
  ~TDEAHost() noexcept = default;

public:
  TC_CPP_NODISCARD scp_result authenticate_peer(bytes card_cryptogram) noexcept
  {
    return Protocol::authenticate(&this->session_, card_cryptogram);
  }
  /* The command borrows 16 bytes of output through transmission. */
  TC_CPP_NODISCARD scp_result external_authenticate(uint8_t cla, uint8_t security_level,
                                                    buffer output, scp_command& command) noexcept
  {
    return Protocol::external(&this->session_, cla, security_level, output, &command);
  }
  TC_CPP_NODISCARD scp_result finish_external_authentication(uint16_t status_word) noexcept
  {
    return Protocol::finish(&this->session_, status_word);
  }
  /* Output includes the short command header and C-MAC. Le stays separate. */
  TC_CPP_NODISCARD scp_result protect(const scp_command& command, buffer output,
                                      size_t& written) noexcept
  {
    return Protocol::protect(&this->session_, command, output, &written);
  }
};

template <class Protocol> class TDEACard : public TDEASession<Protocol, TC_SCP_ROLE_CARD> {
protected:
  ~TDEACard() noexcept = default;

public:
  TC_CPP_NODISCARD scp_result card_cryptogram(buffer output) const noexcept
  {
    return Protocol::cryptogram(&this->session_, output);
  }
  TC_CPP_NODISCARD scp_result accept_external_authentication(const scp_command& command) noexcept
  {
    return Protocol::accept(&this->session_, command);
  }
  /* The verified command borrows clear_data until the caller reuses it. */
  TC_CPP_NODISCARD scp_result unprotect(bytes protected_command, buffer clear_data,
                                        scp_command& command) noexcept
  {
    return Protocol::unprotect(&this->session_, protected_command, clear_data, &command);
  }
};

#if TC_SCP_ENABLE_02
template <class Role> class SCP02Session : public Role {
protected:
  ~SCP02Session() noexcept = default;

public:
  /* After protecting or accepting BEGIN R-MAC, authenticate its response too. */
  TC_CPP_NODISCARD scp_result begin_rmac(const scp_command& command) noexcept
  {
    return ::TC_SCP02_begin_rmac(&this->session_, command);
  }
};
#endif
} // namespace detail

/* User-provided constructors keep brace initialization from treating
 * these classes as aggregates with protected base destructors in C++17. */
#if TC_SCP_ENABLE_01
using scp01_request = ::TC_SCP01_session_request;

/* Borrow two eight-byte challenges. Use S-ENC for both cryptograms.
 * Generation writes eight bytes. Peer verification returns INVALID on mismatch. */
struct scp01_challenges {
  bytes host;
  bytes card;

#if TC_SCP01_ENABLE_HOST
  TC_CPP_NODISCARD scp_result verify_card_cryptogram(scp_tdea_workspace& workspace,
                                                     bytes encryption,
                                                     bytes received) const noexcept
  {
    return ::TC_SCP01_card_cryptogram_verify(&workspace, encryption, host, card, received);
  }
  TC_CPP_NODISCARD scp_result host_cryptogram(scp_tdea_workspace& workspace, bytes encryption,
                                              buffer output) const noexcept
  {
    return ::TC_SCP01_host_cryptogram(&workspace, encryption, host, card, output);
  }
#endif
#if TC_SCP01_ENABLE_CARD
  TC_CPP_NODISCARD scp_result card_cryptogram(scp_tdea_workspace& workspace, bytes encryption,
                                              buffer output) const noexcept
  {
    return ::TC_SCP01_card_cryptogram(&workspace, encryption, host, card, output);
  }
  TC_CPP_NODISCARD scp_result verify_host_cryptogram(scp_tdea_workspace& workspace,
                                                     bytes encryption,
                                                     bytes received) const noexcept
  {
    return ::TC_SCP01_host_cryptogram_verify(&workspace, encryption, host, card, received);
  }
#endif
};

class SCP01SessionKeys final : public detail::TDEASessionKeys<detail::SCP01> {
public:
  SCP01SessionKeys() noexcept
  {}
  /* Derive S-ENC and S-MAC from two 16-byte bundles. Clear before deriving again. */
  TC_CPP_NODISCARD scp_result derive(scp_tdea_workspace& workspace, bytes static_encryption,
                                     bytes static_mac, scp01_challenges challenges) noexcept
  {
    return derive_once(workspace, static_encryption, static_mac, challenges.host, challenges.card);
  }
};

#if TC_SCP01_ENABLE_HOST
class SCP01HostSession final : public detail::TDEAHost<detail::SCP01> {
public:
  SCP01HostSession() noexcept
  {}
};
#endif
#if TC_SCP01_ENABLE_CARD
class SCP01CardSession final : public detail::TDEACard<detail::SCP01> {
public:
  SCP01CardSession() noexcept
  {}
};
#endif
#endif

#if TC_SCP_ENABLE_02
using scp02_request = ::TC_SCP02_session_request;

/* Explicit initiation borrows eight host bytes, two counter bytes and six
 * card bytes. S-ENC generates and verifies the eight-byte cryptograms. */
struct scp02_challenges {
  bytes host;
  bytes sequence_counter;
  bytes card;

#if TC_SCP02_ENABLE_HOST
  TC_CPP_NODISCARD scp_result verify_card_cryptogram(scp_tdea_workspace& workspace,
                                                     bytes encryption,
                                                     bytes received) const noexcept
  {
    return ::TC_SCP02_card_cryptogram_verify(&workspace, encryption, host, sequence_counter, card,
                                             received);
  }
  TC_CPP_NODISCARD scp_result host_cryptogram(scp_tdea_workspace& workspace, bytes encryption,
                                              buffer output) const noexcept
  {
    return ::TC_SCP02_host_cryptogram(&workspace, encryption, host, sequence_counter, card, output);
  }
#endif
#if TC_SCP02_ENABLE_CARD
  TC_CPP_NODISCARD scp_result card_cryptogram(scp_tdea_workspace& workspace, bytes encryption,
                                              buffer output) const noexcept
  {
    return ::TC_SCP02_card_cryptogram(&workspace, encryption, host, sequence_counter, card, output);
  }
  TC_CPP_NODISCARD scp_result verify_host_cryptogram(scp_tdea_workspace& workspace,
                                                     bytes encryption,
                                                     bytes received) const noexcept
  {
    return ::TC_SCP02_host_cryptogram_verify(&workspace, encryption, host, sequence_counter, card,
                                             received);
  }
#endif
};

class SCP02SessionKeys final : public detail::TDEASessionKeys<detail::SCP02> {
public:
  SCP02SessionKeys() noexcept
  {}
  /* Derive explicit-initiation keys from three 16-byte bundles and the
   * two-byte sequence counter. Clear before deriving again. */
  TC_CPP_NODISCARD scp_result derive(scp_tdea_workspace& workspace, bytes static_encryption,
                                     bytes static_mac, bytes static_data_encryption,
                                     bytes sequence_counter) noexcept
  {
    return derive_once(workspace, static_encryption, static_mac, static_data_encryption,
                       sequence_counter);
  }

  TC_CPP_NODISCARD bytes response_mac() const& noexcept
  {
    return view(keys_.response_mac);
  }
  bytes response_mac() const&& = delete;
  TC_CPP_NODISCARD bytes data_encryption() const& noexcept
  {
    return view(keys_.data_encryption);
  }
  bytes data_encryption() const&& = delete;
};

#if TC_SCP02_ENABLE_HOST
class SCP02HostSession final : public detail::SCP02Session<detail::TDEAHost<detail::SCP02>> {
public:
  SCP02HostSession() noexcept
  {}
  /* Pass the original clear command and the entire response including SW1 SW2. */
  TC_CPP_NODISCARD scp_result unprotect_response(const scp_command& command, bytes response,
                                                 buffer clear_data, size_t& written,
                                                 uint16_t& status_word) noexcept
  {
    return ::TC_SCP02_response_unprotect(&session_, command, response, clear_data, &written,
                                         &status_word);
  }
  TC_CPP_NODISCARD scp_result end_rmac(const scp_command& command, uint16_t status_word,
                                       bytes received_rmac) noexcept
  {
    return ::TC_SCP02_host_end_rmac(&session_, command, status_word, received_rmac);
  }
};
#endif

#if TC_SCP02_ENABLE_CARD
class SCP02CardSession final : public detail::SCP02Session<detail::TDEACard<detail::SCP02>> {
public:
  SCP02CardSession() noexcept
  {}
  /* Write six bytes before explicit initiation. The scratch is wiped on use. */
  TC_CPP_NODISCARD static scp_result pseudorandom_challenge(scp_tdea_workspace& workspace,
                                                            bytes command_mac_key,
                                                            bytes application_aid,
                                                            buffer output) noexcept
  {
    return ::TC_SCP02_pseudorandom_challenge(&workspace, command_mac_key, application_aid, output);
  }
  TC_CPP_NODISCARD scp_result protect_response(const scp_command& command, bytes response,
                                               uint16_t status_word, buffer output,
                                               size_t& written) noexcept
  {
    return ::TC_SCP02_response_protect(&session_, command, response, status_word, output, &written);
  }
  TC_CPP_NODISCARD scp_result end_rmac(const scp_command& command, buffer current_rmac) noexcept
  {
    return ::TC_SCP02_card_end_rmac(&session_, command, current_rmac);
  }
};
#endif
#endif
} // namespace tiny_crypto
#endif
#endif
