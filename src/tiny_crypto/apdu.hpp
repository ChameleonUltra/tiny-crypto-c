/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* APDU encoding and response reading for apdu.h.
 * Contracts, statuses and lifetimes follow the C header. Conventions:
 * docs/cpp.md. Library-wide contracts: docs/api.md. */
#ifndef TINY_CRYPTO_APDU_HPP_
#define TINY_CRYPTO_APDU_HPP_

#ifndef __cplusplus
#error Do not include apdu.hpp in a C project, include apdu.h instead
#endif

#include <tiny_crypto/apdu.h>
#include <tiny_crypto/common.hpp>
#if TC_ENABLE_APDU

namespace tiny_crypto {

typedef ::TC_APDU_result apdu_result;
typedef ::TC_APDU_length_format apdu_length_format;
typedef ::TC_APDU_status_class apdu_status_class;
typedef ::TC_APDU_command apdu_command;
typedef ::TC_APDU_response apdu_response;
typedef ::TC_APDU_transport apdu_transport;
typedef ::TC_APDU_channel_options apdu_channel_options;

/* TC_APDU_command_size. */
#if TC_APDU_ENABLE_COMMAND
TC_CPP_NODISCARD inline apdu_result
apdu_command_size(const apdu_command& command, apdu_length_format format, size_t& size) noexcept
{
  return ::TC_APDU_command_size(&command, format, &size);
}

/* TC_APDU_command_encode into a buffer span. */
TC_CPP_NODISCARD inline apdu_result apdu_command_encode(const apdu_command& command,
                                                        apdu_length_format format, buffer out,
                                                        size_t& written) noexcept
{
  return ::TC_APDU_command_encode(&command, format, out, &written);
}

/* TC_APDU_command_encode into a whole array. */
template <size_t Size>
TC_CPP_NODISCARD inline apdu_result
apdu_command_encode(const apdu_command& command, apdu_length_format format, uint8_t (&out)[Size],
                    size_t& written) noexcept
{
  return apdu_command_encode(command, format, buffer{out, Size}, written);
}

/* TC_APDU_proprietary_command_encode into a buffer span. */
TC_CPP_NODISCARD inline apdu_result apdu_proprietary_command_encode(const apdu_command& command,
                                                                    apdu_length_format format,
                                                                    buffer out,
                                                                    size_t& written) noexcept
{
  return ::TC_APDU_proprietary_command_encode(&command, format, out, &written);
}

/* TC_APDU_proprietary_command_encode into a whole array. */
template <size_t Size>
TC_CPP_NODISCARD inline apdu_result
apdu_proprietary_command_encode(const apdu_command& command, apdu_length_format format,
                                uint8_t (&out)[Size], size_t& written) noexcept
{
  return apdu_proprietary_command_encode(command, format, buffer{out, Size}, written);
}
#endif

#if TC_APDU_ENABLE_RESPONSE
/* TC_APDU_response_read. out borrows encoded. */
TC_CPP_NODISCARD inline apdu_result apdu_response_read(bytes encoded, apdu_response& out) noexcept
{
  return ::TC_APDU_response_read(encoded, &out);
}
#endif

#if TC_APDU_ENABLE_STATUS
/* TC_APDU_status_classify. */
TC_CPP_NODISCARD inline apdu_status_class apdu_status_classify(uint16_t sw) noexcept
{
  return ::TC_APDU_status_classify(sw);
}
#endif

#if TC_APDU_ENABLE_CHANNEL
/* A bounded APDU exchange channel. The transport context and scratch buffer
 * must outlive the object. Destruction wipes the scratch and channel state. */
class APDUChannel {
  ::TC_APDU_channel channel_{};

public:
  APDUChannel() noexcept = default;
  ~APDUChannel() noexcept
  {
    clear();
  }
  APDUChannel(const APDUChannel&) = delete;
  APDUChannel& operator=(const APDUChannel&) = delete;
  APDUChannel(APDUChannel&&) = delete;
  APDUChannel& operator=(APDUChannel&&) = delete;

  TC_CPP_NODISCARD apdu_result init(apdu_transport transport, const apdu_channel_options& options,
                                    buffer scratch) noexcept
  {
    return ::TC_APDU_channel_init(&channel_, transport, &options, scratch);
  }
  TC_CPP_NODISCARD apdu_result init_manual(const apdu_channel_options& options,
                                           buffer scratch) noexcept
  {
    return ::TC_APDU_channel_init_manual(&channel_, &options, scratch);
  }
  TC_CPP_NODISCARD apdu_result restrict(size_t max_command_bytes, size_t max_response_bytes,
                                        unsigned flags) noexcept
  {
    return ::TC_APDU_channel_restrict(&channel_, max_command_bytes, max_response_bytes, flags);
  }
  TC_CPP_NODISCARD apdu_result transceive(const apdu_command& command, buffer response,
                                          apdu_response& out) noexcept
  {
    return ::TC_APDU_transceive(&channel_, &command, response, &out);
  }
  template <size_t Size>
  TC_CPP_NODISCARD apdu_result transceive(const apdu_command& command, uint8_t (&response)[Size],
                                          apdu_response& out) noexcept
  {
    return transceive(command, buffer{response, Size}, out);
  }
  TC_CPP_NODISCARD apdu_result transceive_proprietary(const apdu_command& command, buffer response,
                                                      apdu_response& out) noexcept
  {
    return ::TC_APDU_transceive_proprietary(&channel_, &command, response, &out);
  }
  template <size_t Size>
  TC_CPP_NODISCARD apdu_result transceive_proprietary(const apdu_command& command,
                                                      uint8_t (&response)[Size],
                                                      apdu_response& out) noexcept
  {
    return transceive_proprietary(command, buffer{response, Size}, out);
  }
  TC_CPP_NODISCARD size_t exchanges_left() const noexcept
  {
    return ::TC_APDU_channel_exchanges_left(&channel_);
  }
  void clear() noexcept
  {
    ::TC_APDU_channel_clear(&channel_);
  }
  TC_CPP_NODISCARD ::TC_APDU_channel* native() noexcept
  {
    return &channel_;
  }
};

typedef ::TC_APDU_transmission apdu_transmission;

/* Keep the channel, command data and response buffer alive and exclusive
 * during an exchange. Abandoning a pending command stops the channel. */
class APDUExchange {
  ::TC_APDU_exchange exchange_{};

public:
  APDUExchange() noexcept = default;
  APDUExchange(const APDUExchange&) = delete;
  APDUExchange& operator=(const APDUExchange&) = delete;
  ~APDUExchange() noexcept
  {
    abort();
  }

  TC_CPP_NODISCARD apdu_result begin(APDUChannel& channel, const apdu_command& command,
                                     buffer response, apdu_transmission& send) noexcept
  {
    return ::TC_APDU_exchange_begin(channel.native(), &exchange_, &command, response, 0, &send);
  }

  TC_CPP_NODISCARD apdu_result begin_proprietary(APDUChannel& channel, const apdu_command& command,
                                                 buffer response, apdu_transmission& send) noexcept
  {
    return ::TC_APDU_exchange_begin(channel.native(), &exchange_, &command, response, 1, &send);
  }

  /* Success with an empty command publishes the final response. */
  TC_CPP_NODISCARD apdu_result resume(size_t received, apdu_transmission& send,
                                      apdu_response& out) noexcept
  {
    return ::TC_APDU_exchange_resume(&exchange_, received, &send, &out);
  }

  void abort() noexcept
  {
    ::TC_APDU_exchange_abort(&exchange_);
  }
};
#endif

} // namespace tiny_crypto
#endif
#endif
