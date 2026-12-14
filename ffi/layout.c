/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ffi.h>

/* The offset after one byte measures the embedding alignment in C99. */
#define FIELD(name) offsetof(record_type, name)
#define CHECK_LAYOUT(type, ...)                                                                    \
  {                                                                                                \
    typedef type record_type;                                                                      \
    struct aligned_record {                                                                        \
      char prefix;                                                                                 \
      record_type value;                                                                           \
    };                                                                                             \
    static const size_t expected[] = {__VA_ARGS__};                                                \
    return size == sizeof(record_type) && alignment == offsetof(struct aligned_record, value) &&   \
           offsets_match(offsets, count, expected, sizeof expected / sizeof expected[0]);          \
  }

static uint32_t offsets_match(const size_t* offsets, size_t count, const size_t* expected,
                              size_t field_count)
{
  if (!offsets || count != field_count)
    return 0;
  for (size_t i = 0; i < count; ++i)
    if (offsets[i] != expected[i])
      return 0;
  return 1;
}

uint32_t TC_FFI_CALL TC_FFI_layout_matches(uint32_t record, size_t size, size_t alignment,
                                           const size_t* offsets, size_t count)
{
  switch (record) {
  case TC_FFI_LAYOUT_BYTES:
    CHECK_LAYOUT(TC_FFI_bytes, FIELD(data), FIELD(length))
  case TC_FFI_LAYOUT_SCP11_AUTH_COMMAND_REQUEST:
    CHECK_LAYOUT(TC_FFI_scp11_auth_command_request, FIELD(curve), FIELD(variant),
                 FIELD(key_version), FIELD(key_usage), FIELD(key_length), FIELD(host_id),
                 FIELD(ca_klcc_id), FIELD(ephemeral_public))
  case TC_FFI_LAYOUT_SCP11_CONFIGURATION:
    CHECK_LAYOUT(TC_FFI_scp11_configuration, FIELD(curve), FIELD(mode), FIELD(work_units),
                 FIELD(key_version), FIELD(sin_or_group), FIELD(sdin))
  case TC_FFI_LAYOUT_SCP11_HOST_REQUEST:
    CHECK_LAYOUT(TC_FFI_scp11_host_request, FIELD(status_word), FIELD(command), FIELD(response),
                 FIELD(trusted_card), FIELD(static_private), FIELD(ephemeral_private))
  case TC_FFI_LAYOUT_SCP11_CARD_REQUEST:
    CHECK_LAYOUT(TC_FFI_scp11_card_request, FIELD(command), FIELD(trusted_host),
                 FIELD(static_private), FIELD(ephemeral_private), FIELD(card_public))
  case TC_FFI_LAYOUT_SCP11_POLICY:
    CHECK_LAYOUT(TC_FFI_scp11_policy, FIELD(authorize), FIELD(context))
  case TC_FFI_LAYOUT_SCP03_CONFIGURATION:
    CHECK_LAYOUT(TC_FFI_scp03_configuration, FIELD(implementation), FIELD(static_encryption),
                 FIELD(static_mac))
  case TC_FFI_LAYOUT_SCP03_CHALLENGES:
    CHECK_LAYOUT(TC_FFI_scp03_challenges, FIELD(host), FIELD(card))
  case TC_FFI_LAYOUT_SCP_TDEA_CONFIGURATION:
    CHECK_LAYOUT(TC_FFI_scp_tdea_configuration, FIELD(protocol), FIELD(role), FIELD(implementation),
                 FIELD(encryption_key), FIELD(mac_key), FIELD(data_encryption_key))
  case TC_FFI_LAYOUT_SCP_TDEA_CHALLENGES:
    CHECK_LAYOUT(TC_FFI_scp_tdea_challenges, FIELD(host), FIELD(card), FIELD(sequence_counter),
                 FIELD(application_aid))
  case TC_FFI_LAYOUT_SCP_TDEA_COMMAND:
    CHECK_LAYOUT(TC_FFI_scp_tdea_command, FIELD(cla), FIELD(ins), FIELD(p1), FIELD(p2), FIELD(data))
  case TC_FFI_LAYOUT_WORKSPACE:
    CHECK_LAYOUT(TC_FFI_workspace, FIELD(data), FIELD(capacity))
  case TC_FFI_LAYOUT_LIMITS:
    CHECK_LAYOUT(TC_FFI_limits, FIELD(max_input), FIELD(max_value), FIELD(max_elements),
                 FIELD(max_depth))
  case TC_FFI_LAYOUT_TRUST:
    CHECK_LAYOUT(TC_FFI_trust, FIELD(anchors), FIELD(anchor_count), FIELD(candidates),
                 FIELD(candidate_count), FIELD(crls), FIELD(crl_count), FIELD(purpose),
                 FIELD(key_usage), FIELD(year), FIELD(month), FIELD(day), FIELD(hour),
                 FIELD(minute), FIELD(second), FIELD(revocation), FIELD(compatibility))
  case TC_FFI_LAYOUT_VALIDATION_REPORT:
    CHECK_LAYOUT(TC_FFI_validation_report, FIELD(anchor_index), FIELD(remaining),
                 FIELD(revocation_checked))
  case TC_FFI_LAYOUT_CARD_CERTIFICATE_REQUEST:
    CHECK_LAYOUT(TC_FFI_card_certificate_request, FIELD(card_guid), FIELD(ocsp),
                 FIELD(max_responses), FIELD(max_certificates), FIELD(profile),
                 FIELD(key_reference), FIELD(twic_reader_policy))
  case TC_FFI_LAYOUT_ENTROPY:
    CHECK_LAYOUT(TC_FFI_entropy, FIELD(fill), FIELD(context))
  case TC_FFI_LAYOUT_CMS_REQUEST:
    CHECK_LAYOUT(TC_FFI_cms_request, FIELD(expected_type), FIELD(signer), FIELD(detached),
                 FIELD(detached_count), FIELD(signer_index), FIELD(attribute_oids),
                 FIELD(other_attributes))
  default:
    return 0;
  }
}
