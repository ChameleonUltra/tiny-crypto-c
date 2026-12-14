/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Host ABI for foreign runtimes. See docs/ffi.md for configuration and loading. */
#ifndef TINY_CRYPTO_FFI_H_
#define TINY_CRYPTO_FFI_H_

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)
#define TC_FFI_CALL __cdecl
#if defined(TC_FFI_BUILD)
#define TC_FFI_API __declspec(dllexport)
#else
#define TC_FFI_API __declspec(dllimport)
#endif
#else
#define TC_FFI_CALL
#if defined(__GNUC__) || defined(__clang__)
#define TC_FFI_API __attribute__((visibility("default")))
#else
#define TC_FFI_API
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/** The host ABI follows the release major. Check it before passing records. */
#define TC_FFI_ABI_VERSION UINT32_C(3)

/** Function results use int32_t. The enum only names the numeric values. */
enum {
  TC_FFI_OK = 0,
  TC_FFI_ARGUMENT = 1,
  TC_FFI_LIMIT = 2,
  TC_FFI_UNSUPPORTED = 3,
  TC_FFI_INVALID = 4,
  TC_FFI_ERROR = 5,
  TC_FFI_STATE = 6,
  TC_FFI_AUTH = 7,
  TC_FFI_IO = 8,
  TC_FFI_END = 9,
  TC_FFI_MORE = 10,
  TC_FFI_IN_PROGRESS = 11,
  TC_FFI_CANCELLED = 12,
  TC_FFI_CARD_STATUS = 13,
  TC_FFI_REFUSED = 14,
  TC_FFI_ENTROPY = 15,
  TC_FFI_REVOKED = 16,
  TC_FFI_UNAVAILABLE = 17,
  TC_FFI_STALE = 18,
  TC_FFI_CHECKSUM_MISMATCH = 19,
  TC_FFI_SINK_ERROR = 20,
  TC_FFI_SOURCE_ERROR = 21
};

enum {
  TC_FFI_SHA1 = 1,
  TC_FFI_SHA224 = 2,
  TC_FFI_SHA256 = 3,
  TC_FFI_SHA384 = 4,
  TC_FFI_SHA512 = 5,
  TC_FFI_MD5 = 6 /* Legacy checksums only. */
};

/** Variable-length hash constructors. */
enum { TC_FFI_BLAKE2B = 7, TC_FFI_BLAKE2S = 8 };

enum { TC_FFI_P192 = 192, TC_FFI_P256 = 256, TC_FFI_P384 = 384 };

/** Additional curves for ECDSA verification and SCP11 key agreement. */
enum {
  TC_FFI_P521 = 521,
  TC_FFI_BRAINPOOL_P256 = 1256,
  TC_FFI_BRAINPOOL_P384 = 1384,
  TC_FFI_BRAINPOOL_P512 = 1512
};

/** Update a raw CRC register. Keep it disjoint from input. A failed call
 * preserves the register. See docs/crc.md for initial and final values. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_crc16_update(uint16_t* crc, const uint8_t* data,
                                                   size_t length);
/** Extend the caller's CRC-32 register with length bytes. Keep crc disjoint from data. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_crc32_update(uint32_t* crc, const uint8_t* data,
                                                   size_t length);

enum {
  TC_FFI_TLV_DER = 0,
  TC_FFI_TLV_ISO7816 = 1,
  TC_FFI_TLV_BER = 2,
  TC_FFI_TLV_ISO7816_PAD_ZERO = 3,
  TC_FFI_TLV_ISO7816_PAD_ZERO_FF = 4
};

/** Size one definite-length element with a complete encoded tag and up to
 * 0xFFFFFF value bytes. Keep size separate from tag. Only OK writes size. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_tlv_encoded_size(uint32_t profile, const uint8_t* tag,
                                                       size_t tag_length, size_t value_length,
                                                       size_t* size);

/** Write the tag, shortest definite length and opaque value. Keep output and
 * written separate from each other and both borrowed inputs. Short capacity
 * returns LIMIT. Every failure preserves both outputs. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_tlv_encode(uint32_t profile, const uint8_t* tag,
                                                 size_t tag_length, const uint8_t* value,
                                                 size_t value_length, uint8_t* output,
                                                 size_t capacity, size_t* written);

enum { TC_FFI_FASCN_BYTES = 25, TC_FFI_FASCN_FIELDS = 9, TC_FFI_TWIC_UUID_BYTES = 16 };

/** FASC-N fields in PACS order: agency, system, credential, series, issue,
 * person, category, organization, association. Read checks the complete
 * 25-byte encoding. Write requires exactly nine fields and writes 25 bytes.
 * Keep input and output separate. Only OK changes output. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_fascn_read(const uint8_t* input, size_t length,
                                                 uint64_t* fields, size_t field_capacity);
/** Pack the PACS fields in catalog order into a 25-byte FASC-N. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_fascn_write(const uint64_t* fields, size_t field_count,
                                                  uint8_t* output, size_t capacity);

enum {
  TC_FFI_CHUID_PIV = 0,
  TC_FFI_CHUID_TWIC_SIGNED = 1,
  TC_FFI_CHUID_TWIC_UNSIGNED = 2,
  TC_FFI_CHUID_PIV_SP800_73_4 = 3,
  TC_FFI_CHUID_LAYOUT_ENTRIES = 16
};

/** Schema only. Select a profile and pass wrapped=1 for a 53 container or
 * 0 for contents. On OK layout holds eight offset/length pairs: FASC-N,
 * card UUID, cardholder UUID, expiration, signature, authentication key map,
 * and the two signed-content spans in order. SIZE_MAX marks an absent field.
 * Keep the input stable and separate from layout. Capacity is in size_t
 * entries. Verify signatures and credential policy separately. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_chuid_read(const uint8_t* input, size_t length,
                                                     uint32_t wrapped, uint32_t profile,
                                                     size_t* layout, size_t capacity);

/** Inclusive limits for parsing. Zero permits zero units. The host parser
 * provides storage for up to 32 open constructed levels. */
typedef struct {
  size_t max_input, max_value, max_elements, max_depth;
} TC_FFI_limits;

/** Read-only bytes. A null data pointer is valid with length zero. */
typedef struct {
  const uint8_t* data;
  size_t length;
} TC_FFI_bytes;

enum {
  TC_FFI_TLV_CLASS_UNIVERSAL = 0,
  TC_FFI_TLV_CLASS_APPLICATION = 1,
  TC_FFI_TLV_CLASS_CONTEXT_SPECIFIC = 2,
  TC_FFI_TLV_CLASS_PRIVATE = 3
};
enum { TC_FFI_TLV_LAYOUT_ENTRIES = 8 };

/** Read the first header, definite element or complete tree. On success,
 * layout receives tag length, header length, tag number, class, constructed,
 * indefinite, value length and encoded length. Capacity counts size_t entries.
 * Header reads set encoded length to zero and report zero value length for
 * indefinite BER. Tree reads count the end marker only in encoded length.
 * The tag starts at input.data and the value follows the header. Keep input
 * and layout disjoint. Tree reads support up to 32 constructed levels.
 * Failures leave layout unchanged. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_tlv_header_read(uint32_t profile, TC_FFI_bytes input,
                                                      TC_FFI_limits limits, size_t* layout,
                                                      size_t capacity);
/** Decode one definite-length TLV and return offsets into input. Check the remaining bytes
 * separately. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_tlv_read(uint32_t profile, TC_FFI_bytes input,
                                               TC_FFI_limits limits, size_t* layout,
                                               size_t capacity);
/** Validate nested elements within limits and report the root layout in size_t entries. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_tlv_read_tree(uint32_t profile, TC_FFI_bytes input,
                                                    TC_FFI_limits limits, size_t* layout,
                                                    size_t capacity);

/** Parse a PIV or TWIC Security Object. wrapped is 1 for the 53 container,
 * 0 for its contents. Only OK writes the five size_t entries of layout:
 * mapping offset, mapping length, CMS offset, CMS length and group mask
 * (bit n-1 for group n). Offsets index the unchanged input. Capacity is in
 * entries. LIMIT indicates short output. Authenticate CMS separately.
 * Keep outputs disjoint from the input for both operations. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_security_read(const uint8_t* input, size_t length,
                                                        uint32_t wrapped, size_t* layout,
                                                        size_t capacity);

/** Parse the same encoding and find the group for a 16-bit container ID.
 * END means absent. Only OK writes a number in 1..16. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_security_group_find(const uint8_t* input, size_t length,
                                                              uint32_t wrapped, uint32_t container,
                                                              uint32_t* group);

enum { TC_FFI_CMS_SIGNED_DATA_ENTRIES = 14, TC_FFI_CMS_SIGNER_ENTRIES = 24 };

/** Parse a complete CMS ContentInfo containing SignedData. All CMS readers
 * take TC_FFI_TLV_DER or TC_FFI_TLV_BER and charge *work. Keep input,
 * work, layout and count disjoint. Capacity is in size_t entries. Each
 * offset/length pair borrows input, with SIZE_MAX/0 for an absent field.
 * Parsing establishes neither signature validity nor trust.
 *
 * On OK layout holds version, has_content, then pairs for digestAlgorithms,
 * content type OID contents, encoded OCTET STRING, certificates, revocations
 * and signerInfos SET. Only OK writes this layout. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_cms_signed_data_read(const uint8_t* input, size_t length,
                                                           uint32_t profile, TC_FFI_limits limits,
                                                           size_t* work, size_t* layout,
                                                           size_t capacity);

/** Parse one complete SignerInfo. On OK layout holds version, serial_negative,
 * then pairs for encoded SignerInfo, issuer, serial INTEGER contents,
 * subjectKeyIdentifier, digest OID contents, digest parameters, signature
 * OID contents, signature parameters, signed attributes, unsigned attributes
 * and signature. Preserve complete encodings except where noted. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_cms_signer_info_read(const uint8_t* input, size_t length,
                                                           uint32_t profile, TC_FFI_limits limits,
                                                           size_t* work, size_t* layout,
                                                           size_t capacity);

/** Walk one complete signerInfos SET in encoded order under a single work
 * budget. On OK *count is the number of consecutive SignerInfo layouts,
 * each indexed from the start of the SET. Empty SETs are valid. LIMIT
 * includes short layout storage. On failure count is unchanged and layout
 * is scratch. A NULL layout requires zero capacity. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_cms_signers_read(const uint8_t* input, size_t length,
                                                       uint32_t profile, TC_FFI_limits limits,
                                                       size_t* work, size_t* layout,
                                                       size_t capacity, size_t* count);

/** Check one complete line-terminated TWIC canceled card list against a
 * 25-byte binary FASC-N. Only OK writes listed (1 present, 0 absent).
 * Keep listed separate from the borrowed inputs. All rows are validated
 * even after a match. LIMIT means the list exceeded max_records. Check
 * provenance, freshness and credential authenticity separately. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_twic_ccl_contains(const uint8_t* csv, size_t csv_length,
                                                        const uint8_t* fascn, size_t fascn_length,
                                                        size_t max_records, uint32_t* listed);

/** Use authenticated metadata in Unix seconds and an inclusive max_age in
 * seconds. OK means fresh, STALE means too old or below the publication
 * floor, INVALID means receipt predates publication or is in the future. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_twic_ccl_check_freshness(uint64_t published_at,
                                                               uint64_t received_at, uint64_t now,
                                                               uint64_t max_age,
                                                               uint64_t minimum_publication);

/** PBKDF2-HMAC (RFC 8018 section 5.2). Digest size in bytes, zero when
 * unavailable. Password and salt are borrowed binary strings, possibly
 * empty. Each digest block takes iterations HMAC calls. Supply a positive
 * count and a disjoint output of 1 to UINT32_MAX digest blocks, including
 * a possible partial final block. TC_FFI_LIMIT means the total exceeds
 * max_hmac_calls. Argument and limit errors leave output unchanged.
 * A hash failure wipes the output. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_pbkdf2_size(uint32_t algorithm);
/** Derive length bytes from the password and salt. max_hmac_calls bounds total work across
 * all output blocks. */
TC_FFI_API int32_t TC_FFI_CALL
TC_FFI_pbkdf2_derive_bounded(uint32_t algorithm, const uint8_t* password, size_t password_length,
                             const uint8_t* salt, size_t salt_length, uint32_t iterations,
                             uint32_t max_hmac_calls, uint8_t* output, size_t length);

/** Descriptor limit for multipart SSKDF FixedInfo and HKDF input key material. */
enum { TC_FFI_KDF_MAX_PARTS = 128 };

/** SP 800-56C Rev. 2 section 4.1, option 1. Digest size in bytes, zero
 * when unavailable. Supply a nonempty secret and contiguous FixedInfo.
 * Output must be disjoint and contain 1 to UINT32_MAX digest blocks,
 * including a possible partial final block. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_sskdf_size(uint32_t algorithm);
/** Derive length bytes from the shared secret z and the protocol's fixed information. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_sskdf_derive(uint32_t algorithm, const uint8_t* z,
                                                   size_t z_length, const uint8_t* info,
                                                   size_t info_length, uint8_t* output,
                                                   size_t length);

/** Borrow up to TC_FFI_KDF_MAX_PARTS ordered FixedInfo spans. A zero count
 * supplies empty FixedInfo. Keep output separate from the secret, spans and
 * descriptor array. An excessive count returns LIMIT before any writes. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_sskdf_derive_parts(uint32_t algorithm, const uint8_t* z,
                                                         size_t z_length, const TC_FFI_bytes* info,
                                                         size_t count, uint8_t* output,
                                                         size_t length);

enum { TC_FFI_AN10922_AES128 = 1, TC_FFI_AN10922_TDEA_2KEY = 2, TC_FFI_AN10922_TDEA_3KEY = 3 };

/** NXP AN10922 section 2.1. Master and derived key size in bytes, zero for
 * an unavailable algorithm. Borrow 1 to 31 input bytes for AES or 1 to 15
 * for TDEA. The derived key must be disjoint from both inputs. A disabled
 * or unknown selector returns UNSUPPORTED first. Bad inputs return ARGUMENT,
 * short output returns LIMIT and cipher failure returns ERROR. Only success
 * writes output, leaving any extra capacity unchanged. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_an10922_size(uint32_t algorithm);
/** Derive a card-specific key from the master key and the supplied diversification input. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_an10922_diversify(uint32_t algorithm,
                                                        const uint8_t* master_key,
                                                        size_t master_key_length,
                                                        const uint8_t* input, size_t input_length,
                                                        uint8_t* output, size_t capacity);

enum { TC_FFI_KBKDF_COUNTER = 1, TC_FFI_KBKDF_FEEDBACK = 2, TC_FFI_KBKDF_PIPELINE = 3 };
enum {
  TC_FFI_KBKDF_NONE = 0,
  TC_FFI_KBKDF_BEFORE_ITER = 1,
  TC_FFI_KBKDF_AFTER_ITER = 2,
  TC_FFI_KBKDF_AFTER_FIXED = 3
};

/** SP 800-108r1 sections 4.1 to 4.3. Query the MAC and mode independently
 * of standalone MAC support. CMAC key widths depend on the build. */
TC_FFI_API uint32_t TC_FFI_CALL TC_FFI_kbkdf_available(uint32_t mac, uint32_t mode);

/** Counter mode uses first || counter || fixed, bits 8/16/24/32 and location
 * zero. Feedback takes an IV in first. Pipeline requires empty first.
 * For these two modes use zero bits and location to omit the counter.
 * Keep the nonempty output disjoint from all inputs. A disabled mode or MAC
 * returns UNSUPPORTED first. Empty keys or outputs and invalid span or counter
 * arguments return ARGUMENT. A failed derivation returns ERROR. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_kbkdf_derive(uint32_t mac, uint32_t mode, uint32_t bits,
                                                   uint32_t location, const uint8_t* key,
                                                   size_t key_length, const uint8_t* first,
                                                   size_t first_length, const uint8_t* fixed,
                                                   size_t fixed_length, uint8_t* output,
                                                   size_t length);

/** Write label || 00 || context || [derived_bytes * 8]_32, exactly five
 * bytes longer than label and context combined. Label excludes zero. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_kbkdf_fixed_input(const uint8_t* label, size_t label_length,
                                                        const uint8_t* context,
                                                        size_t context_length, size_t derived_bytes,
                                                        uint8_t* output, size_t capacity);

enum { TC_FFI_HKDF_EXTRACT = 1, TC_FFI_HKDF_EXPAND = 2, TC_FFI_HKDF_DERIVE = 3 };

/** RFC 5869 sections 2.2 and 2.3. Query HashLen in bytes for each SHA
 * operation. Zero means unavailable. Keep output separate from every
 * input. A zero-length salt selects the default salt. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_hkdf_size(uint32_t algorithm, uint32_t operation);

/** Write exactly HashLen bytes. LIMIT means the PRK buffer is too small. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_hkdf_extract(uint32_t algorithm, const uint8_t* salt,
                                                   size_t salt_length, const uint8_t* ikm,
                                                   size_t ikm_length, uint8_t* prk,
                                                   size_t capacity);

/** Supply a PRK of at least HashLen bytes. Both expand and derive require
 * 1..255 * HashLen output bytes. Derive clears its intermediate PRK. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_hkdf_expand(uint32_t algorithm, const uint8_t* prk,
                                                  size_t prk_length, const uint8_t* info,
                                                  size_t info_length, uint8_t* output,
                                                  size_t length);
/** Extract from ikm using salt, then expand with info to exactly length bytes. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_hkdf_derive(uint32_t algorithm, const uint8_t* salt,
                                                  size_t salt_length, const uint8_t* ikm,
                                                  size_t ikm_length, const uint8_t* info,
                                                  size_t info_length, uint8_t* output,
                                                  size_t length);

/** Borrow up to TC_FFI_KDF_MAX_PARTS spans for the duration of the call.
 * Their bytes form one input in order. Zero spans represent empty input.
 * Keep output separate from the descriptors too. Excess count returns LIMIT. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_hkdf_extract_parts(uint32_t algorithm, const uint8_t* salt,
                                                         size_t salt_length,
                                                         const TC_FFI_bytes* ikm, size_t count,
                                                         uint8_t* prk, size_t capacity);
/** Apply HKDF to count input spans in order without first concatenating the key material. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_hkdf_derive_parts(uint32_t algorithm, const uint8_t* salt,
                                                        size_t salt_length, const TC_FFI_bytes* ikm,
                                                        size_t count, const uint8_t* info,
                                                        size_t info_length, uint8_t* output,
                                                        size_t length);

enum { TC_FFI_AES_KW = 1, TC_FFI_AES_KWP = 2 };

/** SP 800-38F sections 5.3.1 and 5.3.2. Size queries take byte counts and
 * return zero for invalid lengths. Unwrap requires the full working area,
 * including any padding. Check the key width separately for each direction. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_key_wrap_size(uint32_t mode, size_t length);
/** Return the working capacity in bytes including padding, or zero for an invalid ciphertext
 * length. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_key_unwrap_size(uint32_t mode, size_t length);
/** Check whether this build supports wrapping with the selected mode and key length in bytes. */
TC_FFI_API uint32_t TC_FFI_CALL TC_FFI_key_can_wrap(uint32_t mode, size_t kek_length);
/** Check unwrapping support independently of wrapping support for the given key length in
 * bytes. */
TC_FFI_API uint32_t TC_FFI_CALL TC_FFI_key_can_unwrap(uint32_t mode, size_t kek_length);

/** Data may overlap output. Keep written disjoint from all buffers. Use
 * unwrapped output only on OK. Integrity failure clears the working area
 * and leaves written unchanged. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_key_wrap(uint32_t mode, const uint8_t* kek, size_t kek_length,
                                               const uint8_t* data, size_t length, uint8_t* output,
                                               size_t capacity);
/** Check key integrity and recover the wrapped bytes. Use written for the actual length after
 * padding removal. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_key_unwrap(uint32_t mode, const uint8_t* kek,
                                                 size_t kek_length, const uint8_t* data,
                                                 size_t length, uint8_t* output, size_t capacity,
                                                 size_t* written);

/** AAMVA 2025 Annex D. Use uppercase ASCII codes of two bytes for subfiles or
 * three for fields. The code may borrow from the input. Keep both outputs
 * separate from each other and both inputs.
 * Only OK writes the offset and byte count relative to input. A subfile
 * includes its designator and CR. A field value can be empty. END indicates
 * absence. Version 00 and disabled operations return UNSUPPORTED. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_aamva_subfile_find(TC_FFI_bytes input, TC_FFI_bytes code,
                                                         size_t* offset, size_t* length);
/** Locate a field by code. The returned offset and length refer to the original input. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_aamva_field_find(TC_FFI_bytes input, TC_FFI_bytes code,
                                                       size_t* offset, size_t* length);

enum {
  TC_FFI_DER_INTEGER = 1,
  TC_FFI_DER_POSITIVE_INTEGER = 2,
  TC_FFI_DER_INTEGER_CONTENTS = 3,
  TC_FFI_DER_UINT32 = 4,
  TC_FFI_DER_UINT32_CONTENTS = 5,
  TC_FFI_DER_BIT_STRING = 6,
  TC_FFI_DER_OID = 7,
  TC_FFI_DER_OID_CONTENTS = 8,
  TC_FFI_DER_BOOLEAN = 9,
  TC_FFI_DER_NULL = 10,
  TC_FFI_DER_SEQUENCE = 11,
  TC_FFI_DER_SET = 12,
  TC_FFI_DER_ALGORITHM_IDENTIFIER = 13,
  TC_FFI_DER_SUBJECT_PUBLIC_KEY = 14,
  TC_FFI_DER_PRIVATE_KEY_INFO = 15,
  TC_FFI_DER_RSA_PUBLIC = 16,
  TC_FFI_DER_RSA_PRIVATE = 17,
  TC_FFI_DER_ECDSA_SIGNATURE = 18,
  TC_FFI_DER_RSA_PKCS8 = 19
};
enum { TC_FFI_DER_LAYOUT_ENTRIES = 17 };

/** Read one DER value. INTEGER_CONTENTS, OID_CONTENTS and
 * UINT32_CONTENTS take the value without its tag or length. Supply 17
 * size_t entries. Entry 0 holds the INTEGER negative flag, UINT32 value,
 * BOOLEAN value or unused bit count (BIT_STRING or PRIVATE_KEY_INFO).
 * RSA_PKCS8 sets it to 1 for a PSS-only key. Other operations set it to zero.
 * Eight offset/length pairs follow, in
 * der.h field order with AlgorithmIdentifier expanded to OID and parameters.
 * SIZE_MAX,0 denotes absence. Keep encoded stable for every borrowed view.
 * Only OK changes layout. Separate layout from encoded. Validate schemas,
 * key mathematics and signatures separately. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_der_read(uint32_t operation, TC_FFI_bytes encoded,
                                               size_t* layout, size_t capacity);

/** Check RFC 4055 signature restrictions on the original PKCS #8 bytes.
 * Use zero for both MGF hash and salt length with v1.5. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_rsa_pkcs8_check(TC_FFI_bytes encoded, uint32_t scheme,
                                                      uint32_t hash, uint32_t mgf_hash,
                                                      uint32_t salt_length);

/** Signed attributes have independent framing and identifier policies.
 * BER_DEFINITE_ORDER preserves definite lengths and member order. */
enum { TC_FFI_CMS_ATTRIBUTES_DER = 0, TC_FFI_CMS_ATTRIBUTES_BER_DEFINITE_ORDER = 1 };
enum { TC_FFI_CMS_OIDS_CMS = 0, TC_FFI_CMS_OIDS_PIV = 1, TC_FFI_CMS_OIDS_PIV_TWIC = 2 };
enum {
  TC_FFI_CMS_OTHER_SKIP_LISTED = 0,
  TC_FFI_CMS_OTHER_REJECT = 1,
  TC_FFI_CMS_OTHER_SKIP_ALL = 2
};
enum { TC_FFI_CMS_ATTRIBUTE_ENTRIES = 24, TC_FFI_CMS_MAX_DIGEST = 64 };

/** Check the selected digest OID contents and optional encoded parameters
 * against the original digestAlgorithms SET. Only OK writes a TC_FFI_SHA*
 * identifier. Hash availability is checked by the hashing operation. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_cms_digest_algorithms_check(
    TC_FFI_bytes algorithms, TC_FFI_bytes oid, TC_FFI_bytes parameters, TC_FFI_limits limits,
    size_t* work, uint32_t* algorithm);

/** Read a complete [0] signedAttrs encoding. On OK the layout contains
 * has_signing_time, year, month, day, hour, minute, second, SET tag, then
 * offset/length pairs for content type OID contents, message digest value,
 * original signature input after the tag, S/MIME capabilities, signer Name,
 * FASC-N OID, FASC-N OCTET STRING and entryUUID OCTET STRING. SIZE_MAX marks
 * an absent field. The signature covers the returned tag and suffix in order.
 * Signing time is a signer assertion. Keep the original input stable. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_cms_signed_attributes_read(TC_FFI_bytes encoded,
                                                                 uint32_t encoding, uint32_t oids,
                                                                 uint32_t other,
                                                                 TC_FFI_limits limits, size_t* work,
                                                                 size_t* layout, size_t capacity);

/** Read a single-signer PIV CMS object. kind is TC_PIV_CMS_kind, profile
 * selects DER or BER and attribute options follow cms_signed_attributes_read.
 * Supply both FASC-N and GUID for an identifier comparison or leave both
 * empty. The layout concatenates SignedData, SignerInfo and signed attribute
 * layouts, then the certificate offset/length and match (SIZE_MAX if omitted).
 * Attribute offsets refer to the SignerInfo signedAttrs field. All other
 * offsets refer to encoded. Verify signature and trust separately. */
enum { TC_FFI_PIV_CMS_ENTRIES = 65 };
/** Decode the signed object's fields under the selected profile and OID policy. Verify the
 * signature separately. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_cms_read(TC_FFI_bytes encoded, uint32_t kind,
                                                   uint32_t profile, uint32_t encoding,
                                                   uint32_t oids, uint32_t other,
                                                   TC_FFI_bytes fascn, TC_FFI_bytes guid,
                                                   TC_FFI_limits limits, size_t* work,
                                                   size_t* layout, size_t capacity);

/** Hash the value bytes of one encoded OCTET STRING. TC_FFI_CMS_MAX_DIGEST
 * bytes suffice for all SHA algorithms. Only OK writes digest and written.
 * Keep every output, including the work budget, separate from all inputs
 * and from the other outputs for all four calls. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_cms_content_digest(TC_FFI_bytes encoded, uint32_t algorithm,
                                                         TC_FFI_limits limits, size_t* work,
                                                         uint8_t* digest, size_t capacity,
                                                         size_t* written);

/** Compare parsed signed content type and message digest values against
 * the expected OID contents and computed digest. Only OK writes matched
 * (0 or 1). Verify the signature and signer trust separately. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_cms_content_digest_check(
    TC_FFI_bytes signed_type, TC_FFI_bytes signed_digest, TC_FFI_bytes expected_type,
    uint32_t algorithm, TC_FFI_bytes digest, size_t* work, uint32_t* matched);

enum { TC_FFI_LDS_LAYOUT = 10, TC_FFI_LDS_MAX_PARTS = 128 };

/** Read DER (content=0) or a CMS eContent OCTET STRING (content=1).
 * Supply joined storage for fragmented content. length bytes suffice.
 * On OK layout receives ten size_t entries: joined flag, DER offset in
 * input or joined, DER length, hash sequence offset and length, LDS and
 * Unicode version offsets (zero when absent), digest ID, group mask and
 * version. Field offsets are relative to DER. Keep both buffers stable.
 * All LDS calls require disjoint writes and stable inputs. Work is an
 * in/out budget. Work and joined storage are provisional on failure.
 * Authenticate the original CMS and check the application map separately. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_lds_read(const uint8_t* input, size_t length,
                                               uint32_t content, TC_FFI_limits limits, size_t* work,
                                               uint8_t* joined, size_t capacity, size_t* layout,
                                               size_t entries);

/** Reparse DER and return a group digest as two size_t entries, offset and
 * length. Group numbers are 1..16. END means absent. Only OK writes range. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_lds_hash_find(const uint8_t* der, size_t length,
                                                    uint32_t group, TC_FFI_limits limits,
                                                    size_t* work, size_t* range, size_t entries);

/** Reparse DER and compare the digest of count ordered parts. Zero parts
 * represents empty data. Only OK writes matched (0 or 1). END means absent.
 * Both max_elements and TC_FFI_LDS_MAX_PARTS bound the descriptor count. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_lds_hash_check(const uint8_t* der, size_t length,
                                                     uint32_t group, const TC_FFI_bytes* parts,
                                                     size_t count, TC_FFI_limits limits,
                                                     size_t* work, uint32_t* matched);

enum { TC_FFI_AES_GCM = 1, TC_FFI_AES_CCM = 2, TC_FFI_AES_EAX = 3, TC_FFI_AES_EAX_PRIME = 4 };
enum { TC_FFI_AEAD_DEFAULT = 0, TC_FFI_AEAD_SHORT = 1 };

/** Return one when the selected mode, direction and key length are enabled. */
TC_FFI_API uint32_t TC_FFI_CALL TC_FFI_aead_can_seal(uint32_t mode, size_t key_length);
/** Check authenticated decryption support for this mode and key length in bytes. */
TC_FFI_API uint32_t TC_FFI_CALL TC_FFI_aead_can_open(uint32_t mode, size_t key_length);

/** Use a unique nonce per key and a protocol-defined tag length. All lengths
 * are bytes. For C12.22 EAX-prime, supply the header as nonce, empty AAD,
 * a four-byte tag and TC_FFI_AEAD_SHORT.
 * Keep inputs stable. Text buffers may alias exactly. Keep tag
 * storage separate. On a mismatch open wipes the output and returns INVALID. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_aead_seal(uint32_t mode, uint32_t policy, const uint8_t* key,
                                                size_t key_length, const uint8_t* nonce,
                                                size_t nonce_length, const uint8_t* aad,
                                                size_t aad_length, const uint8_t* plaintext,
                                                size_t length, uint8_t* ciphertext, size_t capacity,
                                                uint8_t* tag, size_t tag_length);
/** Authenticate the ciphertext and associated data with the supplied tag. Consume plaintext
 * only on success. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_aead_open(
    uint32_t mode, uint32_t policy, const uint8_t* key, size_t key_length, const uint8_t* nonce,
    size_t nonce_length, const uint8_t* aad, size_t aad_length, const uint8_t* ciphertext,
    size_t length, const uint8_t* tag, size_t tag_length, uint8_t* plaintext, size_t capacity);

enum { TC_FFI_SIV_TAG_LENGTH = 16, TC_FFI_SIV_MAX_AD = 126 };

/** RFC 5297 sections 2.6 and 2.7. Supply the combined CMAC || CTR key length
 * in bytes (32, 48 or 64). Each direction selects its own key widths. */
TC_FFI_API uint32_t TC_FFI_CALL TC_FFI_siv_can_seal(size_t key_length);
/** Check whether the build accepts this total SIV key length for decryption. */
TC_FFI_API uint32_t TC_FFI_CALL TC_FFI_siv_can_open(size_t key_length);

/** Keep the key, ordered AD descriptors and their bytes stable and separate
 * from outputs. Empty components count. Use NULL ad only for zero components.
 * Text may alias exactly. The detached tag must be exactly 16 bytes and
 * disjoint from the text output. Only consume plaintext on OK. A mismatch
 * returns INVALID and clears length bytes of candidate plaintext. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_siv_seal(const uint8_t* key, size_t key_length,
                                               const TC_FFI_bytes* ad, size_t ad_count,
                                               const uint8_t* plaintext, size_t length,
                                               uint8_t* ciphertext, size_t capacity, uint8_t* tag,
                                               size_t tag_length);
/** Open a synthetic-IV message with the original ordered list of associated data items.
 * Preserve item boundaries. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_siv_open(const uint8_t* key, size_t key_length,
                                               const TC_FFI_bytes* ad, size_t ad_count,
                                               const uint8_t* ciphertext, size_t length,
                                               const uint8_t* tag, size_t tag_length,
                                               uint8_t* plaintext, size_t capacity);

enum {
  TC_FFI_HMAC_SHA1 = 1,
  TC_FFI_HMAC_SHA224 = 2,
  TC_FFI_HMAC_SHA256 = 3,
  TC_FFI_HMAC_SHA384 = 4,
  TC_FFI_HMAC_SHA512 = 5,
  TC_FFI_AES_CMAC = 6,
  TC_FFI_DES_CMAC = 7,
  /* Length-aware AES key schedule. Stream generation and one-shot verification
   * use full 16-byte tags and independently selected key widths. */
  TC_FFI_AES_DYNAMIC_CMAC = 8
};
enum { TC_FFI_MAC_DEFAULT = 0, TC_FFI_MAC_SHORT = 1 };

/** Return the full tag length in bytes, or zero for an unavailable direction.
 * Key widths follow the native build. Pin the tag length in the protocol.
 * SHORT explicitly selects the native short-tag range. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_mac_generate_size(uint32_t algorithm);
/** Return the full tag length in bytes, or zero if verification is unavailable. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_mac_verify_size(uint32_t algorithm);

/** Minimum one-shot tag length in bytes for the selected policy, or zero
 * when no one-shot direction supports it. Query direction separately.
 * HMAC and CMAC streams always emit full tags. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_mac_minimum_size(uint32_t algorithm, uint32_t policy);

/** Write exactly tag_length bytes. Keep output separate from both inputs.
 * The caller owns all buffers for the duration of the call. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_mac_generate(uint32_t algorithm, uint32_t policy,
                                                   const uint8_t* key, size_t key_length,
                                                   const uint8_t* message, size_t message_length,
                                                   uint8_t* tag, size_t tag_length);

/** INVALID means tag mismatch. ARGUMENT covers an invalid policy or tag length. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_mac_verify(uint32_t algorithm, uint32_t policy,
                                                 const uint8_t* key, size_t key_length,
                                                 const uint8_t* message, size_t message_length,
                                                 const uint8_t* tag, size_t tag_length);

typedef struct {
  void* data;
  size_t capacity;
} TC_FFI_workspace;

enum { TC_FFI_TLV_CURSOR_ENTRIES = 10 };
enum { TC_FFI_TLV_BEGIN = 0, TC_FFI_TLV_VALUE = 1, TC_FFI_TLV_CLOSE = 2 };

/** Start with ten zero size_t entries. Keep input, profile, limits and child
 * fixed and pass the updated cursor unchanged to the next call. child=0
 * reads roots. child=1 reads the children of one encoded definite template.
 * On OK, cursor contains the absolute end offset, sibling count and eight
 * layout entries as above. END consumes trailing root padding. MORE signals
 * truncation. Failures leave the cursor unchanged. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_tlv_next(uint32_t profile, TC_FFI_bytes input,
                                               TC_FFI_limits limits, uint32_t child, size_t* cursor,
                                               size_t capacity);

/** Borrow data and header only during the callback. BEGIN supplies the
 * header layout and exact header bytes. VALUE supplies primitive fragments.
 * CLOSE supplies the BER end marker or an empty span. Only BEGIN sets header.
 * Return zero to continue. Other values stop notifications and cause
 * SINK_ERROR. Never reenter the parser or modify input or workspace. */
typedef int32_t(TC_FFI_CALL* TC_FFI_tlv_visit)(void* context, uint32_t kind, size_t offset,
                                               size_t depth, const uint8_t* data, size_t length,
                                               const size_t* header);

/** Validate a sequence of roots with one budget and up to 32 constructed
 * levels. A NULL visitor checks framing only. Commit results after OK. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_tlv_walk(uint32_t profile, TC_FFI_bytes input,
                                               TC_FFI_limits limits, TC_FFI_tlv_visit visit,
                                               void* context);

/** Size in bytes, zero when disabled. Use exclusive storage of any alignment.
 * The workspace can move between calls. Keep its contents private and intact
 * until finish and clear the bytes after use. Feed borrows each chunk and
 * visitor for one call. OK and MORE consume the entire chunk. MORE means an
 * object remains open. Wait for finish to return OK before accepting events.
 * Finish reports INVALID for truncation. Parser and visitor errors persist. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_tlv_stream_size(void);
/** Start a TLV stream with one profile and parsing budget for the entire sequence of chunks. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_tlv_stream_init(const TC_FFI_workspace* workspace,
                                                      uint32_t profile, TC_FFI_limits limits);
/** Feed the next chunk in order. Copy callback data that must survive the visit. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_tlv_stream_feed(const TC_FFI_workspace* workspace,
                                                      TC_FFI_bytes chunk, TC_FFI_tlv_visit visit,
                                                      void* context);
/** Check for an incomplete final element after the last chunk. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_tlv_stream_finish(const TC_FFI_workspace* workspace);

/** CCL records contain 25 binary FASC-N bytes, two big-endian year bytes,
 * month and day. Callbacks return TC_FFI_OK on success and borrow their
 * arguments only during the call. A source fills exactly 25 bytes per key.
 * Never reenter a workspace from a callback. */
typedef int32_t(TC_FFI_CALL* TC_FFI_twic_ccl_visit)(void* context, const uint8_t* record);
typedef int32_t(TC_FFI_CALL* TC_FFI_twic_ccl_source)(void* context, size_t position, uint8_t* key);
enum { TC_FFI_TWIC_CCL_RECORD_BYTES = 29 };
/** Parse a single cancellation-list line into one record. Check list authenticity separately. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_twic_ccl_read(TC_FFI_bytes line, TC_FFI_workspace record);

/** Use zeroed, exclusive, stationary storage of the reported size and
 * alignment. Keep inputs and outputs disjoint. Clear before release.
 * Stage visited rows until finish succeeds. Callback rejection is sticky
 * and returns SINK_ERROR. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_twic_ccl_stream_size(void);
/** Align the start of TWIC CCL stream storage to the returned number of bytes. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_twic_ccl_stream_alignment(void);
/** Set byte and record limits for one complete cancellation list. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_twic_ccl_stream_init(const TC_FFI_workspace* workspace,
                                                           size_t max_bytes, size_t max_records);
/** Feed consecutive bytes to the parser. The visitor receives records as they become
 * complete. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_twic_ccl_stream_update(const TC_FFI_workspace* workspace,
                                                             TC_FFI_bytes chunk,
                                                             TC_FFI_twic_ccl_visit visit,
                                                             void* context);
/** End input and check the final record before accepting the list. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_twic_ccl_stream_finish(const TC_FFI_workspace* workspace);

/** Both constructors own a copy of sorted 25-byte keys in the workspace.
 * Construct in fresh zeroed storage. On failure clear before reuse.
 * Source reads run only during prepare. Return SOURCE_ERROR on failure.
 * Check count against max_records before allocating index_size(count). */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_twic_ccl_index_size(size_t count);
/** Align the start of TWIC CCL index storage to the returned number of bytes. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_twic_ccl_index_alignment(void);
/** Open an in-memory cancellation index and bound the record count. Keep the backing image
 * stable during lookup. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_twic_ccl_index_from_memory(const TC_FFI_workspace* workspace,
                                                                 TC_FFI_bytes image,
                                                                 size_t max_records);
/** Prepare a bounded lookup over count records supplied by the source callback. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_twic_ccl_index_prepare(const TC_FFI_workspace* workspace,
                                                             size_t count, size_t max_records,
                                                             TC_FFI_twic_ccl_source source,
                                                             void* context);
/** Search for a FASC-N within max_reads. Inspect listed only after successful completion. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_twic_ccl_index_contains(const TC_FFI_workspace* workspace,
                                                              TC_FFI_bytes fascn, size_t max_reads,
                                                              uint32_t* listed);

/** Store slots own sorted packed images. Serialize all calls. Publish with
 * revision zero initially. Each success increments revision. Release every
 * acquired slot exactly once. A replaced snapshot reports STALE on lookup.
 * Check trusted origin and freshness separately before using results. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_twic_ccl_store_size(size_t slots, size_t records_per_slot);
/** Align the start of TWIC CCL store to the returned number of bytes. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_twic_ccl_store_alignment(void);
/** Initialize a revisioned cancellation-list store with a fixed record capacity per slot. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_twic_ccl_store_init(const TC_FFI_workspace* workspace,
                                                          size_t slots, size_t records_per_slot);
/** Stage a cancellation list in a free slot with its publication and receipt times. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_twic_ccl_store_prepare(const TC_FFI_workspace* workspace,
                                                             size_t slot, TC_FFI_bytes image,
                                                             uint64_t published_at,
                                                             uint64_t received_at);
/** Abandon a staged slot before publication. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_twic_ccl_store_discard(const TC_FFI_workspace* workspace,
                                                             size_t slot);
/** Publish a prepared slot using the supplied revision. Existing readers retain their
 * snapshots. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_twic_ccl_store_publish(const TC_FFI_workspace* workspace,
                                                             size_t slot, size_t revision);
/** Pin the current list and return its revision and timestamps. Release the slot after the
 * last lookup. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_twic_ccl_store_acquire(const TC_FFI_workspace* workspace,
                                                             size_t* slot, size_t* revision,
                                                             uint64_t* published_at,
                                                             uint64_t* received_at);
/** Release one acquired slot after all readers have finished using its contents. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_twic_ccl_store_release(const TC_FFI_workspace* workspace,
                                                             size_t slot);
/** Check cancellation against an acquired slot. Treat an exhausted read budget as an
 * incomplete lookup. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_twic_ccl_snapshot_contains(const TC_FFI_workspace* workspace,
                                                                 size_t slot, TC_FFI_bytes fascn,
                                                                 size_t max_reads,
                                                                 uint32_t* listed);
/** Clear the TWIC CCL state before releasing or reusing its storage. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_twic_ccl_clear(const TC_FFI_workspace* workspace);

enum { TC_FFI_APDU_SHORT = 0, TC_FFI_APDU_EXTENDED = 1 };
enum { TC_FFI_APDU_STANDARD = 0, TC_FFI_APDU_PROPRIETARY = 1 };
enum {
  TC_FFI_APDU_SW_SUCCESS = 0,
  TC_FFI_APDU_SW_MORE_DATA = 1,
  TC_FFI_APDU_SW_WARNING = 2,
  TC_FFI_APDU_SW_EXECUTION = 3,
  TC_FFI_APDU_SW_WRONG_LE = 4,
  TC_FFI_APDU_SW_CHECKING = 5,
  TC_FFI_APDU_SW_PROPRIETARY = 6,
  TC_FFI_APDU_SW_INVALID = 7
};

/** ISO/IEC 7816-4 sections 5.2 and 5.6. Frame a single command. ne = 0 omits Le.
 * EXTENDED keeps short fields when possible. PROPRIETARY requires CLA bit 8.
 * All writable ranges must be disjoint from each other and the input.
 * Failure preserves outputs. A disabled operation returns UNSUPPORTED. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_apdu_command_size(uint8_t cla, TC_FFI_bytes data, uint32_t ne,
                                                        uint32_t format, uint32_t kind,
                                                        size_t* size);
/** Encode the command header, data and expected response length using the requested APDU
 * format. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_apdu_command_encode(uint8_t cla, uint8_t ins, uint8_t p1,
                                                          uint8_t p2, TC_FFI_bytes data,
                                                          uint32_t ne, uint32_t format,
                                                          uint32_t kind, TC_FFI_workspace output,
                                                          size_t* written);
/** On success, the response data precedes the final two status bytes. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_apdu_response_read(TC_FFI_bytes encoded, uint16_t* sw);
/** Classify a two-byte response status word independently of transport success. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_apdu_status_classify(uint16_t sw, uint32_t* status_class);

/** A channel owns its command, scratch and response bytes in a stable, exclusive
 * workspace. Allocate once for max_data command bytes and response_bytes
 * including SW1 SW2. A zero alignment indicates a disabled channel. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_apdu_channel_alignment(void);
/** Return bytes needed for channel state and command and response storage at the requested
 * bounds. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_apdu_channel_size(uint32_t format, size_t max_data,
                                                       size_t response_bytes);
/** Initialize a channel with a finite exchange budget and maximum command and response sizes. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_apdu_channel_init(const TC_FFI_workspace* channel,
                                                        uint32_t format, size_t exchanges,
                                                        size_t max_data, size_t response_bytes);
/** Tighten card limits between exchanges. Zero retains the current limit.
 * plain_cla selects GET RESPONSE with the logical channel bits alone. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_apdu_channel_restrict(const TC_FFI_workspace* channel,
                                                            size_t max_command, size_t max_response,
                                                            uint32_t plain_cla);
/** Read the remaining exchange budget without consuming a transmission. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_apdu_channel_exchanges_left(const TC_FFI_workspace* channel,
                                                                  size_t* left);
/** Send frame and supply the complete answer (including SW1 SW2) to resume.
 * A zero offered capacity marks completion: frame holds the combined payload
 * and sw is the final status. Each frame borrows the channel until its next
 * mutation. All inputs and outputs must be disjoint from the workspace. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_apdu_exchange_begin(const TC_FFI_workspace* channel,
                                                          uint8_t cla, uint8_t ins, uint8_t p1,
                                                          uint8_t p2, TC_FFI_bytes data,
                                                          uint32_t ne, uint32_t kind,
                                                          TC_FFI_bytes* frame, size_t* offered);
/** Supply the reply to the previous frame. Check the result before sending another frame or
 * consuming sw. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_apdu_exchange_resume(const TC_FFI_workspace* channel,
                                                           TC_FFI_bytes answer, TC_FFI_bytes* frame,
                                                           size_t* offered, uint16_t* sw);
/** Abort stops a pending channel after uncertain delivery. Clear wipes the
 * complete workspace and ends its lifetime. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_apdu_exchange_abort(const TC_FFI_workspace* channel);
/** Clear the APDU channel state before releasing or reusing its storage. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_apdu_channel_clear(const TC_FFI_workspace* channel);

enum {
  TC_FFI_TWIC_TPK_CARD = 0,
  TC_FFI_TWIC_TPK_BARCODE_HEX = 1,
  TC_FFI_TWIC_TPK_CONTENTS = 2,
  TC_FFI_TWIC_TPK_BYTES = 16
};

/** TWIC Part 2 v5 sections 4.6.2 and 4.9. Decode into 16 caller-owned
 * bytes. Only OK replaces the key. Clear the key and source after use. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_twic_tpk_read(TC_FFI_bytes input, uint32_t encoding,
                                                    TC_FFI_workspace key);
/** In-place object protection. Key, storage and written must be disjoint.
 * Reserve 1..16 padding bytes. Pass the exact encrypted length for decrypt.
 * Only OK updates written. ERROR clears the affected region. Authenticate
 * the recovered signed object before using any fields. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_twic_object_encrypt(TC_FFI_bytes key, TC_FFI_workspace buffer,
                                                          size_t plaintext_length, size_t* written);
/** Decrypt the TWIC object in place. Use written to delimit the recovered bytes. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_twic_object_decrypt(TC_FFI_bytes key,
                                                          TC_FFI_workspace ciphertext,
                                                          size_t* written);

/** TWIC NEXGEN UUIDs (Part 2 v5 Appendix D). Read or write exactly 16 bytes
 * for a number in 0..99999999999999. Keep outputs disjoint from inputs.
 * Match decodes a binary 25-byte FASC-N and compares agency, system and
 * credential. OK writes 1 for equal or 0 for unequal. Only OK changes outputs. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_twic_uuid_read(TC_FFI_bytes encoded, uint64_t* number);
/** Encode a TWIC number in the UUID representation used for card identification. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_twic_uuid_write(uint64_t number, TC_FFI_workspace output);
/** Compare the encoded TWIC UUID with the FASC-N. Read matched only when both inputs were
 * processed. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_twic_uuid_match(TC_FFI_bytes encoded, TC_FFI_bytes fascn,
                                                      uint32_t* matched);

enum { TC_FFI_REVOCATION_REQUIRED = 0, TC_FFI_REVOCATION_WHEN_AVAILABLE = 1 };

/** Bit flags for one validation call. Certificate-only calls accept STRICT
 * or CRL_THIS_UPDATE. CMS validation accepts any combination. */
enum {
  TC_FFI_COMPAT_STRICT = 0,
  TC_FFI_COMPAT_CRL_THIS_UPDATE = 1,
  TC_FFI_COMPAT_CMS_BER_ENVELOPE = 2,
  TC_FFI_COMPAT_CMS_BER_ATTRIBUTES = 4,
  TC_FFI_COMPAT_CMS_ABSENT_RSA_PARAMETERS = 8
};

/** Descriptor limits bound conversion and pinning before validation. */
enum {
  TC_FFI_VALIDATION_MAX_ANCHORS = 32,
  TC_FFI_VALIDATION_MAX_CANDIDATES = 128,
  TC_FFI_VALIDATION_MAX_CRLS = 128,
  TC_FFI_VALIDATION_MAX_PARTS = 128
};

/** Explicit certificate trust for one validation call. Each array holds
 * complete DER values and stays stable through the call. List CRL issuers
 * among the candidates even when they are anchors. The UTC time has whole
 * seconds. revocation is 0 for required evidence or 1 for when available.
 * purpose is an optional EKU OID value. key_usage selects X.509 usage bits.
 * See docs/ffi.md for path and parsing bounds. */
typedef struct {
  const TC_FFI_bytes* anchors;
  size_t anchor_count;
  const TC_FFI_bytes* candidates;
  size_t candidate_count;
  const TC_FFI_bytes* crls;
  size_t crl_count;
  TC_FFI_bytes purpose;
  uint32_t key_usage, year, month, day, hour, minute, second, revocation, compatibility;
} TC_FFI_trust;

/** A store owns a bounded copy of the DER in each slot. Size includes metadata
 * plus bytes_per_slot for the combined DER of one publication. Zero means
 * unavailable or invalid capacity. Initialize fresh, aligned storage once.
 * Keep its address stable and serialize lifecycle calls on the same store. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_x509_store_size(size_t slots, size_t bytes_per_slot);
/** Align the start of X.509 store to the returned number of bytes. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_x509_store_alignment(void);
/** Initialize a certificate store with a fixed slot count and byte capacity per slot. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_store_init(const TC_FFI_workspace* store, size_t slots,
                                                      size_t bytes_per_slot);
/** Only the three record lists in records are used. NULL prepares an empty
 * publication. Preparation copies bytes without authorizing any trust.
 * Lists and DER may come from a reader held throughout preparation.
 * Publish at the expected revision (initially zero) or discard the prepared
 * slot. STALE leaves the slot prepared. LIMIT includes all slots busy. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_store_prepare(const TC_FFI_workspace* store,
                                                         const TC_FFI_trust* records, size_t* slot);
/** Release a staged slot without changing the published certificate set. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_store_discard(const TC_FFI_workspace* store,
                                                         size_t slot);
/** Publish the prepared slot if the current revision matches expected_revision. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_store_publish(const TC_FFI_workspace* store, size_t slot,
                                                         size_t expected_revision);
/** END before first publication. On OK the returned lists borrow immutable
 * storage through release, even across publication. Set evaluation time
 * and policy separately. An empty anchor list removes trust. Release each
 * acquired slot exactly once. Use disjoint output and workspace storage. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_store_acquire(const TC_FFI_workspace* store,
                                                         size_t* slot, size_t* revision,
                                                         TC_FFI_trust* records);
/** Release an acquired certificate slot after the last use of its borrowed records. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_store_release(const TC_FFI_workspace* store,
                                                         size_t slot);

typedef struct {
  size_t anchor_index, remaining;
  uint32_t revocation_checked;
} TC_FFI_validation_report;

/** Both queries return zero when native validation is unavailable. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_validation_size(void);
/** Align the start of validation storage to the returned number of bytes. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_validation_alignment(void);

/** GeneralName choice tags, RFC 5280 section 4.2.1.6. */
enum {
  TC_FFI_X509_NAME_OTHER_NAME = 0,
  TC_FFI_X509_NAME_RFC822_NAME,
  TC_FFI_X509_NAME_DNS_NAME,
  TC_FFI_X509_NAME_X400_ADDRESS,
  TC_FFI_X509_NAME_DIRECTORY_NAME,
  TC_FFI_X509_NAME_EDI_PARTY_NAME,
  TC_FFI_X509_NAME_URI,
  TC_FFI_X509_NAME_IP_ADDRESS,
  TC_FFI_X509_NAME_REGISTERED_ID
};

/** Read a complete RFC 5914 TrustAnchorList. Reserve 39 size_t slots per
 * record. Keep encoded, layout and count disjoint. LIMIT for short storage.
 * Only OK publishes count. Discard all layout slots on failure.
 * Each record starts with 15 borrowed offset/length pairs (SIZE_MAX/0 for
 * absent fields): name, public key algorithm OID, parameters, key bits,
 * modulus, exponent, curve OID, permitted and excluded names, key ID, title,
 * title language, policies, anchor extensions and certificate extensions.
 * Then key type, curve, key size in bits, policy flags, usage, replaced
 * controls, path length, has_path_len and x509_unusable. Keep the original
 * DER unchanged through use. The caller decides which anchors to trust. */
enum { TC_FFI_X509_TRUST_ANCHOR_ENTRIES = 39 };
/** Decode trust anchor records into the caller's layout array. Choose which anchors to trust
 * separately. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_trust_anchors_read(TC_FFI_bytes encoded,
                                                              TC_FFI_limits limits, size_t* layout,
                                                              size_t capacity, size_t* count);

/** Configure reusable path scratch. Pass 10 counts in native capacity order:
 * frames, extension OIDs, name scalars, name attributes, policy nodes, edges,
 * expected policies, mappings, accepted policies and path certificates.
 * Keep the initialized workspace exclusive, stable and unmodified. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_x509_path_workspace_alignment(void);
/** Calculate the storage requirement in bytes from the supplied certificate and path counts. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_path_workspace_size(const size_t* counts, size_t count,
                                                               size_t* bytes);
/** Configure certificate path scratch storage from the requested record counts. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_path_workspace_init(const TC_FFI_workspace* job,
                                                               const size_t* counts, size_t count);
/** Path only. Check revocation separately. Supply UTC, EKU and key usage in
 * trust. Set crl_count, compatibility and revocation fields to zero.
 * build=1 searches DER anchors and candidates for a path to target.
 * build=0 validates ordered candidates (anchor-issued first) followed by
 * target against one configured anchor. A nonempty bare_spki selects a
 * DER Name in anchors[0] instead of a complete DER anchor certificate.
 * Supply initial policy OID contents, or zero policies for anyPolicy.
 * Success writes cost, anchor index, accepted policy count, intermediate
 * count and candidate indices in chain order. Accepted OIDs borrow inputs
 * or static storage. Keep inputs and outputs separate from scratch. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_path_check(
    const TC_FFI_workspace* job, uint32_t build, TC_FFI_bytes target, const TC_FFI_trust* trust,
    TC_FFI_bytes bare_spki, const TC_FFI_bytes* initial, size_t initial_count, uint32_t flags,
    uint32_t skew, TC_FFI_limits limits, size_t work, size_t* row, size_t capacity,
    TC_FFI_bytes* accepted, size_t accepted_capacity);

/** Build CertID from a target certificate and its validated issuer. Query
 * the exact length with an empty encoded buffer. LIMIT with zero length
 * means the parsing, workspace or work budget was exhausted. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_ocsp_request_encode(
    const TC_FFI_workspace* job, uint32_t hash, TC_FFI_bytes certificate, TC_FFI_bytes issuer,
    TC_FFI_bytes nonce, TC_FFI_limits limits, size_t work, TC_FFI_workspace encoded,
    size_t* length);
/** Supply one validated issuer certificate in anchors, optional responders
 * in candidates and evaluation time in UTC. Other trust fields must be zero.
 * A successful call reports authenticated GOOD or REVOKED. Check the
 * responder certificate for revocation when present and nocheck is clear.
 * It borrows response or candidate bytes. Row has 30 entries: status,
 * producedAt, thisUpdate, nextUpdate and revocationTime (six UTC fields
 * each), has_next_update, reason, has_reason, responder_nocheck, work left. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_ocsp_response_verify(
    const TC_FFI_workspace* job, TC_FFI_bytes response, TC_FFI_bytes certificate,
    const TC_FFI_trust* issuer, TC_FFI_bytes nonce, uint32_t skew, uint32_t max_age,
    size_t max_responses, size_t max_certificates, TC_FFI_limits limits, size_t work, size_t* row,
    size_t capacity, TC_FFI_bytes* responder);

/** Resolve revocation for a previously validated path, anchor-issued first
 * and target last. Supply the selected anchor index and a stable trust
 * snapshot. Purpose and usage govern CRL signers. Require complete coverage.
 * Supply zero or one OCSP response per path member in path order, leaving
 * unavailable responses empty. Delta selects TC_X509_CRL_* delta policy.
 * Use validation workspace. On OK, inspect row[0] for GOOD or REVOKED.
 * Row holds 19 entries: status, certificate index (SIZE_MAX on GOOD),
 * reasons mask, reason, has_invalidity_date, revoked_at and invalidity_date
 * (six UTC fields each), remaining work and whether a revocation was found. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_path_check_revocation(
    const TC_FFI_bytes* chain, size_t count, size_t anchor, const TC_FFI_trust* trust,
    const TC_FFI_bytes* responses, size_t response_count, size_t max_responses,
    size_t max_certificates, uint32_t delta, uint32_t skew, uint32_t max_age, size_t work,
    const TC_FFI_workspace* workspace, size_t* row, size_t capacity);

/** Retain a CRL digest and the entries for selected certificates. Keep the
 * workspace exclusive, at its original address, and clear it after use.
 * targets holds count (serial INTEGER contents, DER issuer Name) pairs.
 * Up to 128 pairs and 65536 total target bytes are copied at initialization.
 * limits bounds individual objects (32 frames, 128 extension OIDs, 65536
 * bytes each for metadata, one entry and the running issuer). Read and entry
 * budgets span the job. Keep work disjoint from the workspace and inputs. */
typedef int32_t(TC_FFI_CALL* TC_FFI_crl_read_at)(void* context, uint64_t offset,
                                                 uint8_t* destination, size_t length);
/** Return bytes needed for a resumable CRL preparation job. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_x509_crl_prepare_size(void);
/** Align the start of X.509 CRL preparation state to the returned number of bytes. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_x509_crl_prepare_alignment(void);
/** Clear the X.509 CRL prepare state before releasing or reusing its storage. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_crl_prepare_clear(const TC_FFI_workspace* job);
/** Prepare the encoded CRL for the requested targets within entry, read and work limits. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_crl_prepare_memory(
    const TC_FFI_workspace* job, TC_FFI_bytes encoded, const TC_FFI_bytes* targets, size_t count,
    TC_FFI_limits limits, uint64_t max_read_bytes, uint64_t max_reads, uint64_t max_entries,
    size_t* work);
/** The source stays immutable through the last step. Read exactly length bytes
 * and return OK. Other callback results report IO. Supply the same source on
 * each call. The callback and context are borrowed only during the call.
 * Call finish after a step returns OK and writes 1 to complete. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_crl_prepare_begin(
    const TC_FFI_workspace* job, TC_FFI_crl_read_at read_at, void* context, uint64_t length,
    const TC_FFI_bytes* targets, size_t count, TC_FFI_limits limits, uint64_t max_read_bytes,
    uint64_t max_reads, uint64_t max_entries, size_t* work);
/** Read another bounded portion of the CRL. Check complete before finishing the job. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_crl_prepare_step(const TC_FFI_workspace* job,
                                                            TC_FFI_crl_read_at read_at,
                                                            void* context, size_t entries,
                                                            size_t bytes, size_t* work,
                                                            uint32_t* complete);
/** Finalize the completed CRL scan. Verify its signature before relying on the results. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_crl_prepare_finish(const TC_FFI_workspace* job);
/** 27 size_t entries. Six workspace offset/length pairs for issuer, signature,
 * algorithm OID, parameters, digest and extensions, then thisUpdate, nextUpdate
 * (six UTC fields each), has_next_update, native hash and FFI policy status.
 * SIZE_MAX denotes absent fields. The offsets expire when the job is cleared. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_crl_prepared_info(const TC_FFI_workspace* job,
                                                             size_t* row, size_t capacity);
/** 15 size_t entries. found, reason, has_invalidity_date, revokedAt and
 * invalidityDate (six UTC fields each). Reject unusable extension policy
 * before publishing any match. No match alone establishes no trust. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_crl_prepared_match(const TC_FFI_workspace* job,
                                                              size_t index, size_t* row,
                                                              size_t capacity);
/** Authenticate the retained digest with a DER SubjectPublicKeyInfo.
 * Check authorization, freshness, extension policy and scope separately. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_crl_verify_prepared(const TC_FFI_workspace* job,
                                                               TC_FFI_bytes spki, size_t* work);

/** Write an unsigned DER OCSPRequest. Hash the certificate's DER issuer Name
 * and issuer's public key BIT STRING payload with TC_FFI_SHA256 or TC_FFI_SHA1.
 * Supply positive DER INTEGER contents for serial and zero or 32..128 nonce bytes.
 * Keep output and length separate from each other and all inputs. Short output
 * returns LIMIT with the required length. Only OK writes encoded. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_ocsp_request_write(
    uint32_t hash, TC_FFI_bytes issuer_name_hash, TC_FFI_bytes issuer_key_hash, TC_FFI_bytes serial,
    TC_FFI_bytes nonce, TC_FFI_workspace encoded, size_t* length);

/** Inspect one DER OCSPResponse. Require max_responses > 0 and disjoint input,
 * work and layout. Work may decrease on failure. Only OK writes layout.
 * Eight offset/length pairs borrow signed bytes, signature, algorithm OID,
 * parameters, responder, responses, certificates and extensions (SIZE_MAX/0
 * if absent). Then producedAt UTC (six fields), response code, responder_by_key
 * and response count. For nonzero codes only the code applies. Authenticate
 * the response and check freshness before relying on certificate status. */
enum { TC_FFI_X509_OCSP_RESPONSE_ENTRIES = 25 };
/** Decode the OCSP response within limits. Check signer, freshness and certificate identity
 * before using its status. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_ocsp_response_read(TC_FFI_bytes encoded,
                                                              TC_FFI_limits limits,
                                                              size_t max_responses, size_t* work,
                                                              size_t* layout, size_t capacity);

/** Read a complete DER CertificateList. Offsets borrow encoded. Absent
 * fields use SIZE_MAX and zero length. The seven offset/length pairs are
 * tbs, issuer, signature, revoked, extensions, signature algorithm OID and
 * its complete parameters. Next come thisUpdate and nextUpdate (six UTC
 * fields each), version and has_next_update. Check trust separately.
 * Both readers require disjoint input, work and layout. Work may decrease
 * on failure. Layout changes only on success. */
enum { TC_FFI_X509_CRL_ENTRIES = 28 };
/** Locate the signed CRL fields within encoded. Parsing alone establishes no issuer trust. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_crl_read(TC_FFI_bytes encoded, TC_FFI_limits limits,
                                                    size_t* work, size_t* layout, size_t capacity);

/** Read the complete extension SEQUENCE or an empty span for an absent list.
 * The eleven offset/length pairs are number, base_number, distribution_encoded,
 * freshest, issuer_alt, unknown_critical_oid, authority key ID, issuer and
 * serial, and distribution name encoding and contents. Then present, critical,
 * has_key_identifier, serial_negative, relative, reasons, has_reasons,
 * user_only, ca_only, indirect, attribute_only. Check unknown critical OIDs
 * before using the result. Scratch holds up to 128 extension identifiers. */
enum { TC_FFI_X509_CRL_EXTENSIONS_ENTRIES = 33 };
/** Inspect CRL extension fields within the parsing and work limits. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_crl_extensions_read(TC_FFI_bytes encoded,
                                                               TC_FFI_limits limits, size_t* work,
                                                               size_t* layout, size_t capacity);

enum {
  TC_FFI_X509_LIST_RDNS = 1,
  TC_FFI_X509_LIST_ATTRIBUTES,
  TC_FFI_X509_LIST_EXTENSIONS,
  TC_FFI_X509_LIST_POLICIES,
  TC_FFI_X509_LIST_QUALIFIERS,
  TC_FFI_X509_LIST_MAPPINGS,
  TC_FFI_X509_LIST_GENERAL_NAMES,
  TC_FFI_X509_LIST_GENERAL_NAMES_CONTENTS,
  TC_FFI_X509_LIST_SUBTREES,
  TC_FFI_X509_LIST_KEY_PURPOSES
};
enum { TC_FFI_X509_ROW_ENTRIES = 8 };

/** Upper bound on item count from DER length and element budget. Returns
 * zero for unknown lists or input beyond max_input. The caller may choose
 * a lower capacity. Check arithmetic before allocating the layout. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_x509_list_capacity(uint32_t kind, size_t length,
                                                        TC_FFI_limits limits);

/** Read through END. Only consume layout on OK. Supply one size_t for the
 * count followed by eight per item, except KEY_PURPOSES which uses only
 * two entries per purpose OID (one offset and length pair). Pairs are offsets into encoded and
 * lengths, with SIZE_MAX,0 for absence. Unused entries are zero.
 * RDNS: SET contents. ATTRIBUTES: encoded attribute, OID, DER value.
 * EXTENSIONS: OID, value contents, critical flag. POLICIES: OID, optional
 * qualifier sequence. QUALIFIERS: OID, DER value. MAPPINGS: issuer and
 * subject policy OIDs. GENERAL_NAMES and GENERAL_NAMES_CONTENTS: encoded
 * name, value contents, type. SUBTREES: same base fields then minimum,
 * maximum present, maximum.
 * ATTRIBUTES, GENERAL_NAMES_CONTENTS and SUBTREES take contents. All
 * others take complete sequences. Empty input denotes absent EXTENSIONS
 * or QUALIFIERS. POLICIES and KEY_PURPOSES need separate raw scratch with
 * the size and alignment of one TC_FFI_bytes per item. Pass NULL for other lists.
 * Keep input stable and separate from layout and scratch. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_list_read(uint32_t kind, TC_FFI_bytes encoded,
                                                     TC_FFI_limits limits,
                                                     const TC_FFI_workspace* scratch,
                                                     size_t* layout, size_t capacity);

/** Decode the DER value inside an X.509 extnValue OCTET STRING. Supply
 * disjoint size_t entries. Only OK writes layout. Pairs hold byte offsets
 * into encoded and lengths. An absent span is SIZE_MAX, 0. */
enum { TC_FFI_X509_BASIC_ENTRIES = 3 };
/** CA flag, path length present, path length. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_basic_constraints_read(TC_FFI_bytes encoded,
                                                                  TC_FFI_limits limits,
                                                                  size_t* layout, size_t capacity);

enum { TC_FFI_X509_USAGE_ENTRIES = 1 };
/** TC_KEY_USAGE_* mask. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_key_usage_read(TC_FFI_bytes encoded,
                                                          TC_FFI_limits limits, size_t* layout,
                                                          size_t capacity);

enum { TC_FFI_X509_SKI_ENTRIES = 2 };
/** Subject identifier pair. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_subject_key_identifier_read(TC_FFI_bytes encoded,
                                                                       TC_FFI_limits limits,
                                                                       size_t* layout,
                                                                       size_t capacity);

enum { TC_FFI_X509_AKI_ENTRIES = 8 };
/** Identifier, issuer and serial pairs, identifier present, negative serial. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_authority_key_identifier_read(TC_FFI_bytes encoded,
                                                                         TC_FFI_limits limits,
                                                                         size_t* layout,
                                                                         size_t capacity);

enum { TC_FFI_X509_POLICY_ENTRIES = 4 };
/** Presence and count for requireExplicitPolicy, then inhibitPolicyMapping. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_policy_constraints_read(TC_FFI_bytes encoded,
                                                                   TC_FFI_limits limits,
                                                                   size_t* layout, size_t capacity);

enum { TC_FFI_X509_NAMES_ENTRIES = 4 };
/** Permitted and excluded subtree contents pairs. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_name_constraints_read(TC_FFI_bytes encoded,
                                                                 TC_FFI_limits limits,
                                                                 size_t* layout, size_t capacity);

enum {
  TC_FFI_X509_MATCH_EQUAL = 1,
  TC_FFI_X509_MATCH_WITHIN,
  TC_FFI_X509_MATCH_GENERAL_WITHIN,
  TC_FFI_X509_MATCH_CONSTRAINTS,
  TC_FFI_X509_MATCH_CERTIFICATE
};

/** EQUAL and WITHIN take two DER Names. GENERAL_WITHIN takes one tagged
 * GeneralName and one GeneralSubtree. CONSTRAINTS and CERTIFICATE apply
 * one issuer's NameConstraints value to one GeneralName or a certificate.
 * Supply uint32_t-aligned scratch with two scalar_capacity arrays of
 * uint32_t followed by one byte per attribute in the largest RDN.
 * Keep scratch, work and matched disjoint from each other and the inputs.
 * Limits apply per structure. The remaining work may change on failure.
 * Only OK sets matched to 0 or 1. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_name_match(uint32_t operation, TC_FFI_bytes subject,
                                                      TC_FFI_bytes rule, TC_FFI_limits limits,
                                                      size_t* work,
                                                      const TC_FFI_workspace* workspace,
                                                      size_t scalar_capacity, uint32_t* matched);

enum { TC_FFI_X509_TIME_FIELDS = 6 };
/** Pass six UTC fields per time in year, month, day, hour, minute, second
 * order. Outputs must be separate from all inputs. Only OK writes order
 * (-1, 0, 1), signed seconds since the Unix epoch or valid (0 or 1). */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_time_compare(const uint32_t* left, const uint32_t* right,
                                                        size_t field_count, int32_t* order);
/** Convert validated calendar fields to seconds relative to the Unix epoch. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_time_to_unix(const uint32_t* fields, size_t field_count,
                                                        int64_t* seconds);
/** Check the inclusive validity interval. Parsing charges one work unit
 * per encoded byte. Keep the remaining work separate from inputs and valid. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_valid_at(TC_FFI_bytes certificate,
                                                    const uint32_t* fields, size_t field_count,
                                                    TC_FFI_limits limits, size_t* work,
                                                    uint32_t* valid);

/** Read DER SubjectPublicKeyInfo. On OK the 15 size_t entries hold six
 * borrowed offset/length pairs (algorithm OID, parameters, key, modulus,
 * exponent, curve OID), then the native key type, curve and bit count.
 * An absent span starts at SIZE_MAX. Validate EC point membership separately. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_subject_public_key(TC_FFI_bytes encoded, size_t* layout,
                                                              size_t capacity);

/** Verify ordered message segments or a precomputed digest. Supply a complete
 * DER AlgorithmIdentifier and SubjectPublicKeyInfo, and the signature bytes
 * without a BIT STRING wrapper. Count zero represents the empty message.
 * At most TC_FFI_VALIDATION_MAX_PARTS segments. Keep the remaining work
 * counter disjoint from all inputs, including descriptors. Charge DER bytes
 * for the algorithm and key before the native signature work. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_verify_message(const TC_FFI_bytes* parts, size_t count,
                                                          TC_FFI_bytes algorithm,
                                                          TC_FFI_bytes signature, TC_FFI_bytes spki,
                                                          size_t* work);
/** Verify the signature over a precomputed digest using the algorithm and subject public key
 * information. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_verify_digest(TC_FFI_bytes digest,
                                                         TC_FFI_bytes algorithm,
                                                         TC_FFI_bytes signature, TC_FFI_bytes spki,
                                                         size_t* work);

/** Compare the certificate issuer with a DER Name and verify its signature
 * under the supplied DER SubjectPublicKeyInfo. Establishes one link only.
 * Keep work disjoint from inputs. Name comparison supports 1024 scalars
 * per side and 128 attributes per relative distinguished name. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_issuer_check(TC_FFI_bytes certificate,
                                                        TC_FFI_bytes issuer_name, TC_FFI_bytes spki,
                                                        TC_FFI_limits limits, size_t* work);

/** Verify the signature over the original TBSCertificate with the issuer
 * certificate's key. OK establishes only that signature relationship.
 * Reserve one unit per input byte before parsing, then charge verification.
 * Keep the remaining budget disjoint from both DER spans. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_verify_signature(TC_FFI_bytes certificate,
                                                            TC_FFI_bytes issuer,
                                                            TC_FFI_limits limits, size_t* work);

/** Validate a DER certificate path and CRL evidence (RFC 5280 section 6).
 * Keep report and aligned scratch disjoint from each other and all inputs.
 * Only OK writes report. Inspect revocation_checked when accepting partial
 * evidence. Work includes anchor bytes, CRL indexing and path validation. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_x509_validate(TC_FFI_bytes encoded, const TC_FFI_trust* trust,
                                                    size_t work, const TC_FFI_workspace* workspace,
                                                    TC_FFI_validation_report* report);

enum {
  TC_FFI_CARD_PIV,
  TC_FFI_CARD_TWIC_LEGACY,
  TC_FFI_CARD_TWIC_NEXGEN,
  TC_FFI_CARD_PIVI,
  TC_FFI_CARD_CIV
};

/** EAC card verifiable certificates (BSI TR-03110 Part 3, Appendix C).
 * Layout capacities count size_t entries. Borrowed fields use offset/length
 * pairs relative to encoded, with SIZE_MAX/0 for absent fields. Keep input
 * stable and separate from the outputs throughout the call. */
enum { TC_FFI_EAC_CVC_KEY_ENTRIES = 23 };
enum { TC_FFI_EAC_CVC_ENTRIES = 45 };
enum { TC_FFI_EAC_CVC_EXTENSION_ENTRIES = 4 };
/** Tag 7F49. OID, modulus, exponent, prime, a, b, generator, order, point
 * and cofactor pairs followed by TC_EAC_algorithm, hash bits and has_domain. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_eac_cvc_public_key_read(TC_FFI_bytes encoded,
                                                              TC_FFI_limits limits, size_t* layout,
                                                              size_t capacity);
/** Tag 7F21. Signed data, issuer, holder, authorization OID, authorization,
 * extensions and signature pairs. Effective and expiration dates (Y,M,D),
 * role, terminal type and the key layout follow. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_eac_cvc_read(TC_FFI_bytes encoded, TC_FFI_limits limits,
                                                   size_t* layout, size_t capacity);
/** Pass tag 65 or an empty span. NULL layout with zero capacity queries the
 * count. Each extension contributes OID and field pairs. On error discard
 * layout scratch. Only OK writes count. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_eac_cvc_extensions(TC_FFI_bytes encoded, TC_FFI_limits limits,
                                                         size_t* layout, size_t capacity,
                                                         size_t* count);
/** Check the subject point and signature widths. Pass empty spans for absent
 * components. The subject's explicit prime takes precedence over an inherited
 * prime. Verify the signature and certification path separately. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_eac_cvc_check_encoding(
    uint32_t subject_algorithm, TC_FFI_bytes point, TC_FFI_bytes prime, TC_FFI_bytes signature,
    uint32_t issuer_algorithm, TC_FFI_bytes issuer_modulus, TC_FFI_bytes issuer_order,
    TC_FFI_bytes inherited_prime);

/** PIV biometric readers take the BC value or a standalone record.
 * Use disjoint size_t entries. Only OK writes results. Keep the original
 * bytes stable while using offset/length pairs. */
enum { TC_FFI_PIV_CBEFF_ENTRIES = 8 };
enum { TC_FFI_PIV_CBEFF_METADATA_ENTRIES = 26 };
enum { TC_FFI_PIV_FINGERPRINT_ENTRIES = 6 };
enum { TC_FFI_PIV_FACE_ENTRIES = 1 };
enum { TC_FFI_PIV_FACE_IMAGE_ENTRIES = 11 };

/** Signed content, record, signature and FASC-N as offset/length pairs. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_cbeff_read(TC_FFI_bytes encoded, size_t* layout,
                                                     size_t capacity);
/** Creator offset and length, owner, type, biometric type, data type,
 * quality plus two (0..102), encrypted flag, then created, valid from
 * and valid until as six UTC fields each, from year through second. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_cbeff_metadata_read(TC_FFI_bytes encoded, size_t* layout,
                                                              size_t capacity);
/** Return a TC_PIV_CBEFF_format, including FORMAT_UNKNOWN for an unrecognized tuple. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_cbeff_format_identify(uint32_t owner,
                                                                uint32_t format_type,
                                                                uint32_t biometric_type,
                                                                uint32_t data_type,
                                                                uint32_t* format);
/** Product owner and type, capture equipment, width, height and view count. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_fingerprint_read(TC_FFI_bytes encoded, size_t* layout,
                                                           size_t capacity);
/** Validate a complete PIV (twic=0) or TWIC (1) face record and return its image count. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_face_read(TC_FFI_bytes encoded, uint32_t twic,
                                                    size_t* layout, size_t capacity);
/** Recheck the record and read a zero-based image. Return the image offset and length,
 * feature count, width, height, device type, quality, image type, encoding, color
 * space and source type. Each call scans the record. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_face_image_read(TC_FFI_bytes encoded, uint32_t twic,
                                                          size_t index, size_t* layout,
                                                          size_t capacity);

/** Parse a complete tag-53 certificate object. Use TC_PIV_CERTIFICATE_SLOT,
 * TWIC or SM_SIGNER. Bound the encoded tag-70 value with max_certificate_bytes.
 * Layout contains offset/length pairs for the certificate value, complete
 * intermediate CVC and MSCUID value, then the original compression flag.
 * Offsets refer to container. Absent fields have SIZE_MAX and zero length.
 * Layout changes only on success. Read preserves compressed certificate bytes. */
enum { TC_FFI_PIV_CERTIFICATE_ENTRIES = 7 };
/** Locate the certificate and compression metadata in a PIV container, bounded by
 * max_certificate_bytes. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_certificate_read(TC_FFI_bytes container, uint32_t profile,
                                                           size_t max_certificate_bytes,
                                                           size_t* layout, size_t capacity);

/** Require one DER SEQUENCE. For GZIP only, certificate offset zero refers to
 * der and decoding consumes work. Other fields always borrow container.
 * Keep container, work, der and layout disjoint. Native decoding failures
 * after argument checks wipe der. Validate the X.509 certificate separately. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_certificate_decode(TC_FFI_bytes container,
                                                             uint32_t profile,
                                                             size_t max_certificate_bytes,
                                                             size_t* work, TC_FFI_workspace der,
                                                             size_t* layout, size_t capacity);

/** Supply OID contents without the DER tag and length. Select TC_PIV_OIDS_*.
 * On OK, role receives a TC_PIV_OID_* value, including UNKNOWN for an
 * unrecognized identifier. The output must be disjoint from the input.
 * A disabled classifier or TWIC namespace returns UNSUPPORTED. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_oid_identify(TC_FFI_bytes oid, uint32_t profile,
                                                       size_t* role);

/** Copy exactly the CIV content-signing policy OID contents. Short buffers
 * return LIMIT. On failure the destination remains unchanged. */
enum { TC_FFI_PIV_CIV_POLICY_BYTES = 12 };
/** Copy the CIV content-signing policy OID contents into TC_FFI_PIV_CIV_POLICY_BYTES bytes. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_civ_content_signing_policy(uint8_t* output,
                                                                     size_t capacity);

/** Supply disjoint size_t entries. Only OK writes the layout. Offsets are
 * relative to encoded. Absent fields use SIZE_MAX and length zero. */
enum { TC_FFI_PIV_CATALOG_ENTRIES = 12 };
enum { TC_FFI_PIV_PRINTED_ENTRIES = 17 };
enum { TC_FFI_PIV_DISCOVERY_ENTRIES = 5 };
enum { TC_FFI_PIV_STATUS_ENTRIES = 2 };
enum { TC_FFI_PIV_APPLICATION_ENTRIES = 12 };
enum { TC_FFI_PIV_IDENTIFIERS_ENTRIES = 8 };
enum { TC_FFI_PIV_CERTIFICATE_IDENTITY_ENTRIES = 17 };
/** Classify SW by command and application. Return TC_PIV_SW_* followed by
 * retries, or SIZE_MAX when the response carried no count. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_status_classify(uint16_t sw, uint32_t command,
                                                          uint32_t application, size_t* layout,
                                                          size_t capacity);
/** The synchronous transport returns OK and writes the complete response,
 * including SW1/SW2. Keep transmit and context live until clear. Serialize
 * all calls, including cleanup. Never reenter a link from its callback. */
typedef int32_t(TC_FFI_CALL* TC_FFI_piv_transmit)(void* context, const uint8_t* command,
                                                  size_t length, uint8_t* response, size_t capacity,
                                                  size_t* written);
/** Return bytes needed to hold a PIV link and its transport state. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_piv_link_size(void);
/** Align the start of PIV link storage to the returned number of bytes. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_piv_link_alignment(void);
/** Bind the transmit callback to a PIV link. Keep its context alive for all exchanges. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_link_init(const TC_FFI_workspace* job,
                                                    TC_FFI_piv_transmit transmit, void* context,
                                                    uint32_t format, uint32_t contactless,
                                                    uint32_t plain_cla, size_t exchanges,
                                                    size_t command_max, size_t response_max,
                                                    uint32_t ne);
/** Clear the PIV link state before releasing or reusing its storage. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_link_clear(const TC_FFI_workspace* job);
/** Nine values: interface, application, profile, secured, lost, VCI, PIN
 * verified, suite, last status word. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_link_info(const TC_FFI_workspace* job, size_t* row,
                                                    size_t count);
/** SELECT uses the same row as piv_application_read. GET DATA returns
 * the complete encoded object's byte count. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_select(const TC_FFI_workspace* job, uint32_t application,
                                                 uint32_t compatible, TC_FFI_workspace response,
                                                 size_t* row, size_t count);
/** Request the selected object by tag. On success use written as the response length. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_get_data(const TC_FFI_workspace* job, TC_FFI_bytes tag,
                                                   TC_FFI_workspace response, size_t* written);
/** Query with submit=0 and an empty PIN. Return verified, submitted, retries
 * known, retries. The caller supplies the retry floor for a single submission. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_reference(const TC_FFI_workspace* job, uint32_t reference,
                                                    uint32_t submit, TC_FFI_bytes pin,
                                                    uint32_t minimum_retries, size_t* row,
                                                    size_t count);

/** SELECT response data. AID, label, URL and algorithms are offset/length
 * pairs. Then command and response maxima, profile and secure messaging suite.
 * The last two AID bytes hold the version. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_application_read(TC_FFI_bytes encoded,
                                                           uint32_t application,
                                                           uint32_t allow_twic_subversion,
                                                           size_t* layout, size_t capacity);
/** Offset of the eight ASCII digits in the supplied container or contents. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_pairing_code_read(TC_FFI_bytes encoded, uint32_t wrapped,
                                                            size_t* offset, size_t capacity);
/** Parse the DER GeneralNames of a 9E or 9A certificate. Return four
 * offset/length pairs for FASC-N, its OID, card UUID URN and cardholder
 * UUID URN. SIZE_MAX marks absence. TWIC reader policy is explicit. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_card_identifiers_read(TC_FFI_bytes names,
                                                                uint32_t profile,
                                                                uint32_t twic_reader_policy,
                                                                TC_FFI_limits limits, size_t* work,
                                                                size_t* layout, size_t capacity);
/** Read card identifiers from certificate names using the selected TWIC reader policy. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_authentication_identifiers_read(
    TC_FFI_bytes names, TC_FFI_bytes card_guid, uint32_t twic_reader_policy, TC_FFI_limits limits,
    size_t* work, size_t* layout, size_t capacity);
/** Compare successfully parsed identifiers to authenticated CHUID fields.
 * Pass zero-length certificate fields for absent values. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_card_identifiers_match(
    TC_FFI_bytes certificate_fascn, TC_FFI_bytes uuid_urn, TC_FFI_bytes fascn, TC_FFI_bytes guid,
    uint32_t twic_reader_policy, size_t* work, uint32_t* matched);
/** Read slot identity and usage from DER. The identifier pairs precede the
 * cardAuth EKU pair, six UTC expiry fields and required key usage mask.
 * Verify the certificate signature and trust separately. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_certificate_identity_read(
    TC_FFI_bytes certificate, uint32_t profile, uint32_t key_reference, TC_FFI_bytes card_guid,
    TC_FFI_limits limits, size_t* work, size_t* layout, size_t capacity);
enum { TC_FFI_PIV_CCC_ENTRIES = 10 };
enum { TC_FFI_PIV_KEY_HISTORY_ENTRIES = 4 };
enum { TC_FFI_PIV_BIT_GROUP_ENTRIES = 5 };

/** Select TC_PIV_APPLICATION_* and TC_FFI_CARD_*. Count returns zero for
 * unavailable pairs. Lookup returns END for a missing index or tag.
 * Layout: tag length, three tag bytes, kind, contact and contactless rules,
 * requirement, key reference (zero if absent), flags, container, minimum capacity. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_piv_catalog_count(uint32_t application, uint32_t profile);
/** Return the object description at index in the selected application and profile. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_catalog_at(uint32_t application, uint32_t profile,
                                                     size_t index, size_t* layout, size_t capacity);
/** Find a catalog entry by object tag for the selected application and card profile. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_catalog_find(uint32_t application, uint32_t profile,
                                                       TC_FFI_bytes tag, size_t* layout,
                                                       size_t capacity);
/** Select PIV (twic=0) or TWIC (twic=1). Discovery returns the AID offset
 * and length, policy, preference and preferred reference (SIZE_MAX when
 * the reference operation is disabled). Authenticate policy before use. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_discovery_read(TC_FFI_bytes encoded, uint32_t twic,
                                                         size_t* layout, size_t capacity);
/** Pass the 53 container (wrapped=1) or contents (0). Use decrypted TWIC data.
 * Offset/length pairs for name, affiliation, expiration text, serial, issuer
 * and two organization lines precede the expiration year, month and day. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_printed_read(TC_FFI_bytes encoded, uint32_t wrapped,
                                                       uint32_t twic, size_t* layout,
                                                       size_t capacity);
/** Compare numeric YYYYMMDD to eight authenticated CHUID date bytes and
 * check the six UTC fields in at. On OK, valid receives 1 for a matching
 * date through its last second, 0 for a mismatch or expiry. Keep valid
 * disjoint from the inputs. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_printed_expiration_check(uint32_t expiration,
                                                                   TC_FFI_bytes chuid_expiration,
                                                                   const uint32_t* at,
                                                                   size_t field_count,
                                                                   int32_t* valid);
/** For CCC and key history, wrapped selects the 53 container (1) or its contents (0).
 * CCC: identifier, URL and access rules as offset/length pairs, then container
 * version, grammar version, PKCS #15 indicator (SIZE_MAX if absent), data model. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_ccc_read(TC_FFI_bytes encoded, uint32_t wrapped,
                                                   size_t* layout, size_t capacity);
/** On-card and off-card counts followed by URL offset and length. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_key_history_read(TC_FFI_bytes encoded, uint32_t wrapped,
                                                           size_t* layout, size_t capacity);
/** Finger count followed by two template offset/length pairs. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_bit_group_read(TC_FFI_bytes encoded, size_t* layout,
                                                         size_t capacity);

enum { TC_FFI_CARD_KEY_PIV_AUTHENTICATION = 0x9a, TC_FFI_CARD_KEY_CARD_AUTHENTICATION = 0x9e };

/** 9A requires a 16-byte CHUID GUID and empty trust purpose. Set
 * twic_reader_policy only for 9A under PIV. 9E uses the selected profile's
 * card authentication EKU rules. Omit card_guid for 9E. */
typedef struct {
  TC_FFI_bytes card_guid, ocsp;
  size_t max_responses, max_certificates;
  uint32_t profile, key_reference, twic_reader_policy;
} TC_FFI_card_certificate_request;

/** Validate one DER card certificate. OCSP covers the leaf only. For a DER
 * response set max_responses > 0 and a delegate candidate limit.
 * Otherwise leave both limits zero. The native policy uses a CRL when OCSP
 * is unusable. Supply eight disjoint size_t entries for offset/length pairs
 * into encoded (FASC-N, its OID value, UUID URN, cardholder UUID URN).
 * Absence is SIZE_MAX/0. Keep identifiers, report and workspace disjoint
 * from each other and inputs. Only OK writes identifiers and report. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_card_certificate_validate(
    TC_FFI_bytes encoded, const TC_FFI_card_certificate_request* request, size_t* identifiers,
    size_t entries, const TC_FFI_trust* trust, size_t work, const TC_FFI_workspace* workspace,
    TC_FFI_validation_report* report);

/** Offline GET DATA results use container/status pairs and one data span per
 * pair. Omitted catalog entries are SKIPPED. Keep input, layout, trust,
 * validation workspace and inventory scratch disjoint. */
enum {
  TC_FFI_PIV_INVENTORY_MAX = 36,
  TC_FFI_PIV_REQUIREMENTS_MAX = 96,
  TC_FFI_PIV_CHECK_FIELDS = 7,
  TC_FFI_PIV_TARGETS_MAX = 36
};
/** Return the storage required for inventory state in bytes, excluding caller-supplied object
 * data. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_piv_inventory_size(void);
/** Align the start of PIV inventory storage to the returned number of bytes. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_piv_inventory_alignment(void);
/** A complete report describes the checks. Only the acceptance bit is the
 * decision for the caller's kind/key/container requirements. Zero requirements
 * always return false. Layout: accepted, remaining work, check count, one
 * first matching index (SIZE_MAX for none) per requirement, then checks as
 * kind, key reference, container, outcome, reason, status and card status. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_card_check(
    uint32_t application, uint32_t profile, uint32_t contactless, uint32_t piv_legacy,
    const uint16_t* responses, const TC_FFI_bytes* data, size_t count, const uint16_t* requirements,
    size_t required, const TC_FFI_trust* trust, size_t work, const TC_FFI_workspace* validation,
    TC_FFI_workspace scratch, size_t* layout, size_t capacity);
/** Collect unique CRL targets before checking trust. Layout: count, remaining
 * work, then offset/length pairs for serial and issuer in output per target.
 * Provide at least one entry for count and one for remaining work. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_card_crl_targets(
    uint32_t application, uint32_t profile, uint32_t include_retired, const uint16_t* responses,
    const TC_FFI_bytes* data, size_t count, TC_FFI_limits limits, size_t work,
    TC_FFI_workspace scratch, TC_FFI_workspace output, size_t* layout, size_t capacity);

/** Select the signed CHUID schema for the application. piv_legacy selects
 * SP 800-73-4 on PIV. TWIC selects its schema by application. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_card_chuid_profile(uint32_t application, uint32_t profile,
                                                             uint32_t piv_legacy,
                                                             uint32_t* selected);

/** Validate a DER 9E certificate and a signed CHUID container under one trust
 * policy. Optional checks consume the accepted CHUID internally. biometric
 * holds a BC value, security the complete Security Object. With security:
 * zero objects authenticates only the signed map, single_digest checks one
 * mapped container, otherwise the entire inventory must match. Supply each
 * object's bytes in hash order, excluding its outer tag and length.
 * unsigned_chuid also validates the TWIC CHUID in container 3002 and requires
 * the complete inventory. report names the card anchor and records revocation
 * coverage across every selected check. No output changes on failure.
 * The same lifetime and separation rules as x509_validate apply. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_credential_validate(
    TC_FFI_bytes card, uint32_t profile, TC_FFI_bytes chuid, uint32_t schema,
    uint32_t twic_reader_policy, TC_FFI_bytes biometric, uint32_t format, uint32_t signature_kind,
    uint32_t require_current, TC_FFI_bytes security, const uint16_t* containers,
    const TC_FFI_bytes* objects, size_t count, uint32_t single_digest, uint32_t unsigned_chuid,
    const TC_FFI_trust* trust, size_t work, const TC_FFI_workspace* workspace,
    TC_FFI_validation_report* report);

/** Validate a DER content signer under the card profile, including path and
 * revocation policy. The workspace and report follow TC_FFI_x509_validate.
 * Leave purpose empty to use the content-signing policy of the profile. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_content_signer_validate(
    TC_FFI_bytes signer, uint32_t profile, const TC_FFI_trust* trust, size_t work,
    const TC_FFI_workspace* workspace, TC_FFI_validation_report* report);

/** Read a complete PIV card verifiable certificate (7F21). All three CVC
 * calls take capacity in size_t entries. Only OK writes the 22 entries.
 * Ten offset/length pairs address the original card bytes: signed data,
 * issuer, subject, curve OID, public key, signature algorithm OID, encoded
 * parameters, signature, ECDSA r and s. Absence is SIZE_MAX/0. Key bits
 * and role follow. Keep layout, work and scratch disjoint from each other
 * and every input. Reading alone establishes the encoding. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_cvc_read(TC_FFI_bytes card, size_t* layout,
                                                   size_t capacity);

/** Verify the chain under a previously validated DER content signer. Pass an
 * empty intermediate for a direct signature, and a 16-byte expected_uuid
 * for card binding or an empty span to omit the comparison. Select
 * TC_FFI_P256 or TC_FFI_P384. Charge the signer length before parsing it,
 * then the native chain verification cost. Work records the remaining budget. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_cvc_chain_verify(
    TC_FFI_bytes card, TC_FFI_bytes intermediate, TC_FFI_bytes expected_uuid, TC_FFI_bytes signer,
    uint32_t curve, TC_FFI_limits limits, size_t* work, size_t* layout, size_t capacity);

/** Validate the signer under the card profile, then verify the CVC chain.
 * Use the same inputs as chain_verify and scratch as TC_FFI_x509_validate.
 * Require revocation evidence for an affirmative revocation check. With
 * WHEN_AVAILABLE, inspect TC_FFI_piv_content_signer_validate separately
 * for evidence coverage. Secure messaging also requires key confirmation. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_cvc_validate(
    TC_FFI_bytes card, TC_FFI_bytes intermediate, TC_FFI_bytes expected_uuid, TC_FFI_bytes signer,
    uint32_t curve, uint32_t profile, const TC_FFI_trust* trust, size_t* work,
    const TC_FFI_workspace* workspace, size_t* layout, size_t capacity);

/** Validate a CMS ContentInfo (RFC 5652 sections 5.1 to 5.6). Supply the
 * expected content type OID value and optional required signer certificate.
 * Detached spans are hashed in order. For attached content pass zero spans.
 * trust->compatibility selects CRL order and CMS encoding. The OID and
 * other-attribute policies follow TC_FFI_cms_signed_attributes_read.
 * Same scratch and evidence rules as X.509 validation.
 * On success anchor_index is SIZE_MAX. */
typedef struct {
  TC_FFI_bytes expected_type, signer;
  const TC_FFI_bytes* detached;
  size_t detached_count, signer_index;
  uint32_t attribute_oids, other_attributes;
} TC_FFI_cms_request;
/** Evaluate the signed message against the supplied trust configuration and requested checks.
 * Inspect the report for the outcome. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_cms_validate(TC_FFI_bytes encoded,
                                                   const TC_FFI_cms_request* request,
                                                   const TC_FFI_trust* trust, size_t work,
                                                   const TC_FFI_workspace* workspace,
                                                   TC_FFI_validation_report* report);

enum { TC_FFI_CMS_INPUT_RAW = 0, TC_FFI_CMS_INPUT_OCTETS = 1, TC_FFI_CMS_INPUT_DIGEST = 2 };
/** Verify one encoded SignerInfo with the supplied DER SubjectPublicKeyInfo.
 * Pass raw bytes, a complete OCTET STRING or a precomputed digest. The caller
 * checks the signer identity, digest listing, key trust and revocation. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_cms_signer_verify(TC_FFI_bytes encoded,
                                                        TC_FFI_bytes content_type,
                                                        TC_FFI_bytes spki, TC_FFI_bytes input,
                                                        uint32_t kind, uint32_t compatibility,
                                                        uint32_t oids, uint32_t other,
                                                        TC_FFI_limits limits, size_t* work);

/** Build a signer path without checking revocation. An empty digest selects
 * ContentInfo. A nonempty digest selects SignerInfo and optional embedded
 * certificates, with no detached parts and signer_index zero. On success,
 * path borrows the certificate encodings from the inputs, signer last.
 * Unused entries are empty. The report identifies the separate trust anchor. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_cms_path_build(TC_FFI_bytes encoded,
                                                     const TC_FFI_cms_request* request,
                                                     TC_FFI_bytes digest, TC_FFI_bytes certificates,
                                                     const TC_FFI_trust* trust, size_t work,
                                                     const TC_FFI_workspace* workspace,
                                                     TC_FFI_validation_report* report,
                                                     TC_FFI_bytes* path, size_t capacity);

/** Return the host ABI major version. Compare with TC_FFI_ABI_VERSION before passing records. */
TC_FFI_API uint32_t TC_FFI_CALL TC_FFI_abi_version(void);

enum {
  TC_FFI_LAYOUT_BYTES = 1,
  TC_FFI_LAYOUT_SCP11_AUTH_COMMAND_REQUEST = 2,
  TC_FFI_LAYOUT_SCP11_CONFIGURATION = 3,
  TC_FFI_LAYOUT_SCP11_HOST_REQUEST = 4,
  TC_FFI_LAYOUT_SCP11_CARD_REQUEST = 5,
  TC_FFI_LAYOUT_SCP11_POLICY = 6,
  TC_FFI_LAYOUT_SCP03_CONFIGURATION = 7,
  TC_FFI_LAYOUT_SCP03_CHALLENGES = 8,
  TC_FFI_LAYOUT_SCP_TDEA_CONFIGURATION = 9,
  TC_FFI_LAYOUT_SCP_TDEA_CHALLENGES = 10,
  TC_FFI_LAYOUT_SCP_TDEA_COMMAND = 11,
  TC_FFI_LAYOUT_WORKSPACE = 12,
  TC_FFI_LAYOUT_LIMITS = 13,
  TC_FFI_LAYOUT_TRUST = 14,
  TC_FFI_LAYOUT_VALIDATION_REPORT = 15,
  TC_FFI_LAYOUT_CARD_CERTIFICATE_REQUEST = 16,
  TC_FFI_LAYOUT_CMS_REQUEST = 17,
  TC_FFI_LAYOUT_ENTROPY = 18
};

/** Before passing a record, compare its size, alignment and all field offsets
 * in C declaration order. count is the number of size_t entries in offsets.
 * Returns 1 on an exact match, 0 for unknown records and mismatches. */
TC_FFI_API uint32_t TC_FFI_CALL TC_FFI_layout_matches(uint32_t record, size_t size,
                                                      size_t alignment, const size_t* offsets,
                                                      size_t count);

enum {
  TC_FFI_AES_ECB = 1,
  TC_FFI_AES_CBC,
  TC_FFI_AES_CTR,
  TC_FFI_AES_OFB,
  TC_FFI_AES_DYNAMIC_BLOCK,
  TC_FFI_AES_DYNAMIC_CBC,
  TC_FFI_DES_ECB,
  TC_FFI_DES_CBC,
  TC_FFI_DES_CBC_INVERSE,
  TC_FFI_DES_CTR,
  TC_FFI_DES_OFB,
  TC_FFI_DES_CFB1,
  TC_FFI_DES_CFB8,
  TC_FFI_DES_CFB64,
};
enum { TC_FFI_ENCRYPT = 1, TC_FFI_DECRYPT = 2 };

/** Unauthenticated block modes. Query bytes by direction and key length.
 * Zero means unavailable. Keep opaque workspace bytes private and disjoint
 * from the descriptor and every input and output. Clear after use.
 * Init preserves prior state on UNSUPPORTED, ARGUMENT and LIMIT. Once key
 * setup starts it discards the old key and IV, including on native failure.
 * ECB and DYNAMIC_BLOCK process one block. Other modes require set_iv after
 * init. CBC uses whole blocks without padding. update transforms all bytes.
 * update_bits is for DES_CFB1, most significant bit first. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_cipher_workspace_size(uint32_t mode, uint32_t direction,
                                                           size_t key_length);
/** Start a cipher in the requested mode and direction. Supply an IV separately for modes that
 * require one. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_cipher_init(uint32_t mode, uint32_t direction,
                                                  const uint8_t* key, size_t key_length,
                                                  const TC_FFI_workspace* workspace);
/** Set the mode's initialization vector before processing the next message. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_cipher_set_iv(const TC_FFI_workspace* workspace,
                                                    const uint8_t* iv, size_t iv_length);
/** Transform length bytes in place, continuing from the current cipher state. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_cipher_update(const TC_FFI_workspace* workspace,
                                                    uint8_t* data, size_t length);
/** Transform bit_length bits in place. Specify buffer capacity in bytes. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_cipher_update_bits(const TC_FFI_workspace* workspace,
                                                         uint8_t* data, size_t capacity,
                                                         size_t bit_length);
/** Clear the cipher state before releasing or reusing its storage. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_cipher_clear(const TC_FFI_workspace* workspace);

enum { TC_FFI_CHACHA20 = 1, TC_FFI_SALSA20 = 2 };

/** Streaming GCM encryption (SP 800-38D sections 7.1 and 8). Use a unique
 * nonce for every message under a key. The size query takes key bytes and
 * returns zero for unsupported widths. Keep this byte-aligned workspace
 * exclusive, disjoint from all arguments and unchanged between calls.
 * Initialization borrows key and nonce, fixing a 12..16-byte tag or an
 * explicit 4 or 8-byte AEAD_SHORT tag under the Appendix C packet bounds.
 * Supply all AAD before the first in-place update, even an empty update.
 * Finish writes the chosen tag and wipes the workspace. Short workspace or
 * tag capacity returns LIMIT. Overlap, late AAD and packet size violations
 * return ARGUMENT without advancing the stream. A backend error consumes
 * the stream. Clear on every exit, including abandoned messages. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_gcm_workspace_size(size_t key_length);
/** Begin streaming GCM encryption with a fresh nonce for this key and a policy-approved tag
 * length. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_gcm_init(uint32_t policy, TC_FFI_bytes key,
                                               TC_FFI_bytes nonce, size_t tag_length,
                                               const TC_FFI_workspace* workspace);
/** Add associated data before the first plaintext update. These bytes are authenticated but
 * remain visible. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_gcm_aad_update(const TC_FFI_workspace* workspace,
                                                     const uint8_t* aad, size_t length);
/** Encrypt plaintext in place and include the resulting ciphertext in the running tag. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_gcm_update(const TC_FFI_workspace* workspace, uint8_t* data,
                                                 size_t length);
/** Finish the message and write the authentication tag of the length selected at
 * initialization. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_gcm_finish(const TC_FFI_workspace* workspace, uint8_t* tag,
                                                 size_t capacity);
/** Clear the GCM state before releasing or reusing its storage. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_gcm_clear(const TC_FFI_workspace* workspace);

/** Unauthenticated stream ciphers. Use a unique nonce under each 32-byte key.
 * ChaCha20 takes a 12-byte nonce and a 32-bit initial block counter (RFC 8439).
 * Salsa20/20 takes an 8-byte nonce and a 64-bit initial block counter.
 * Query byte-aligned storage in bytes. Zero means unavailable. Keep storage
 * exclusive, unchanged between calls and disjoint from all inputs and outputs.
 * Init borrows both inputs for the call. A short workspace returns LIMIT.
 * Invalid key, nonce or counter widths return ARGUMENT and clear valid storage.
 * Overlap with the workspace returns ARGUMENT before writing to storage.
 * Use cipher_update for in-place XOR. A counter overrun returns LIMIT without
 * changing data or stream position. IV and bit updates return ARGUMENT.
 * Clear the entire workspace with cipher_clear on every exit. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_stream_cipher_workspace_size(uint32_t algorithm);
/** Set the stream key, nonce and initial counter. Never reuse the same keystream for another
 * message. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_stream_cipher_init(uint32_t algorithm, TC_FFI_bytes key,
                                                         TC_FFI_bytes nonce, uint64_t counter,
                                                         const TC_FFI_workspace* workspace);

/** Output bytes for an enabled hash, or zero for an unavailable identifier. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_digest_size(uint32_t algorithm);

/** Write the full digest. NULL input is valid with length zero. The output
 * may overlap the input and changes only on OK. A short output returns LIMIT. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_digest(uint32_t algorithm, const uint8_t* input,
                                             size_t length, uint8_t* digest, size_t capacity);

/** Streaming selection is independent of one-shot digest selection. Both
 * queries return bytes, or zero when the stream algorithm is unavailable. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_hash_size(uint32_t algorithm);
/** Return the workspace size in bytes for the selected hash operation. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_hash_workspace_size(uint32_t algorithm);

/** Supply private writable bytes with any alignment. Keep their contents
 * opaque and capacity stable between calls. Serialize access. The descriptor,
 * storage and each input or output span must be disjoint. Init starts a new
 * message and replaces any prior state. Update accepts NULL for zero length.
 * Preflight failures preserve the stream. A short digest returns LIMIT and
 * permits retry. Successful final and explicit clear wipe the entire capacity.
 * Clear can be repeated. Update and final require an active stream. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_hash_init(uint32_t algorithm,
                                                const TC_FFI_workspace* workspace);
/** Append length input bytes to the running digest, preserving the order of earlier updates. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_hash_update(const TC_FFI_workspace* workspace,
                                                  const uint8_t* input, size_t length);
/** Finish the hash and write the digest into capacity bytes of caller storage. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_hash_final(const TC_FFI_workspace* workspace, uint8_t* digest,
                                                 size_t capacity);
/** Clear the hash state before releasing or reusing its storage. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_hash_clear(const TC_FFI_workspace* workspace);

/** BLAKE2b accepts 1..64 digest bytes and 0..64 key bytes. BLAKE2s
 * accepts 1..32 digest bytes and 0..32 key bytes. An empty key selects
 * unkeyed hashing. Keep key storage separate from the descriptor and
 * workspace. The workspace query returns zero for unavailable algorithms.
 * Continue with hash_update, hash_final and hash_clear. A larger output
 * buffer receives exactly digest_length bytes. A short one permits retry. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_blake2_workspace_size(uint32_t algorithm);
/** Select the BLAKE2 variant, digest length and optional key. The digest length affects the
 * initial state. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_blake2_init(uint32_t algorithm, size_t digest_length,
                                                  const uint8_t* key, size_t key_length,
                                                  const TC_FFI_workspace* workspace);

/** Full-tag HMAC and CMAC generation. Both queries return bytes or zero
 * when streaming is disabled. The hash workspace ownership and cleanup
 * rules apply. Keep the key separate from both descriptor and storage.
 * Init wipes prior state before key setup. Final returns LIMIT for a short
 * output and preserves the message for retry. Clear abandons the message. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_mac_stream_size(uint32_t algorithm);
/** Return the workspace size in bytes for the selected streaming MAC. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_mac_stream_workspace_size(uint32_t algorithm);
/** Begin a keyed MAC calculation. Use the matching update and final operations for the
 * selected algorithm. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_mac_stream_init(uint32_t algorithm, const uint8_t* key,
                                                      size_t key_length,
                                                      const TC_FFI_workspace* workspace);
/** Optional CMAC chaining block, 16 bytes for AES or 8 for DES. Set before
 * the first nonempty update. Rejection leaves the stream unchanged.
 * Returns UNSUPPORTED for HMAC and dynamic AES-CMAC, ARGUMENT for a wrong
 * length and ERROR after message data has been absorbed. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_mac_stream_set_iv(const TC_FFI_workspace* workspace,
                                                        const uint8_t* iv, size_t length);
/** Append the next message fragment to the current MAC calculation. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_mac_stream_update(const TC_FFI_workspace* workspace,
                                                        const uint8_t* input, size_t length);
/** Complete the MAC and write its tag into the caller's output buffer. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_mac_stream_final(const TC_FFI_workspace* workspace,
                                                       uint8_t* tag, size_t capacity);
/** Clear the MAC stream state before releasing or reusing its storage. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_mac_stream_clear(const TC_FFI_workspace* workspace);

enum { TC_FFI_MAC_GENERATE = 1, TC_FFI_MAC_VERIFY = 2, TC_FFI_MAC_STREAM = 3 };
enum {
  TC_FFI_ISO9797_ALG1 = 1,
  TC_FFI_ISO9797_ALG3 = 3,
  TC_FFI_ISO9797_ALG3_3KEY_EXTENSION = 0x103
};
enum { TC_FFI_ISO9797_PAD_NONE = 0, TC_FFI_ISO9797_PAD1 = 1, TC_FFI_ISO9797_PAD2 = 2 };

/** KMAC256 binds the exact output length in bytes and the customization string
 * to the computation. Select MAC_SHORT explicitly for lengths from four
 * bytes up to the configured minimum minus one. Inputs may be empty. Keep
 * output disjoint from inputs. Verification returns INVALID on mismatch. */
TC_FFI_API uint32_t TC_FFI_CALL TC_FFI_kmac256_available(uint32_t operation);
/** Minimum tag length in bytes for any enabled KMAC256 operation, or zero
 * for an unsupported policy or disabled algorithm. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_kmac256_minimum_size(uint32_t policy);
/** Compute a tag of tag_length bytes using the specified customization string and tag policy. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_kmac256_generate(uint32_t policy, const uint8_t* key,
                                                       size_t key_length, const uint8_t* message,
                                                       size_t message_length, const uint8_t* custom,
                                                       size_t custom_length, uint8_t* tag,
                                                       size_t tag_length);
/** Check a KMAC256 tag with the same customization string and output length used for
 * generation. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_kmac256_verify(uint32_t policy, const uint8_t* key,
                                                     size_t key_length, const uint8_t* message,
                                                     size_t message_length, const uint8_t* custom,
                                                     size_t custom_length, const uint8_t* tag,
                                                     size_t tag_length);
/** Use mac_stream_update and mac_stream_clear with this workspace. Pass
 * the exact requested tag length to kmac256_final. An invalid policy or
 * length preserves the message for retry. Workspace size is zero if disabled. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_kmac256_workspace_size(void);
/** Start a KMAC256 calculation for one key and customization string. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_kmac256_init(const uint8_t* key, size_t key_length,
                                                   const uint8_t* custom, size_t custom_length,
                                                   const TC_FFI_workspace* workspace);
/** Bind the requested output length to the computation and write the tag under the selected
 * policy. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_kmac256_final(const TC_FFI_workspace* workspace,
                                                    uint32_t policy, uint8_t* tag,
                                                    size_t tag_length);

/** ISO 9797-1 legacy TDEA profiles. Query exact operation, algorithm,
 * padding and key bytes. ALG1 accepts 16 or 24 bytes, ALG3 accepts 16,
 * and the three-key extension accepts 24. Full tags use eight bytes.
 * MAC_SHORT selects four through seven leading bytes. Keep generation
 * output disjoint from inputs. Verification returns INVALID on mismatch. */
TC_FFI_API uint32_t TC_FFI_CALL TC_FFI_iso9797_available(uint32_t operation, uint32_t algorithm,
                                                         uint32_t padding, size_t key_length);
/** Apply the selected ISO 9797 algorithm and padding rule and write the requested tag length. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_iso9797_generate(uint32_t algorithm, uint32_t padding,
                                                       uint32_t policy, const uint8_t* key,
                                                       size_t key_length, const uint8_t* message,
                                                       size_t message_length, uint8_t* tag,
                                                       size_t tag_length);
/** Check the supplied tag using the sender's ISO 9797 algorithm and padding rule. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_iso9797_verify(uint32_t algorithm, uint32_t padding,
                                                     uint32_t policy, const uint8_t* key,
                                                     size_t key_length, const uint8_t* message,
                                                     size_t message_length, const uint8_t* tag,
                                                     size_t tag_length);
/** Use mac_stream_update, mac_stream_final and mac_stream_clear. Final
 * requires space for eight bytes. With PAD_NONE an empty or unaligned
 * message consumes the stream and returns ERROR. Size is zero if disabled. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_iso9797_workspace_size(void);
/** Initialize an incremental ISO 9797 MAC with the chosen key and padding convention. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_iso9797_init(uint32_t algorithm, uint32_t padding,
                                                   const uint8_t* key, size_t key_length,
                                                   const TC_FFI_workspace* workspace);

/** Point size and scratch queries cover any enabled operation below. Probe
 * each curve and operation with ec_point_work. Zero means unavailable. */
enum {
  TC_FFI_EC_POINT_ADD = 1,
  TC_FFI_EC_POINT_MULTIPLY = 2,
  TC_FFI_EC_PUBLIC_KEY = 3,
  TC_FFI_EC_VALIDATE = 4,
  TC_FFI_EC_ECDH = 5
};
/** Return the encoded point size in bytes for the selected curve. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_ec_point_size(uint32_t curve);
/** Return the workspace size in bytes for the selected curve. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_ec_point_workspace_size(uint32_t curve);
/** Align the start of EC point workspace to the returned number of bytes. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_ec_point_workspace_alignment(uint32_t curve);
/** Query the work charge for a point operation before starting a bounded calculation. */
TC_FFI_API uint32_t TC_FFI_CALL TC_FFI_ec_point_work(uint32_t curve, uint32_t operation);

/** Use fixed-width big-endian scalars and SEC 1 uncompressed points (04 || X || Y).
 * ADD sums two points. MULTIPLY takes a scalar followed by its base point.
 * PUBLIC_KEY derives a point from a scalar. VALIDATE checks a point and takes
 * empty output. Pass an empty second input to both unary operations.
 * ECDH takes a scalar and peer point and writes only the shared X coordinate,
 * (point_size - 1) / 2 bytes. Apply the protocol KDF before using it as a key.
 *
 * Inputs may overlap each other. Keep output, aligned scratch and remaining
 * work disjoint from each other, the workspace descriptor and both inputs.
 * Only OK writes output. LIMIT means insufficient capacity or work. Invalid
 * widths consume no work. VALIDATE charges for a bad prefix. Arithmetic on
 * an invalid scalar or point consumes the operation cost and clears scratch. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_ec_point(uint32_t curve, uint32_t operation,
                                               TC_FFI_bytes first, TC_FFI_bytes second,
                                               TC_FFI_workspace output,
                                               const TC_FFI_workspace* workspace,
                                               uint32_t* remaining);

/** Caller-owned scratch requirements, or zero when verification is unavailable. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_ecdsa_workspace_size(uint32_t curve);
/** Align the start of ECDSA workspace to the returned number of bytes. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_ecdsa_workspace_alignment(uint32_t curve);

/** Verify a precomputed digest with a SEC 1 uncompressed key and fixed-width
 * r || s signature. Scratch must be aligned and disjoint from the inputs
 * and the descriptor. The call borrows all storage until return and clears
 * scratch after arithmetic. INVALID covers malformed keys and signatures
 * and failed verification. LIMIT covers a short workspace. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_ecdsa_verify(uint32_t curve, const uint8_t* public_key,
                                                   size_t public_key_length, const uint8_t* digest,
                                                   size_t digest_length, const uint8_t* signature,
                                                   size_t signature_length,
                                                   const TC_FFI_workspace* workspace);

/** RSA public operations and signature verification (RFC 8017 sections 5, 8 and 9). */
enum { TC_FFI_RSA_V15 = 1, TC_FFI_RSA_PSS = 2 };

/** Width is in bits. The exponent is an unsigned big-endian magnitude.
 * Each predicate writes 0 or 1 only on OK. Exponent range alone checks
 * the oddness and bounds from FIPS 186-5 A.1.1. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_rsa_modulus_supported(size_t bits, uint32_t* supported);
/** Check the public exponent range. A successful call reports the decision through accepted. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_rsa_exponent_in_fips_range(TC_FFI_bytes exponent,
                                                                 uint32_t* accepted);

/** Raw RSA public operation on a fixed-width representative below the modulus.
 * The caller supplies the protocol encoding. For signatures use verify_digest.
 * Scratch and output must be disjoint from each other, all inputs and the
 * workspace descriptor. Sizes are in bytes. Zero means unavailable. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_rsa_public_workspace_size(size_t modulus_length);
/** Align the start of RSA public workspace to the returned number of bytes. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_rsa_public_workspace_alignment(size_t modulus_length);
/** Apply the RSA public operation to one integer. The caller handles scheme encoding and
 * verification. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_rsa_raw_public(TC_FFI_bytes modulus, TC_FFI_bytes exponent,
                                                     TC_FFI_bytes input, uint8_t* output,
                                                     size_t capacity,
                                                     const TC_FFI_workspace* workspace);

/** Encode one precomputed digest into exactly modulus_length bytes. V15
 * requires mgf_hash zero and empty salt. For PSS supply the MGF1 hash and
 * fresh random salt of the protocol's required length. Keep output disjoint
 * from the digest and salt. A PSS hash failure wipes the output. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_rsa_encode_digest(uint32_t scheme, uint32_t hash,
                                                        uint32_t mgf_hash, TC_FFI_bytes digest,
                                                        TC_FFI_bytes salt, uint8_t* encoded,
                                                        size_t modulus_length);

/** Size and alignment in bytes for this scheme and modulus length in bytes.
 * Zero means unavailable. The enabled hashes can vary by scheme and width. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_rsa_workspace_size(uint32_t scheme, size_t modulus_length);
/** Align the start of RSA workspace to the returned number of bytes. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_rsa_workspace_alignment(uint32_t scheme,
                                                             size_t modulus_length);

/** Verify a SHA digest. Pass zero for mgf_hash and salt_length with V15.
 * PSS requires the MGF1 hash and the expected salt length in bytes.
 * Modulus and exponent are minimal unsigned big-endian bytes. The signature
 * has the modulus length. Keep all inputs stable and scratch disjoint from
 * inputs and its descriptor. Used scratch is wiped after arithmetic.
 * INVALID covers malformed keys, invalid PSS salt lengths and bad signatures.
 * ARGUMENT covers a wrong digest length. LIMIT means short scratch. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_rsa_verify_digest(
    uint32_t scheme, uint32_t hash, uint32_t mgf_hash, size_t salt_length, const uint8_t* modulus,
    size_t modulus_length, const uint8_t* exponent, size_t exponent_length, const uint8_t* digest,
    size_t digest_length, const uint8_t* signature, size_t signature_length,
    const TC_FFI_workspace* workspace);

/** Repeated verification with one public key. Sizes are in bytes. Zero means
 * unavailable. The aligned storage owns the copied key, cache and scratch.
 * Keep storage at one address, unchanged between calls and disjoint from all
 * arguments. Serialize calls on the same storage, including clear. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_rsa_prepared_size(size_t modulus_length);
/** Align the start of prepared RSA key to the returned number of bytes. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_rsa_prepared_alignment(size_t modulus_length);
/** Prepare the modulus and exponent for repeated signature checks. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_rsa_prepare_public_key(const TC_FFI_workspace* storage,
                                                             TC_FFI_bytes modulus,
                                                             TC_FFI_bytes exponent);
/** Arithmetic cost excluding padding and digest checks. Each verifier sets
 * its own full budget. A rejected signature leaves the prepared key usable. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_rsa_prepared_public_work(const TC_FFI_workspace* storage,
                                                               uint32_t* work);
/** Verify a digest with a prepared public key. For PSS supply the mask hash and salt length. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_rsa_verify_prepared(const TC_FFI_workspace* storage,
                                                          uint32_t scheme, uint32_t hash,
                                                          uint32_t mgf_hash, size_t salt_length,
                                                          TC_FFI_bytes digest,
                                                          TC_FFI_bytes signature);
/** Wipe the entire caller-supplied capacity. Safe to repeat. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_rsa_prepared_clear(const TC_FFI_workspace* storage);

enum { TC_FFI_SCP03_S8 = 8, TC_FFI_SCP03_S16 = 16 };

/** Check the implementation byte before starting a session. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_implementation_check(uint8_t implementation);
/** Size and alignment for an SCP03 session, or zero for an unavailable AES width. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_scp03_session_size(size_t key_length);
/** Align the start of SCP03 session storage to the returned number of bytes. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_scp03_session_alignment(size_t key_length);

/** The implementation selects the S8 or S16 width. The two keys must
 * have equal lengths. The begin call borrows the key spans. */
typedef struct {
  uint8_t implementation;
  TC_FFI_bytes static_encryption;
  TC_FFI_bytes static_mac;
} TC_FFI_scp03_configuration;

typedef struct {
  TC_FFI_bytes host;
  TC_FFI_bytes card;
} TC_FFI_scp03_challenges;

/** Standalone SCP03 operations. Allocate keys_size bytes, derive once and
 * clear on every exit. HOST selects commands, CARD selects responses.
 * Supply an 8- or 16-byte output to select the challenge width. Pass the
 * four command header bytes separately from data. Decrypt in place only
 * after authenticating the ciphertext. Keep outputs disjoint from inputs. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_scp03_keys_size(void);
/** Clear the SCP03 keys state before releasing or reusing its storage. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_keys_clear(const TC_FFI_workspace* storage);
/** Derive session keys from the selected static keys and the two challenges for one exchange. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_derive_keys(const TC_FFI_workspace* storage,
                                                        const TC_FFI_scp03_configuration* config,
                                                        const TC_FFI_scp03_challenges* challenges);
/** Derive the card challenge from the encryption key, sequence counter and application
 * identifier. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_derive_card_challenge(TC_FFI_bytes encryption,
                                                                  TC_FFI_bytes counter,
                                                                  TC_FFI_bytes aid,
                                                                  TC_FFI_workspace output);
/** Compute the selected sender's authentication cryptogram with the derived session keys. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_cryptogram(const TC_FFI_workspace* storage,
                                                       uint32_t sender, TC_FFI_workspace output);
/** Check the sender's proof against this exchange before accepting the peer. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_verify_cryptogram(const TC_FFI_workspace* storage,
                                                              uint32_t sender, TC_FFI_bytes proof);
/** Authenticate the header and data using the incoming chain. Keep next for the following
 * message. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_command_mac(const TC_FFI_workspace* storage,
                                                        TC_FFI_bytes chain, TC_FFI_bytes header,
                                                        TC_FFI_bytes data, TC_FFI_workspace tag,
                                                        TC_FFI_workspace next);
/** Compute the response tag over the command chain, response bytes and status word. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_response_mac(const TC_FFI_workspace* storage,
                                                         TC_FFI_bytes chain, TC_FFI_bytes data,
                                                         uint16_t sw, TC_FFI_workspace tag);
/** Protect the sender's data with the session counter. Read written for the padded length. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_encrypt(const TC_FFI_workspace* storage,
                                                    uint32_t sender, uint32_t counter,
                                                    TC_FFI_bytes input, TC_FFI_workspace data,
                                                    size_t* written);
/** Recover data in place after checking the message MAC. Use written for the unpadded length. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_decrypt(const TC_FFI_workspace* storage,
                                                    uint32_t sender, uint32_t counter,
                                                    TC_FFI_workspace data, size_t* written);

/** Begin a host after receiving INITIALIZE UPDATE or a card when replying to
 * it. Host begin verifies the supplied card cryptogram. Card begin writes
 * its cryptogram into output. Keep writable storage disjoint from all inputs
 * and descriptors. Outputs change only on success. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_host_begin(
    const TC_FFI_workspace* workspace, const TC_FFI_scp03_configuration* configuration,
    const TC_FFI_scp03_challenges* challenges, const TC_FFI_bytes* card_cryptogram);
/** Start the card side of an exchange with the supplied configuration and challenges. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_card_begin(
    const TC_FFI_workspace* workspace, const TC_FFI_scp03_configuration* configuration,
    const TC_FFI_scp03_challenges* challenges, const TC_FFI_workspace* output, size_t* written);

/** Wipe the entire workspace. An initialized SCP11 session returns
 * TC_FFI_ARGUMENT and remains intact. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_session_clear(const TC_FFI_workspace* workspace);

/** Update local SCP03 response protection between exchanges. The application
 * handles the protocol's BEGIN or END R-MAC SESSION command. */
enum { TC_FFI_SCP03_R_MAC = 0x10, TC_FFI_SCP03_R_ENCRYPTION = 0x30 };
/** Start response authentication for an established session at the requested security level. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_session_begin_rmac(const TC_FFI_workspace* workspace,
                                                               uint8_t response_security);
/** End response authentication for this session. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_session_end_rmac(const TC_FFI_workspace* workspace);
/** After protecting a command, size the protected short response (0..256 bytes).
 * Enforce clear_ne separately after verifying the response. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_session_response_ne(const TC_FFI_workspace* workspace,
                                                                uint32_t clear_ne,
                                                                uint32_t* protected_ne);
/** Clear keys and abort the initialized session. Clear the storage before reuse. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_session_abort(const TC_FFI_workspace* workspace);

/** Encode the host's EXTERNAL AUTHENTICATE body. Send it using the supplied
 * class, instruction 82, the security level as P1, and zero P2. Finish
 * with the status word before sending a protected command. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_host_external_command(const TC_FFI_workspace* workspace,
                                                                  uint8_t cla,
                                                                  uint8_t security_level,
                                                                  const TC_FFI_workspace* output,
                                                                  size_t* written);
/** Complete the pending host authentication using the card's status word. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_host_external_finish(const TC_FFI_workspace* workspace,
                                                                 uint16_t status_word);

/** Verify EXTERNAL AUTHENTICATE and activate the card session. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_card_external_accept(const TC_FFI_workspace* workspace,
                                                                 uint8_t cla, uint8_t ins,
                                                                 uint8_t p1, uint8_t p2,
                                                                 const uint8_t* data,
                                                                 size_t length);

enum {
  TC_FFI_SCP_COMMAND_PROTECT = 1,
  TC_FFI_SCP_COMMAND_UNPROTECT,
  TC_FFI_SCP_RESPONSE_PROTECT,
  TC_FFI_SCP_RESPONSE_UNPROTECT
};

/** Query the output capacity for the current session state without advancing it.
 * A decrypt buffer includes encrypted padding until authentication completes.
 * This query does not validate message contents. Status applies to responses. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_message_capacity(const TC_FFI_workspace* workspace,
                                                             uint32_t operation,
                                                             uint16_t status_word,
                                                             size_t input_length, size_t* required);
/** Query the output capacity for one SCP11 message before advancing session state. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_message_capacity(const TC_FFI_workspace* workspace,
                                                             uint32_t operation,
                                                             uint16_t status_word,
                                                             size_t input_length, size_t* required);

/** Protect or verify a command body without Le. The input class byte is
 * updated only on success. Input, output, class, length and session storage
 * must be disjoint. After success, process one response before the next command. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_command_protect(const TC_FFI_workspace* workspace,
                                                            uint8_t* cla, uint8_t ins, uint8_t p1,
                                                            uint8_t p2, const uint8_t* input,
                                                            size_t length, uint8_t* output,
                                                            size_t capacity, size_t* written);
/** Check the SCP03 command and recover its data. Use only the first written bytes on success. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_command_unprotect(const TC_FFI_workspace* workspace,
                                                              uint8_t* cla, uint8_t ins, uint8_t p1,
                                                              uint8_t p2, const uint8_t* input,
                                                              size_t length, uint8_t* output,
                                                              size_t capacity, size_t* written);

/** Protect or verify response data with the separate status word. The input
 * excludes status bytes. A failed verification may wipe the output buffer. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_response_protect(const TC_FFI_workspace* workspace,
                                                             uint16_t status_word,
                                                             const uint8_t* input, size_t length,
                                                             uint8_t* output, size_t capacity,
                                                             size_t* written);
/** Check the SCP03 response and recover its data. Use only the first written bytes on
 * success. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_response_unprotect(const TC_FFI_workspace* workspace,
                                                               uint16_t status_word,
                                                               const uint8_t* input, size_t length,
                                                               uint8_t* output, size_t capacity,
                                                               size_t* written);

/** SCP11 session and EC scratch requirements. Key length is in bytes.
 * Queries return zero when the requested width or curve is unavailable. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_scp11_session_size(size_t key_length);
/** Align the start of SCP11 session storage to the returned number of bytes. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_scp11_session_alignment(size_t key_length);
/** Return the workspace size in bytes for SCP11 elliptic curve calculations. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_scp11_ec_workspace_size(uint32_t curve);
/** Align the start of SCP11 EC workspace to the returned number of bytes. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_scp11_ec_workspace_alignment(uint32_t curve);

/** Wipe the entire aligned session buffer, including uninitialized storage.
 * An initialized SCP03 session returns TC_FFI_ARGUMENT and remains intact. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_session_clear(const TC_FFI_workspace* workspace);
/** After protecting a command, size the protected short response (0..256 bytes).
 * Enforce clear_ne separately after verifying the response. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_session_response_ne(const TC_FFI_workspace* workspace,
                                                                uint32_t clear_ne,
                                                                uint32_t* protected_ne);
/** Clear keys and abort the initialized session. Clear the storage before reuse. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_session_abort(const TC_FFI_workspace* workspace);

enum { TC_FFI_SCP11_A = 0x11, TC_FFI_SCP11_B = 0x12, TC_FFI_SCP11_C = 0x13 };

/** Layout capacities are size_t entries. Each field occupies an offset and
 * length into the input, or SIZE_MAX and zero for an absent field. Keep the
 * encoded bytes stable. Outputs are published only on success, except for the
 * work counter, which records consumed units even on rejection. */
/** Three entries: supported variants, capabilities and S8/S16 width in bytes. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_implementation_parse(TC_FFI_bytes option,
                                                                 size_t* layout, size_t capacity);
/** Six entries: intermediates, leaf, then certificate format and count.
 * Supply a complete BF21 field without the APDU status. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_certificate_store_parse(TC_FFI_bytes encoded,
                                                                    size_t max_certificates,
                                                                    size_t* layout,
                                                                    size_t capacity);
/** Count then one field per certificate in wire order, leaf last. Up to
 * TC_FFI_VALIDATION_MAX_CANDIDATES certificates can be indexed at a time. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_certificate_store_chain(TC_FFI_bytes encoded,
                                                                    size_t* layout,
                                                                    size_t capacity);
/** 21 entries: serial, issuer, subject, effective and expiration dates, BF20
 * contents, public point, parameter reference, signature, signed data, usage. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_gp_certificate_parse(TC_FFI_bytes encoded,
                                                                 size_t* layout, size_t capacity);
/** Seven entries relative to extnValue contents: registry, system, subject ID,
 * then extension kind. Validate the path before using the decoded fields. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_x509_extension_parse(TC_FFI_bytes oid, uint8_t critical,
                                                                 TC_FFI_bytes value, size_t* layout,
                                                                 size_t capacity);
/** Verify the signature with a trusted issuer's uncompressed SEC 1 point and
 * selected SHA-2 algorithm. The caller enforces identity, dates and usage. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_gp_certificate_verify_signature(
    TC_FFI_bytes encoded, uint32_t curve, uint32_t hash, TC_FFI_bytes issuer, uint32_t* work);
/** Authorize a GP chain with a provisioned anchor and today's YYYYMMDD date.
 * Eight entries: leaf public point, subject, serial and BF20 contents, relative
 * to BF21. Apply deployment revocation policy before relying on the key. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_gp_store_authorize(
    TC_FFI_bytes encoded, size_t max_certificates, uint32_t curve, TC_FFI_bytes identifier,
    TC_FFI_bytes issuer, TC_FFI_bytes expected_subject, uint32_t today, uint32_t* work,
    size_t* layout, size_t capacity);

/** Parse the BF20 value into four size_t entries: registry offset/length,
 * system offset/length. SIZE_MAX denotes an absent template. Offsets borrow
 * value and are written only on success. Authenticate the certificate before
 * using its rules. Pass both template contents from the same parse below,
 * with empty spans for absent templates. The selectors are the corresponding
 * TC_SCP11_aid_rule, TC_SCP11_memory_kind and TC_SCP11_store_data_format values. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_authorizations_parse(TC_FFI_bytes value, size_t* layout,
                                                                 size_t capacity);
/** Check whether the application identifier meets the supplied authorization rule. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_authorizations_match_aid(TC_FFI_bytes registry,
                                                                     TC_FFI_bytes system,
                                                                     uint8_t rule,
                                                                     TC_FFI_bytes aid);
/** Check the requested privileges against the registry authorization set. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_authorizations_check_privileges(TC_FFI_bytes registry,
                                                                            TC_FFI_bytes requested);
/** Pass NULL for a missing effective grant. Zero is an explicit grant in bytes. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_authorizations_check_memory(
    TC_FFI_bytes system, uint8_t kind, const uint32_t* effective_grant);
/** Check STORE DATA contents against the system authorization and data format. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_authorizations_store_data(TC_FFI_bytes system,
                                                                      uint8_t format,
                                                                      TC_FFI_bytes data);

/** Encode the authentication command body for the selected curve. Pass the key
 * version from APDU P1 and optional HostID and CA-KLCC ID. Send the output
 * unchanged. The descriptors and input spans stay valid until the call returns. */
typedef struct {
  uint32_t curve;
  uint32_t variant;
  uint8_t key_version;
  uint8_t key_usage;
  uint8_t key_length;
  TC_FFI_bytes host_id;
  TC_FFI_bytes ca_klcc_id;
  TC_FFI_bytes ephemeral_public;
} TC_FFI_scp11_auth_command_request;

/** A NULL output descriptor measures the exact command size in written. */
TC_FFI_API int32_t TC_FFI_CALL
TC_FFI_scp11_auth_command(const TC_FFI_scp11_auth_command_request* request,
                          const TC_FFI_workspace* output, size_t* written);

/** SCP11 transcript helpers never activate a session. Validate peer points
 * and authorize the credential separately. Response bodies omit SW1/SW2.
 * A size of zero means the selected curve is unavailable. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_scp11_auth_response_size(uint32_t curve);
/** Encode the security domain public key and receipt for an authentication response. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_auth_response(uint32_t curve, TC_FFI_bytes sd_public,
                                                          TC_FFI_bytes receipt,
                                                          TC_FFI_workspace output, size_t* written);

/** Return offsets into the unchanged input. The receipt extends to the end.
 * All three outputs must be disjoint and change only on OK. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_auth_response_parse(uint32_t curve,
                                                                TC_FFI_bytes response,
                                                                size_t* point_offset,
                                                                size_t* point_length,
                                                                size_t* receipt_offset);

/** Pass exact command data and P1. Supply SIN and SDIN for an identified
 * SCP11a/b host, or the Card Group ID alone for SCP11c. Without HostID
 * both are empty. A {NULL, 0} output measures the required byte count. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_shared_info(uint32_t curve, uint8_t key_version,
                                                        TC_FFI_bytes command,
                                                        TC_FFI_bytes sin_or_group,
                                                        TC_FFI_bytes sdin, TC_FFI_workspace output,
                                                        size_t* written);

/** Fill a disjoint, caller-owned secret buffer with 1 to 160 derived bytes.
 * The caller clears secret inputs and output after use. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_x963_sha256(TC_FFI_bytes shared_secret,
                                                        TC_FFI_bytes shared_info,
                                                        TC_FFI_workspace key_data);

/** Use the exact sent command and the negotiated receipt key length. Generate
 * the 16-byte receipt into separate storage or verify a complete response.
 * INVALID covers malformed framing and a receipt mismatch. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_receipt(uint32_t curve, uint8_t key_version,
                                                    TC_FFI_bytes command, TC_FFI_bytes receipt_key,
                                                    TC_FFI_bytes sd_public,
                                                    TC_FFI_workspace output);
/** Check the key establishment receipt against the command and response for this exchange. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_receipt_verify(uint32_t curve, uint8_t key_version,
                                                           TC_FFI_bytes command,
                                                           TC_FFI_bytes receipt_key,
                                                           TC_FFI_bytes response);

/** Role-independent handshake settings. Set mode to TC_FFI_SCP03_S8
 * (eight-byte secure messaging MACs) or TC_FFI_SCP03_S16 (16-byte MACs).
 * Supply SIN and SDIN, or Card Group ID as sin_or_group for SCP11c, only when
 * HostID is in the authentication command. */
typedef struct {
  uint32_t curve;
  uint32_t mode;
  uint32_t work_units;
  uint8_t key_version;
  TC_FFI_bytes sin_or_group;
  TC_FFI_bytes sdin;
} TC_FFI_scp11_configuration;

/** Parse the sent command and measure exact handshake scratch and reply bytes.
 * Use key_length with the session workspace query. No keys or session storage
 * are needed. The three outputs must be disjoint and change only on OK. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_handshake_requirements(
    const TC_FFI_scp11_configuration* configuration, const TC_FFI_bytes* command,
    size_t* key_length, size_t* scratch_bytes, size_t* reply_bytes);

typedef struct {
  uint16_t status_word;
  TC_FFI_bytes command;
  TC_FFI_bytes response;
  TC_FFI_bytes trusted_card;
  TC_FFI_bytes static_private;
  TC_FFI_bytes ephemeral_private;
} TC_FFI_scp11_host_request;

/** Verify the receipt and activate the host session. Pass the exact sent command,
 * response body and separate status word, and the authorized card SEC 1 point.
 * Leave static_private empty for SCP11b. Scratch holds two curve coordinates plus
 * SharedInfo (three bytes plus one length byte and the bytes of each included
 * identifier). Keep writable storage separate from all inputs and descriptors.
 * Once storage is validated, every call wipes scratch and the used EC workspace.
 * A failed authentication leaves the session cleared. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_host_confirm(
    const TC_FFI_workspace* session, const TC_FFI_workspace* ec,
    const TC_FFI_scp11_configuration* configuration, const TC_FFI_scp11_host_request* request,
    const TC_FFI_workspace* scratch);

/** Authorize authenticated command data before dispatch. Return TC_FFI_OK
 * to accept it. Other results abort the session. Borrow data for the call
 * and keep the descriptor and context valid until session cleanup. Avoid
 * reentering the session from the callback. */
typedef int32_t(TC_FFI_CALL* TC_FFI_scp11_authorize)(void* context, uint8_t cla, uint8_t ins,
                                                     uint8_t p1, uint8_t p2, const uint8_t* data,
                                                     size_t length);

typedef struct {
  TC_FFI_scp11_authorize authorize;
  void* context;
} TC_FFI_scp11_policy;

typedef struct {
  TC_FFI_bytes command;
  TC_FFI_bytes trusted_host;
  TC_FFI_bytes static_private;
  TC_FFI_bytes ephemeral_private;
  TC_FFI_bytes card_public;
} TC_FFI_scp11_card_request;

/** Generate the card authentication response and initialize its provisional
 * session. Supply the authorized host point for SCP11a/c. Leave trusted_host
 * empty for SCP11b. Supply the card ephemeral public point for SCP11a/b or
 * static public point for SCP11c. SCP11c requires a policy that enforces
 * authorization and transaction state. Keep the policy descriptor immutable
 * and disjoint from writable storage. Verify the first protected command
 * before dispatch. Workspace and scratch requirements match host confirmation.
 * On success, send the written response data with status 9000. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_card_reply(
    const TC_FFI_workspace* session, const TC_FFI_workspace* ec,
    const TC_FFI_scp11_configuration* configuration, const TC_FFI_scp11_card_request* request,
    const TC_FFI_scp11_policy* policy, const TC_FFI_workspace* scratch,
    const TC_FFI_workspace* response, size_t* written);

/** Derive five equal-width AES keys in receipt, S-ENC, S-MAC, S-RMAC, S-DEK
 * order into 80, 120 or 160 caller-owned bytes. Wipe after use. The output
 * and remaining work counter must be disjoint from each other and all inputs.
 * Select TC_FFI_SCP_HOST or TC_FFI_SCP_CARD. Supply empty spans for unused keys. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_derive_keys(
    uint32_t curve, uint32_t variant, uint32_t role, TC_FFI_bytes static_private,
    TC_FFI_bytes ephemeral_private, TC_FFI_bytes peer_static, TC_FFI_bytes peer_ephemeral,
    TC_FFI_bytes shared_info, TC_FFI_workspace output, uint32_t* work);

/** Initialize from confirmed key material in the above order and the verified
 * 16-byte receipt for the exact command. This operation trusts its inputs.
 * Use host_confirm or card_reply for a complete handshake. SCP11c cards require
 * a policy. Keep its descriptor and context alive for the session lifetime. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_messaging_init(const TC_FFI_workspace* session,
                                                           uint32_t curve, uint8_t key_version,
                                                           TC_FFI_bytes command, uint32_t role,
                                                           uint32_t mode, TC_FFI_bytes material,
                                                           TC_FFI_bytes receipt,
                                                           const TC_FFI_scp11_policy* policy);

/** Exchange SCP11 commands and responses using an initialized session.
 * Command bodies exclude Le. Response data excludes the status word.
 * Pass disjoint buffers. The class byte and written length change only on OK. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_command_protect(const TC_FFI_workspace* workspace,
                                                            uint8_t* cla, uint8_t ins, uint8_t p1,
                                                            uint8_t p2, const uint8_t* input,
                                                            size_t length, uint8_t* output,
                                                            size_t capacity, size_t* written);
/** Check the SCP11 command and recover its data. Use only the first written bytes on success. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_command_unprotect(const TC_FFI_workspace* workspace,
                                                              uint8_t* cla, uint8_t ins, uint8_t p1,
                                                              uint8_t p2, const uint8_t* input,
                                                              size_t length, uint8_t* output,
                                                              size_t capacity, size_t* written);
/** Protect the response data and bind the status word to the exchange. Read written for the
 * output length. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_response_protect(const TC_FFI_workspace* workspace,
                                                             uint16_t status_word,
                                                             const uint8_t* input, size_t length,
                                                             uint8_t* output, size_t capacity,
                                                             size_t* written);
/** Check the SCP11 response and recover its data. Use only the first written bytes on
 * success. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_response_unprotect(const TC_FFI_workspace* workspace,
                                                               uint16_t status_word,
                                                               const uint8_t* input, size_t length,
                                                               uint8_t* output, size_t capacity,
                                                               size_t* written);

/** SCP01/SCP02 short-APDU sessions. The storage contains native session
 * state and its scratch workspace. Keep it at a fixed address after init.
 * Initialize with zero bytes and clear before reuse or release. */
enum { TC_FFI_SCP01 = 1, TC_FFI_SCP02 = 2 };
enum { TC_FFI_SCP_HOST = 1, TC_FFI_SCP_CARD = 2 };

typedef struct {
  uint32_t protocol;
  uint32_t role;
  uint8_t implementation;
  TC_FFI_bytes encryption_key;
  TC_FFI_bytes mac_key;
  TC_FFI_bytes data_encryption_key;
} TC_FFI_scp_tdea_configuration;

typedef struct {
  TC_FFI_bytes host;
  TC_FFI_bytes card;
  TC_FFI_bytes sequence_counter;
  TC_FFI_bytes application_aid;
} TC_FFI_scp_tdea_challenges;

typedef struct {
  uint8_t cla;
  uint8_t ins;
  uint8_t p1;
  uint8_t p2;
  TC_FFI_bytes data;
} TC_FFI_scp_tdea_command;

/** Check the implementation byte before starting a session. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp_tdea_implementation_check(uint32_t protocol,
                                                                    uint8_t implementation);
/** Unsupported protocols return zero size and alignment. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_scp_tdea_session_size(uint32_t protocol);
/** Align the start of SCP TDEA session storage to the returned number of bytes. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_scp_tdea_session_alignment(uint32_t protocol);
/** Clear the SCP TDEA session state before releasing or reusing its storage. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp_tdea_session_clear(const TC_FFI_workspace* workspace);
/** Abandon an incomplete SCP01 or SCP02 exchange and invalidate its session state. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp_tdea_session_abort(const TC_FFI_workspace* workspace);

/** Two-key TDEA keys are 16 bytes. SCP01 uses two eight-byte challenges.
 * SCP02 explicit mode uses an eight-byte host challenge, six-byte card
 * challenge, and two-byte sequence counter. SCP02 implicit mode uses the
 * sequence counter and application AID. Leave unused spans empty.
 * All output spans and result records must be disjoint from the workspace,
 * its descriptor, and all inputs. Results change only on success. */
/** Use SCP02-sized workspace storage. Writes six challenge bytes on success
 * and wipes the derivation scratch. Keep inputs, output, and workspace disjoint. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp02_derive_card_challenge(const TC_FFI_workspace* workspace,
                                                                  TC_FFI_bytes command_mac_key,
                                                                  TC_FFI_bytes application_aid,
                                                                  TC_FFI_workspace output);
/** Derive standalone keys in a fresh, zeroed session workspace. Role and
 * implementation are unused. Select the proof's sender with TC_FFI_SCP_HOST
 * or TC_FFI_SCP_CARD. Clear the workspace with scp_tdea_session_clear. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp_tdea_derive_keys(
    const TC_FFI_workspace* workspace, const TC_FFI_scp_tdea_configuration* configuration,
    const TC_FFI_scp_tdea_challenges* challenges);
/** Calculate the specified sender's cryptogram from the challenges of one TDEA session. */
TC_FFI_API int32_t TC_FFI_CALL
TC_FFI_scp_tdea_cryptogram(const TC_FFI_workspace* workspace, uint32_t sender,
                           const TC_FFI_scp_tdea_challenges* challenges, TC_FFI_workspace output);
/** Verify the sender's cryptogram against the session challenges before proceeding. */
TC_FFI_API int32_t TC_FFI_CALL
TC_FFI_scp_tdea_verify_cryptogram(const TC_FFI_workspace* workspace, uint32_t sender,
                                  const TC_FFI_scp_tdea_challenges* challenges, TC_FFI_bytes proof);
/** Start an SCP01 or SCP02 session from the selected configuration and challenges. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp_tdea_session_init(
    const TC_FFI_workspace* workspace, const TC_FFI_scp_tdea_configuration* configuration,
    const TC_FFI_scp_tdea_challenges* challenges);
/** Produce the card proof for the initialized TDEA session. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp_tdea_card_cryptogram(const TC_FFI_workspace* workspace,
                                                               TC_FFI_workspace output);
/** Check the card proof before constructing EXTERNAL AUTHENTICATE. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp_tdea_host_verify(const TC_FFI_workspace* workspace,
                                                           TC_FFI_bytes cryptogram);
/** Encode EXTERNAL AUTHENTICATE at the requested security level. Retain the session for the
 * reply. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp_tdea_host_external_command(
    const TC_FFI_workspace* workspace, uint8_t cla, uint8_t security_level, TC_FFI_workspace output,
    TC_FFI_scp_tdea_command* command);
/** Pass the card status word to finish the pending host authentication. */
TC_FFI_API int32_t TC_FFI_CALL
TC_FFI_scp_tdea_host_external_finish(const TC_FFI_workspace* workspace, uint16_t status_word);
/** Check the incoming EXTERNAL AUTHENTICATE command on the card side. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp_tdea_card_external_accept(
    const TC_FFI_workspace* workspace, const TC_FFI_scp_tdea_command* command);

/** Protect writes a short APDU through its data field. Unprotect returns
 * the header and a data span that borrows the plaintext buffer. Handle Le
 * through the transport. SCP02 response functions additionally use the
 * unprotected command and include or extract the status word. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp_tdea_command_protect(
    const TC_FFI_workspace* workspace, const TC_FFI_scp_tdea_command* command,
    TC_FFI_workspace output, size_t* written);
/** Verify the incoming command and recover its fields into the supplied plaintext storage. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp_tdea_command_unprotect(const TC_FFI_workspace* workspace,
                                                                 TC_FFI_bytes apdu,
                                                                 TC_FFI_workspace plaintext,
                                                                 TC_FFI_scp_tdea_command* command);
/** Protect the response using the corresponding command and status word. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp02_response_protect(
    const TC_FFI_workspace* workspace, const TC_FFI_scp_tdea_command* command, TC_FFI_bytes data,
    uint16_t status_word, TC_FFI_workspace output, size_t* written);
/** Check the reply against its command and return the plaintext length and status word. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp02_response_unprotect(
    const TC_FFI_workspace* workspace, const TC_FFI_scp_tdea_command* command,
    TC_FFI_bytes response, TC_FFI_workspace plaintext, size_t* written, uint16_t* status_word);
/** Start response authentication with the BEGIN R-MAC SESSION command. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp02_begin_rmac(const TC_FFI_workspace* workspace,
                                                       const TC_FFI_scp_tdea_command* command);
/** Finish response authentication on the card and return the current response MAC. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp02_card_end_rmac(const TC_FFI_workspace* workspace,
                                                          const TC_FFI_scp_tdea_command* command,
                                                          TC_FFI_workspace current_rmac);

/** Check the final status word and response MAC before ending host response authentication. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp02_host_end_rmac(const TC_FFI_workspace* workspace,
                                                          const TC_FFI_scp_tdea_command* command,
                                                          uint16_t status_word,
                                                          TC_FFI_bytes received_rmac);

/** OSDP cryptography. The application frames and transports the fields.
 * State and verification failures have distinct results so callers can
 * distinguish a sequencing error from a cleared session. */
enum {
  TC_FFI_OSDP_SC_PROVISIONED = 1,
  TC_FFI_OSDP_SC_INSTALLATION = 2,
};

/** Allocate exactly the queried size with the queried alignment. Initialize
 * storage to zeros. Zero size or alignment indicates unavailable support. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_osdp_sc_session_size(void);
/** Align the start of OSDP SC session storage to the returned number of bytes. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_osdp_sc_session_alignment(void);
/** Compute the output size for a plaintext length in bytes, including required padding. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_osdp_sc_ciphertext_size(size_t plaintext, size_t* ciphertext);

/** All writable spans must be disjoint from each other and the inputs.
 * Clear before releasing storage. Handshake random inputs contain eight
 * bytes. Proof and RMAC outputs hold 16 bytes. Seal authenticates the
 * supplied prefix and detached ciphertext and writes four tag bytes.
 * Open authenticates before publishing plaintext. Its output must have
 * capacity for the ciphertext including padding. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_osdp_sc_clear(const TC_FFI_workspace* workspace);
/** Read active to distinguish an installation-key exchange from an individually keyed
 * session. */
TC_FFI_API int32_t TC_FFI_CALL
TC_FFI_osdp_sc_uses_installation_key(const TC_FFI_workspace* workspace, uint8_t* active);
/** Initialize the control unit side using the selected key source and controller challenge. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_osdp_sc_acu_start(const TC_FFI_workspace* workspace,
                                                        uint32_t source, TC_FFI_bytes scbk,
                                                        TC_FFI_bytes acu_random);
/** Begin the peripheral exchange and write the peripheral proof over both challenges. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_osdp_sc_pd_start(const TC_FFI_workspace* workspace,
                                                       uint32_t source, TC_FFI_bytes scbk,
                                                       TC_FFI_bytes acu_random,
                                                       TC_FFI_bytes pd_random,
                                                       TC_FFI_workspace pd_proof);
/** Check the peripheral proof before returning the control unit proof. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_osdp_sc_acu_verify(const TC_FFI_workspace* workspace,
                                                         TC_FFI_bytes pd_random,
                                                         TC_FFI_bytes pd_proof,
                                                         TC_FFI_workspace acu_proof);
/** Verify the control unit proof and supply the initial response MAC. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_osdp_sc_pd_complete(const TC_FFI_workspace* workspace,
                                                          TC_FFI_bytes acu_proof,
                                                          TC_FFI_workspace initial_rmac);
/** Complete control unit setup using the initial response MAC from the peripheral. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_osdp_sc_acu_complete(const TC_FFI_workspace* workspace,
                                                           TC_FFI_bytes initial_rmac);
/** Encrypt the message data and authenticate it together with the unencrypted prefix. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_osdp_sc_seal(const TC_FFI_workspace* workspace,
                                                   TC_FFI_bytes prefix, TC_FFI_bytes plaintext,
                                                   TC_FFI_workspace ciphertext,
                                                   TC_FFI_workspace tag);
/** Authenticate the prefix and encrypted data before using the recovered plaintext. Read
 * written on success. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_osdp_sc_open(const TC_FFI_workspace* workspace,
                                                   TC_FFI_bytes prefix, TC_FFI_bytes ciphertext,
                                                   TC_FFI_bytes tag, TC_FFI_workspace plaintext,
                                                   size_t* written);

/** RFC 1951 sections 3.2.5 and 3.2.7. */
enum {
  TC_FFI_GZIP_CODE_BITS = 15,
  TC_FFI_GZIP_LITERAL_CODES = 288,
  TC_FFI_GZIP_DISTANCE_CODES = 32
};

/** Decode complete GZIP members into a single bounded destination. Work is
 * shared across members and retains the unspent balance on every result.
 * All arguments must be disjoint. Only OK sets written. Decode failures
 * clear the full destination. Bad arguments and disabled builds preserve it. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_gzip_decode(TC_FFI_bytes input, size_t* work,
                                                  TC_FFI_workspace output, size_t* written);

enum { TC_FFI_DRBG_HASH = 1, TC_FFI_DRBG_HMAC = 2, TC_FFI_DRBG_CTR = 3 };

/** Fill exactly length bytes and return TC_FFI_OK, or return TC_FFI_ENTROPY.
 * The generator borrows the source only for the current call. Never retain
 * output or reenter the generator. Supply fresh entropy for each request. */
typedef int32_t(TC_FFI_CALL* TC_FFI_entropy_fill)(void* context, uint8_t* output, size_t length);
typedef struct {
  TC_FFI_entropy_fill fill;
  void* context;
} TC_FFI_entropy;

/** Read through the selected application on the caller's transport. The layout
 * holds count, remaining work and used bytes, then one row per catalog item:
 * container, state, card status, secured, encoded offset/length, value
 * offset/length. SIZE_MAX denotes absent data. Wipe pool after the last view.
 * The pairing code requires explicit inclusion. */
enum { TC_FFI_PIV_OBJECT_FIELDS = 8 };
/** Read the selected inventory within the per-object limit. Keep pool alive while using its
 * layout offsets. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_inventory_read(const TC_FFI_workspace* job,
                                                         uint32_t flags, size_t max_object_bytes,
                                                         size_t work, TC_FFI_workspace pool,
                                                         size_t* layout, size_t capacity);

/** Read, check, then request the selected TC_PIV_CARD_PROVE_* proofs on this
 * same link. Supply key policy as nine fields, with the same time as trust.
 * Scratch holds piv_inventory_size() bytes plus the requested pool bytes.
 * The final report follows piv_card_check. Include KEY_PROOF requirements
 * in the decision. The inventory and proof storage are wiped before return. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_inventory_prove(
    const TC_FFI_workspace* job, const uint32_t* policy, uint32_t keys,
    const TC_FFI_entropy* entropy, uint32_t proof_work, uint32_t piv_legacy,
    const uint16_t* requirements, size_t required, const TC_FFI_trust* trust, size_t work,
    const TC_FFI_workspace* validation, TC_FFI_workspace scratch, size_t* layout, size_t capacity);

/** Policy is nine uint32_t values: UTC year, month, day, hour, minute,
 * second, TC_FFI_CARD_* profile, TC_PIV_rsa_padding and allow_rsa1024.
 * Select parameters for a validated DER certificate. On OK write the PIV
 * algorithm, signature scheme, hash, MGF hash (zero when absent), salt length. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_key_parameters_select(TC_FFI_bytes certificate,
                                                                const uint32_t* policy,
                                                                TC_FFI_limits limits, size_t* work,
                                                                uint32_t* fields, size_t count);
/** Use the same validated certificate and selected application. Charge one
 * work unit per certificate byte before the native proof costs. Entropy and
 * transport callbacks run synchronously. Keep all buffers and the link
 * exclusive. Proof establishes possession only. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_key_prove(const TC_FFI_workspace* job,
                                                    TC_FFI_bytes certificate,
                                                    const uint32_t* policy, uint32_t key_reference,
                                                    TC_FFI_limits limits,
                                                    const TC_FFI_entropy* entropy, uint32_t* work);
/** Check possession of the NEXGEN card key for the selected route and algorithm using fresh
 * entropy. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_twic_nexgen_key_prove(
    const TC_FFI_workspace* job, TC_FFI_bytes certificate, uint32_t route, uint32_t algorithm,
    TC_FFI_limits limits, const TC_FFI_entropy* entropy, uint32_t* work);

/** One proof of possession under an already validated DER SubjectPublicKeyInfo.
 * Allocate size(spki.length) aligned bytes and keep them exclusive and at a
 * stable address. Prepare copies the key. Use TC_SIGNATURE_ECDSA, RSA_V15 or
 * RSA_PSS and TC_FFI_SHA* selectors. Set mgf_hash and salt_length only for PSS.
 * Supply fresh cryptographic randomness. The challenge borrows the workspace
 * until verify, clear or another preparation. Verify consumes one attempt.
 * Use a DER ECDSA signature or a modulus-length RSA signature. All writable
 * storage must be disjoint from other buffers. Clear abandoned challenges. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_key_challenge_size(size_t spki_length);
/** Align the start of key challenge storage to the returned number of bytes. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_key_challenge_alignment(void);
/** Create a challenge bound to the public key and signature scheme. Retain the job for
 * verification. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_key_challenge_prepare(
    const TC_FFI_workspace* job, TC_FFI_bytes spki, uint32_t scheme, uint32_t hash,
    uint32_t mgf_hash, uint32_t salt_length, const TC_FFI_entropy* entropy, uint32_t* work,
    TC_FFI_bytes* challenge);
/** Check the response signature against the previously prepared challenge. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_key_challenge_verify(const TC_FFI_workspace* job,
                                                           TC_FFI_bytes signature, uint32_t* work);
/** Clear the key challenge state before releasing or reusing its storage. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_key_challenge_clear(const TC_FFI_workspace* job);

/** Keep the zero-initialized job exclusive between calls. Each step consumes
 * work and returns IN_PROGRESS while more work is needed. Only OK writes
 * n,e,d,p,q (k,3,k,k/2,k/2 bytes, k=bits/8). Wipe the output after use.
 * Clear the job to cancel generation. Job alignment is one byte. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_rsa_keygen_size(size_t bits);
/** Query the work required for one key generation step at the requested modulus size. */
TC_FFI_API uint32_t TC_FFI_CALL TC_FFI_rsa_keygen_step_work(size_t bits);
/** Initialize key generation with finite candidate and entropy request limits. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_rsa_keygen_init(const TC_FFI_workspace* job, size_t bits,
                                                      uint32_t candidates, uint32_t requests);
/** Advance key generation with caller entropy and work limits. Retain the job on IN_PROGRESS. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_rsa_keygen_step(const TC_FFI_workspace* job,
                                                      const TC_FFI_entropy* entropy,
                                                      TC_FFI_workspace output, uint32_t* work);
/** Clear the RSA keygen state before releasing or reusing its storage. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_rsa_keygen_clear(const TC_FFI_workspace* job);

/** RSA key spans are unsigned big-endian n,e for encryption, n,e,d for raw,
 * n,e,d,p,q for validation and derivation. Add dP,dQ,qInv for CRT validation
 * or to select validated CRT for signing and decryption. Validate components
 * before private operations. The OAEP padding cost is available separately. */
enum {
  TC_FFI_RSA_VALIDATE = 1,
  TC_FFI_RSA_VALIDATE_CRT = 2,
  TC_FFI_RSA_DERIVE_CRT = 3,
  TC_FFI_RSA_PRIVATE = 4,
  TC_FFI_RSA_SIGN_V15 = 5,
  TC_FFI_RSA_SIGN_PSS = 6,
  TC_FFI_RSA_ENCRYPT = 7,
  TC_FFI_RSA_DECRYPT = 8,
  TC_FFI_RSA_PADDING = 9
};
/** Estimate work for the selected RSA operation using the supplied key and scheme parameters. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_rsa_cost(uint32_t operation, const TC_FFI_bytes* key,
                                               size_t count, uint32_t hash, uint32_t mgf,
                                               uint32_t salt, TC_FFI_bytes label, uint32_t attempts,
                                               uint32_t* cost);
/** Output is k bytes for signing, raw and encryption, up to k for OAEP
 * decryption, or three k/2-byte magnitudes for CRT derivation. Validation
 * takes empty output. Only validation permits any_odd=1 for legacy exponents.
 * Work is debited on failure too. Supply fresh random bytes for every request. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_rsa_execute(
    uint32_t operation, const TC_FFI_bytes* key, size_t count, uint32_t hash, uint32_t mgf,
    uint32_t salt, TC_FFI_bytes label, uint32_t attempts, uint32_t any_odd, TC_FFI_bytes input,
    TC_FFI_workspace output, size_t* written, const TC_FFI_entropy* entropy, uint32_t* work);

/** EC private operations use disjoint caller buffers. For coordinate width w,
 * key generation writes w secret bytes and a 1 + 2w byte SEC 1 point. Signing
 * writes 2w bytes (r || s). Only success changes these outputs. Work reports
 * the remaining units on every return. Attempts bounds scalar or nonce draws.
 * Randomized calls require fresh cryptographic entropy for each request.
 * The callback must keep its state separate from all arguments and may
 * borrow the output only until it returns. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_ec_generate_key_pair(uint32_t curve,
                                                           TC_FFI_workspace private_key,
                                                           TC_FFI_workspace public_key,
                                                           const TC_FFI_entropy* entropy,
                                                           size_t attempts, uint32_t* work);
/** RFC 6979. Supply the hash identifier corresponding to the input digest. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_ecdsa_sign_digest(
    uint32_t curve, uint32_t hash, TC_FFI_bytes private_key, TC_FFI_bytes public_key,
    TC_FFI_bytes digest, TC_FFI_workspace signature, size_t attempts, uint32_t* work);
/** Sign an existing digest with caller-supplied entropy and bounded attempts. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_ecdsa_sign_digest_external_random(
    uint32_t curve, TC_FFI_bytes private_key, TC_FFI_bytes public_key, TC_FFI_bytes digest,
    TC_FFI_workspace signature, const TC_FFI_entropy* entropy, size_t attempts, uint32_t* work);

enum { TC_FFI_PIV_SM_CS2 = 0x27, TC_FFI_PIV_SM_CS7 = 0x2e };
enum {
  TC_FFI_PIV_SM_IDLE = 0,
  TC_FFI_PIV_SM_ESTABLISHING = 1,
  TC_FFI_PIV_SM_READY = 2,
  TC_FFI_PIV_SM_PENDING = 3
};

/** PIV link key establishment (SP 800-73-5 Part 2 section 4.1). All writable
 * buffers must be separate from the job and inputs. The link keeps its own
 * copy of the peer response. Output is CB_ICC || nonce (16 or 24 bytes) ||
 * cryptogram (16 bytes) || complete CVC. Authenticate before trusting any
 * field. Supply a previously validated DER content-signing certificate. */
enum { TC_FFI_PIV_PEER_BYTES = 316, TC_FFI_PIV_POLICY_BYTES = 14 };
/** Start key establishment with fresh entropy. Authenticate the returned peer data before
 * using it. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_sm_key_request(const TC_FFI_workspace* job,
                                                         uint32_t suite, TC_FFI_bytes host_id,
                                                         const TC_FFI_entropy* entropy,
                                                         TC_FFI_workspace peer, size_t* written);
/** Authenticate the retained response against a validated signer and expected card identity. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_sm_authenticate_response(
    const TC_FFI_workspace* job, TC_FFI_bytes signer, TC_FFI_bytes intermediate,
    TC_FFI_bytes expected_uuid, TC_FFI_limits limits, size_t* work);
/** Enable secure messaging on the link after authenticating the peer. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_link_secure(const TC_FFI_workspace* job);
/** End secure messaging on this link before further plain exchanges. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_link_unsecure(const TC_FFI_workspace* job);
/** Check that the supplied certificate corresponds to the secure messaging peer. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_link_sm_peer_matches(const TC_FFI_workspace* job,
                                                               TC_FFI_bytes certificate);
/** Read 11 AID bytes followed by policy, preference and secured. VCI relies on
 * the secured Discovery Object retained by this link. mode is TC_PIV_vci_mode. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_discovery_get(const TC_FFI_workspace* job,
                                                        uint32_t profile, TC_FFI_workspace policy);
/** Establish the virtual contact interface on the link using the requested pairing mode. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_vci_establish(const TC_FFI_workspace* job,
                                                        TC_FFI_bytes pairing_code, uint32_t* mode);

/** PIV secure messaging, SP 800-73-5 Part 2 section 4. Use exclusive,
 * zeroed, aligned storage. Never copy a session. Clear before release
 * and on uncertain delivery. Separate all writable spans from inputs.
 * Size and alignment are zero when the feature is unavailable. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_piv_sm_workspace_size(void);
/** Align the start of PIV SM workspace to the returned number of bytes. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_piv_sm_workspace_alignment(void);

/** State and clear require an allocated workspace. Clear ends any exchange. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_sm_get_state(const TC_FFI_workspace* session,
                                                       uint32_t* state);
/** Clear the PIV SM state before releasing or reusing its storage. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_sm_clear(const TC_FFI_workspace* session);

/** Supply eight host ID bytes and fresh entropy. Success starts a new exchange and writes
 * a 65-byte (CS2) or 97-byte (CS7) uncompressed public point. The entropy callback must
 * not reenter the session. A valid begin replaces any prior session.
 * ENTROPY leaves the session IDLE. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_sm_begin(const TC_FFI_workspace* session, uint32_t suite,
                                                   TC_FFI_bytes host_id,
                                                   const TC_FFI_entropy* entropy,
                                                   TC_FFI_workspace public_key);

/** Pass the exact received CVC and its independently authenticated public key. AUTH means
 * confirmation failed. CS2 needs a 16-byte nonce, CS7 needs 24 bytes.
 * Both expect a 16-byte cryptogram and a zero control byte. AUTH and
 * INVALID (invalid peer data or failed key agreement) leave the session IDLE. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_sm_finish(const TC_FFI_workspace* session,
                                                    TC_FFI_bytes certificate, TC_FFI_bytes nonce,
                                                    TC_FFI_bytes cryptogram, uint32_t card_control,
                                                    TC_FFI_bytes authenticated_key);

/** OK for the certificate bound to this live session, INVALID otherwise. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_sm_peer_matches(const TC_FFI_workspace* session,
                                                          TC_FFI_bytes certificate);
/** Return the ciphertext size, including padding, for the supplied plaintext byte count. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_sm_ciphertext_size(size_t length, size_t* size);

/** Authenticate prefix || ciphertext || suffix, supplying only the bytes on either side
 * of the ciphertext. Reserve ciphertext_size bytes and an eight-byte tag. One command
 * can be outstanding. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_sm_protect(const TC_FFI_workspace* session,
                                                     TC_FFI_bytes plaintext, TC_FFI_bytes prefix,
                                                     TC_FFI_bytes suffix,
                                                     TC_FFI_workspace ciphertext,
                                                     TC_FFI_workspace tag);

/** Pass the response framing in the same order. Reserve ciphertext.length bytes for
 * plaintext. LIMIT preserves PENDING for a retry with a larger destination.
 * Only OK releases plaintext. A tag mismatch returns AUTH. Other failures
 * during native response processing return INVALID. Both end the session. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_piv_sm_unprotect(const TC_FFI_workspace* session,
                                                       TC_FFI_bytes ciphertext, TC_FFI_bytes prefix,
                                                       TC_FFI_bytes suffix, TC_FFI_bytes tag,
                                                       TC_FFI_workspace plaintext, size_t* written);

/** Allocate zeroed, exclusive storage of the reported size and alignment.
 * A zero size means DRBG support is disabled. Serialize access, keep buffers
 * disjoint and clear the generator before releasing its storage. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_drbg_size(void);
/** Align the start of DRBG storage to the returned number of bytes. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_drbg_alignment(void);
/** Hash and HMAC take TC_FFI_SHA* and zero AES options. CTR takes zero hash,
 * an AES key width in bytes and a derivation flag. Zero entropy_bytes and
 * reseed_interval select SP 800-90A defaults. Empty nonce draws it as needed. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_drbg_instantiate(
    const TC_FFI_workspace* state, const TC_FFI_entropy* entropy, uint32_t mechanism, uint32_t hash,
    uint8_t aes_key_bytes, uint8_t derivation_function, uint8_t prediction_resistance,
    size_t entropy_bytes, uint64_t reseed_interval, TC_FFI_bytes nonce,
    TC_FFI_bytes personalization);
/** Refresh generator state with new entropy and optional additional input before generating
 * more bytes. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_drbg_reseed(const TC_FFI_workspace* state,
                                                  const TC_FFI_entropy* entropy,
                                                  TC_FFI_bytes additional);
/** Generate at most 65536 bytes. Enable prediction resistance at instantiation
 * to request a reseed before generation.
 * A failed entropy request wipes output. Argument and limit errors preserve it. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_drbg_generate(const TC_FFI_workspace* state,
                                                    const TC_FFI_entropy* entropy,
                                                    TC_FFI_workspace output,
                                                    uint8_t prediction_resistance,
                                                    TC_FFI_bytes additional);
/** Fill an arbitrary length through the native random source, splitting large
 * requests. Generation failure wipes the complete output and returns ERROR. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_drbg_random(const TC_FFI_workspace* state,
                                                  const TC_FFI_entropy* entropy,
                                                  TC_FFI_workspace output);
/** Clear the DRBG state before releasing or reusing its storage. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_drbg_clear(const TC_FFI_workspace* state);

#ifdef __cplusplus
}
#endif
#endif
