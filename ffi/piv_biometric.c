/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "x509_internal.h"
#include <tiny_crypto/piv_biometric.h>
#include <tiny_crypto/piv_cbeff.h>

int32_t TC_FFI_CALL TC_FFI_piv_cbeff_read(TC_FFI_bytes encoded, size_t* layout, size_t capacity)
{
#if TC_PIV_ENABLE_CBEFF_READ
  int32_t status = ffi_check_layout(encoded, layout, capacity, TC_FFI_PIV_CBEFF_ENTRIES);
  if (status != TC_FFI_OK)
    return status;
  TC_PIV_CBEFF envelope = {0};
  status = ffi_result(TC_PIV_CBEFF_read(ffi_bytes(encoded), &envelope));
  if (status != TC_FFI_OK)
    return status;
  const TC_bytes fields[] = {envelope.signed_content, envelope.record, envelope.signature,
                             envelope.fascn};
  ffi_fields(encoded.data, fields, sizeof fields / sizeof fields[0], layout);
  return TC_FFI_OK;
#else
  (void)encoded;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_cbeff_metadata_read(TC_FFI_bytes encoded, size_t* layout,
                                                   size_t capacity)
{
#if TC_PIV_ENABLE_CBEFF_METADATA
  int32_t status = ffi_check_layout(encoded, layout, capacity, TC_FFI_PIV_CBEFF_METADATA_ENTRIES);
  if (status != TC_FFI_OK)
    return status;
  TC_PIV_CBEFF_metadata metadata = {0};
  status = ffi_result(TC_PIV_CBEFF_metadata_read(ffi_bytes(encoded), &metadata));
  if (status != TC_FFI_OK)
    return status;
  ffi_fields(encoded.data, &metadata.creator, 1, layout);
  layout[2] = metadata.format_owner;
  layout[3] = metadata.format_type;
  layout[4] = metadata.biometric_type;
  layout[5] = metadata.data_type;
  /* Shift -2..100 into an unsigned slot without a platform-dependent sign extension. */
  layout[6] = (size_t)(metadata.quality + 2);
  layout[7] = (size_t)metadata.encrypted;
  ffi_write_time(layout + 8, &metadata.created);
  ffi_write_time(layout + 14, &metadata.valid_from);
  ffi_write_time(layout + 20, &metadata.valid_until);
  return TC_FFI_OK;
#else
  (void)encoded;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_cbeff_format_identify(uint32_t owner, uint32_t format_type,
                                                     uint32_t biometric_type, uint32_t data_type,
                                                     uint32_t* format)
{
#if TC_PIV_ENABLE_CBEFF_FORMAT
  if (!format || owner > UINT16_MAX || format_type > UINT16_MAX || data_type > UINT8_MAX)
    return TC_FFI_ARGUMENT;
  TC_PIV_CBEFF_metadata metadata = {0};
  metadata.format_owner = (uint16_t)owner;
  metadata.format_type = (uint16_t)format_type;
  metadata.biometric_type = biometric_type;
  metadata.data_type = (uint8_t)data_type;
  *format = (uint32_t)TC_PIV_CBEFF_format_identify(&metadata);
  return TC_FFI_OK;
#else
  (void)owner;
  (void)format_type;
  (void)biometric_type;
  (void)data_type;
  (void)format;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_fingerprint_read(TC_FFI_bytes encoded, size_t* layout,
                                                size_t capacity)
{
#if TC_PIV_ENABLE_FINGERPRINT
  int32_t status = ffi_check_layout(encoded, layout, capacity, TC_FFI_PIV_FINGERPRINT_ENTRIES);
  if (status != TC_FFI_OK)
    return status;
  TC_PIV_fingerprint_record record = {0};
  status = ffi_result(TC_PIV_fingerprint_read(ffi_bytes(encoded), &record));
  if (status != TC_FFI_OK)
    return status;
  layout[0] = record.product_owner;
  layout[1] = record.product_type;
  layout[2] = record.capture_equipment;
  layout[3] = record.width;
  layout[4] = record.height;
  layout[5] = record.view_count;
  return TC_FFI_OK;
#else
  (void)encoded;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_PIV_EXPOSE_FACE
static int32_t face_record(TC_FFI_bytes encoded, uint32_t twic, size_t* layout, size_t capacity,
                           size_t required, TC_PIV_face_record* record)
{
  if (twic > 1)
    return TC_FFI_ARGUMENT;
  if (twic ? !TC_PIV_NEEDS_TWIC_FACE : !TC_PIV_ENABLE_FACE)
    return TC_FFI_UNSUPPORTED;
  int32_t status = ffi_check_layout(encoded, layout, capacity, required);
  if (status != TC_FFI_OK)
    return status;
  return ffi_result(TC_PIV_face_read(
      ffi_bytes(encoded), twic ? TC_PIV_FACE_PROFILE_TWIC : TC_PIV_FACE_PROFILE_PIV, record));
}
#endif

int32_t TC_FFI_CALL TC_FFI_piv_face_read(TC_FFI_bytes encoded, uint32_t twic, size_t* layout,
                                         size_t capacity)
{
#if TC_PIV_EXPOSE_FACE
  TC_PIV_face_record record = {0};
  int32_t status = face_record(encoded, twic, layout, capacity, TC_FFI_PIV_FACE_ENTRIES, &record);
  if (status == TC_FFI_OK)
    layout[0] = record.image_count;
  return status;
#else
  (void)encoded;
  (void)twic;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_face_image_read(TC_FFI_bytes encoded, uint32_t twic, size_t index,
                                               size_t* layout, size_t capacity)
{
#if TC_PIV_EXPOSE_FACE
  TC_PIV_face_record record = {0};
  int32_t status =
      face_record(encoded, twic, layout, capacity, TC_FFI_PIV_FACE_IMAGE_ENTRIES, &record);
  if (status != TC_FFI_OK)
    return status;
  TC_PIV_face_image image = {0};
  status = ffi_result(TC_PIV_face_image_read(&record, index, &image));
  if (status != TC_FFI_OK)
    return status;
  ffi_fields(encoded.data, &image.image, 1, layout);
  layout[2] = image.feature_count;
  layout[3] = image.width;
  layout[4] = image.height;
  layout[5] = image.device_type;
  layout[6] = image.quality;
  layout[7] = image.image_type;
  layout[8] = image.encoding;
  layout[9] = image.color_space;
  layout[10] = image.source_type;
  return TC_FFI_OK;
#else
  (void)encoded;
  (void)twic;
  (void)index;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}
