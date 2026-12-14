/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_FFI_PIV_APPLICATION_H_
#define TC_FFI_PIV_APPLICATION_H_
#include <tiny_crypto/piv_command.h>
#include "parse_internal.h"
#if TC_ENABLE_PIV_COMMAND
static inline void ffi_piv_application_layout(const uint8_t* base, const TC_PIV_application* value,
                                              size_t* layout)
{
  const TC_bytes fields[] = {value->aid, value->label, value->url, value->algorithms};
  ffi_fields(base, fields, 4, layout);
  layout[8] = value->max_command_bytes;
  layout[9] = value->max_response_bytes;
  layout[10] = value->profile;
  layout[11] = value->sm_suite;
}
#endif
#endif
