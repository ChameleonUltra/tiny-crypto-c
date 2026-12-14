/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_TEST_FFI_IDENTITY_FIXTURE_H_
#define TC_TEST_FFI_IDENTITY_FIXTURE_H_
#include "fascn_fixture.h"

/* TWIC Part 2 v5 Appendix D, 7099-1055-048796. */
static const uint8_t test_uuid[] = {0x91, 0xbe, 0x20, 0x94, 0xf6, 0xdc, 0x53, 0x49,
                                    0x80, 0,    0x40, 0x90, 0xe4, 0x9e, 0x50, 0x5c};
static const uint64_t test_uuid_number = UINT64_C(70991055048796);
#endif
