/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_FFI_PIV_LINK_INTERNAL_H_
#define TC_FFI_PIV_LINK_INTERNAL_H_
#include <tiny_crypto/ffi.h>
#include <tiny_crypto/piv_command.h>
#if TC_ENABLE_PIV_COMMAND && TC_PIV_COMMAND_NEEDS_LINK
TC_PIV_link* ffi_piv_link(const TC_FFI_workspace* job);
#if TC_ENABLE_PIV_VCI
#include <tiny_crypto/piv_discovery.h>
TC_PIV_discovery* ffi_piv_link_discovery(const TC_FFI_workspace* job);
TC_buffer ffi_piv_link_discovery_buffer(const TC_FFI_workspace* job);
#endif
#if TC_ENABLE_PIV_SM_APDU
#include <tiny_crypto/piv_sm_apdu.h>
TC_buffer ffi_piv_link_peer_buffer(const TC_FFI_workspace* job);
TC_PIV_SM_peer* ffi_piv_link_peer(const TC_FFI_workspace* job);
TC_PIV_SM* ffi_piv_link_sm(const TC_FFI_workspace* job);
TC_PIV_SM_workspace* ffi_piv_link_sm_workspace(const TC_FFI_workspace* job);
TC_buffer ffi_piv_link_sm_scratch(const TC_FFI_workspace* job);
#endif
#endif
#endif
