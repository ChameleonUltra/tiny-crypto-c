/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ffi.h>
#include <tiny_crypto/aes.h>

#if TC_ENABLE_AES && TC_AES_SBOX_RUNTIME_TABLES
/* The shared library owns its AES tables. Populate them once under the
 * loader lock, before any foreign thread can start expanding keys. */
#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
  (void)instance;
  (void)reserved;
  if (reason == DLL_PROCESS_ATTACH)
    TC_AES_init_sbox();
  return TRUE;
}
#elif defined(__GNUC__) || defined(__clang__)
__attribute__((constructor)) static void initialize_aes_tables(void)
{
  TC_AES_init_sbox();
}
#else
#error "Runtime AES tables require a shared library initializer on this platform"
#endif
#endif

uint32_t TC_FFI_CALL TC_FFI_abi_version(void)
{
  return TC_FFI_ABI_VERSION;
}
