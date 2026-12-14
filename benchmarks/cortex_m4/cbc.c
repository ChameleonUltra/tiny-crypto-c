/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Bare-metal QEMU fixture. The host checks all 256 output bytes. */
#include <tiny_crypto/aes.h>
#include <tiny_crypto/des.h>

static uint8_t message[256];
#if TC_ENABLE_AES
static uint8_t key[16], iv[16];
#else
static uint8_t key[24], iv[8];
#endif

/* Keep the measurement boundaries visible to the instruction counter. */
__attribute__((noipa)) static TC_status measure(void)
{
  TC_bytes k = {key, sizeof(key)};
  TC_bytes v = {iv, sizeof(iv)};
  TC_buffer data = {message, sizeof(message)};
#if TC_ENABLE_AES
  struct TC_AES_ctx ctx;
  if (TC_AES_init(&ctx, k) != TC_OK || TC_AES_set_iv(&ctx, v) != TC_OK)
    return TC_ERROR;
  return TC_AES_CBC_encrypt(&ctx, data);
#else
  struct TC_DES_ctx ctx;
  if (TC_DES_init(&ctx, k) != TC_OK || TC_DES_set_iv(&ctx, v) != TC_OK)
    return TC_ERROR;
  return TC_DES_CBC_encrypt(&ctx, data);
#endif
}

static void semihost(unsigned op, const void* argument)
{
  register unsigned r0 __asm__("r0") = op;
  register const void* r1 __asm__("r1") = argument;
  __asm__ volatile("bkpt 0xab" : "+r"(r0), "+r"(r1) : : "memory");
}

__attribute__((noipa, noreturn)) static void finish(TC_status status)
{
  static const char hex[] = "0123456789abcdef";
  char result[2 * sizeof(message) + 2];
  if (status == TC_OK) {
    for (size_t i = 0; i < sizeof(message); ++i) {
      result[2 * i] = hex[message[i] >> 4];
      result[2 * i + 1] = hex[message[i] & 15];
    }
    result[sizeof(result) - 2] = '\n';
    result[sizeof(result) - 1] = 0;
    semihost(4, result); /* SYS_WRITE0 */
  }
  semihost(0x18, (void*)(status == TC_OK ? 0x20026u : 0x20023u)); /* SYS_EXIT */
  for (;;) {
  }
}

void reset(void)
{
  for (size_t i = 0; i < sizeof(message); ++i)
    message[i] = (uint8_t)i;
  for (size_t i = 0; i < sizeof(key); ++i)
    key[i] = (uint8_t)i;
  for (size_t i = 0; i < sizeof(iv); ++i)
    iv[i] = (uint8_t)i;
#if TC_ENABLE_AES && TC_AES_SBOX_RUNTIME_TABLES
  TC_AES_init_sbox();
#endif
  finish(measure());
}

__attribute__((section(".vectors"))) const uintptr_t vectors[] = {0x20010000u, (uintptr_t)reset};
