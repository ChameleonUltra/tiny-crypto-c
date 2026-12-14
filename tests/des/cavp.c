/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Opt-in NIST CAVP response-file validation for TDES.
 *
 * Runs the complete TDES CAVP corpora checked in under tests/vectors/des/cavp/:
 *   kat/  - Known Answer Tests (invperm, permop, subtab, varkey, vartext)
 *   mmt/  - Multi-block Message Tests (keying options 2 and 3)
 *   mct/  - Monte Carlo Tests per NIST SP 800-20 (keying options 2 and 3)
 *
 * Test-only translation unit. The test build enables it with TC_DES_CAVP=1.
 */

#include <stdio.h>
#include <string.h>

#include <tiny_crypto/des.h>
#include "cavp.h"
#include "munit.h"
#include "test_util.h"

#ifndef CAVP_VECTOR_DIR
#define CAVP_VECTOR_DIR "tests/vectors/des/cavp"
#endif

/* The corpus needs every mode and TDES. Skip the whole TU otherwise. */
#if TC_DES_CAVP && (TC_DES_ENABLE_ECB == 1) && (TC_DES_ENABLE_CBC == 1) &&                         \
    (TC_DES_ENABLE_CFB1 == 1) && (TC_DES_ENABLE_CFB8 == 1) && (TC_DES_ENABLE_CFB64 == 1) &&        \
    (TC_DES_ENABLE_OFB == 1) && (TC_DES_ENABLE_TDES == 1)

enum cavp_mode { CAVP_TECB, CAVP_TCBC, CAVP_TCFB1, CAVP_TCFB8, CAVP_TCFB64, CAVP_TOFB };

enum cavp_suite { CAVP_KAT, CAVP_MMT, CAVP_MCT };

/* MMT cases carry at most 10 blocks (80 bytes); KAT at most one block */
#define CAVP_MAX_DATA 96

struct cavp_record {
  long count;
  uint8_t key[24];
  int have_key;
  uint8_t iv[8];
  int have_iv;
  uint8_t pt[CAVP_MAX_DATA];
  size_t pt_len; /* bytes, or bits for TCFB1 files */
  int have_pt;
  uint8_t ct[CAVP_MAX_DATA];
  size_t ct_len;
  int have_ct;
};

/* Parse a binary digit string (CFB1 payloads) into MSB-first packed bits.
   Returns the bit count or -1. */
static int cavp_parse_bits(const char* s, uint8_t* out, size_t max_bytes)
{
  size_t n = 0;
  memset(out, 0, max_bytes);
  while (s[0] == '0' || s[0] == '1') {
    if (n / 8 >= max_bytes)
      return -1;
    if (s[0] == '1')
      out[n / 8] |= (uint8_t)(0x80U >> (n % 8));
    n++;
    s++;
  }
  if (s[0] != '\0' && s[0] != '\r' && s[0] != '\n')
    return -1;
  return (int)n;
}

/* ------------------------------------------------------------------------- */
/* KAT / MMT execution                                                       */
/* ------------------------------------------------------------------------- */

/* Run one IV mode over buf in place. len is bytes (bits for CAVP_TCFB1). */
static TC_status cavp_apply_iv_mode(struct TC_DES_ctx* ctx, int mode, int encrypt, uint8_t* buf,
                                    size_t len)
{
  switch (mode) {
  case CAVP_TCBC:
    return encrypt ? TC_DES_CBC_encrypt(ctx, (TC_buffer){buf, len})
                   : TC_DES_CBC_decrypt(ctx, (TC_buffer){buf, len});
  case CAVP_TCFB1:
    return encrypt
               ? TC_DES_CFB1_encrypt(ctx, (TC_buffer){buf, ((len) / 8u + ((len) % 8u != 0))}, len)
               : TC_DES_CFB1_decrypt(ctx, (TC_buffer){buf, ((len) / 8u + ((len) % 8u != 0))}, len);
  case CAVP_TCFB8:
    return encrypt ? TC_DES_CFB8_encrypt(ctx, (TC_buffer){buf, len})
                   : TC_DES_CFB8_decrypt(ctx, (TC_buffer){buf, len});
  case CAVP_TCFB64:
    return encrypt ? TC_DES_CFB64_encrypt(ctx, (TC_buffer){buf, len})
                   : TC_DES_CFB64_decrypt(ctx, (TC_buffer){buf, len});
  default: /* CAVP_TOFB */
    return TC_DES_OFB_crypt(ctx, (TC_buffer){buf, len});
  }
}

/* Apply the mode to buf in place. len is bytes (bits for CAVP_TCFB1). IV
 * modes need an explicit IV, so a record without one runs under an explicit
 * all-zero IV. */
static TC_status cavp_apply(int mode, int encrypt, const uint8_t key[24], const uint8_t* iv,
                            int have_iv, uint8_t* buf, size_t len)
{
  static const uint8_t zero_iv[TC_DES_BLOCKLEN] = {0};
  struct TC_DES_ctx ctx;
  TC_status status = TC_DES_init(&ctx, (TC_bytes){key, 24});
  size_t i;

  if (status == TC_OK && mode == CAVP_TECB) {
    for (i = 0; status == TC_OK && i < len; i += TC_DES_BLOCKLEN)
      status = encrypt ? TC_DES_ECB_encrypt(&ctx, (TC_buffer){buf + i, TC_DES_BLOCKLEN})
                       : TC_DES_ECB_decrypt(&ctx, (TC_buffer){buf + i, TC_DES_BLOCKLEN});
  } else if (status == TC_OK) {
    status = TC_DES_set_iv(&ctx, (TC_bytes){have_iv ? iv : zero_iv, TC_DES_BLOCKLEN});
    if (status == TC_OK)
      status = cavp_apply_iv_mode(&ctx, mode, encrypt, buf, len);
  }
  TC_DES_ctx_clear(&ctx);
  return status;
}

static int cavp_standard_case(int mode, const char* file, int encrypt, const struct cavp_record* r)
{
  uint8_t buf[CAVP_MAX_DATA];
  const uint8_t* input = encrypt ? r->pt : r->ct;
  const uint8_t* expected = encrypt ? r->ct : r->pt;
  size_t in_len = encrypt ? r->pt_len : r->ct_len;
  size_t out_len = encrypt ? r->ct_len : r->pt_len;
  size_t cmp_bytes = (mode == CAVP_TCFB1) ? (out_len + 7) / 8 : out_len;

  if (in_len != out_len || cmp_bytes > sizeof(buf)) {
    fprintf(stderr, "CAVP malformed: %s Count=%ld\n", file, r->count);
    return 0;
  }
  memcpy(buf, input, (mode == CAVP_TCFB1) ? (in_len + 7) / 8 : in_len);
  if (cavp_apply(mode, encrypt, r->key, r->iv, r->have_iv, buf, in_len) != TC_OK) {
    fprintf(stderr, "CAVP mode error: %s Count=%ld\n", file, r->count);
    return 0;
  }
  if (memcmp(buf, expected, cmp_bytes) != 0) {
    fprintf(stderr, "CAVP failure: %s Count=%ld [%s]\n", file, r->count,
            encrypt ? "ENCRYPT" : "DECRYPT");
    tc_cavp_print_bytes("expected", expected, cmp_bytes);
    tc_cavp_print_bytes("actual  ", buf, cmp_bytes);
    return 0;
  }
  return 1;
}

/* ------------------------------------------------------------------------- */
/* Monte Carlo Test (NIST SP 800-20)                                         */
/* ------------------------------------------------------------------------- */

#define MCT_INNER 10000

/* Rolling history of the last 192 output bits (newest at hist[23] LSB end),
   used for the per-round key updates. */
static void mct_hist_push_block(uint8_t hist[24], const uint8_t block[8])
{
  memmove(hist, hist + 8, 16);
  memcpy(hist + 16, block, 8);
}

static void mct_hist_push_byte(uint8_t hist[24], uint8_t b)
{
  memmove(hist, hist + 1, 23);
  hist[23] = b;
}

static void mct_hist_push_bit(uint8_t hist[24], uint8_t bit)
{
  int i;
  for (i = 0; i < 23; i++)
    hist[i] = (uint8_t)((hist[i] << 1) | (hist[i + 1] >> 7));
  hist[23] = (uint8_t)((hist[23] << 1) | (bit & 1U));
}

static void mct_shift_iv_byte(uint8_t iv[8], uint8_t b)
{
  memmove(iv, iv + 1, 7);
  iv[7] = b;
}

static void mct_shift_iv_bit(uint8_t iv[8], uint8_t bit)
{
  int i;
  for (i = 0; i < 7; i++)
    iv[i] = (uint8_t)((iv[i] << 1) | (iv[i + 1] >> 7));
  iv[7] = (uint8_t)((iv[7] << 1) | (bit & 1U));
}

static void mct_set_odd_parity(uint8_t* key, size_t len)
{
  size_t i;
  for (i = 0; i < len; i++) {
    uint8_t b = key[i] >> 1;
    uint8_t parity = 0;
    while (b) {
      parity ^= b & 1U;
      b >>= 1;
    }
    key[i] = (uint8_t)((key[i] & 0xFEU) | (parity ^ 1U));
  }
}

/*
 * One MCT outer round: 10,000 inner iterations (SP 800-20 / CAVS rules,
 * verified against the NIST sample and intermediate-values files).
 *
 * Inner chaining per mode ("cur" is the running input, one block / byte / bit):
 *   TECB    enc: C=E(P);           P'=C            dec: mirrored
 *   TCBC    enc: C=E(P^CV);        P'=CV;   CV'=C  dec: P=D(C)^CV; CV'=C; C'=P
 *   TOFB    e/d: O=E(FB); R=in^O;  in'=FB;  FB'=O
 *   TCFB*   enc: O=E(CV); C=in^O;  in'=lead(CV); CV'=shift(CV,C)
 *           dec: O=E(CV); P=in^O;  CV'=shift(CV,in); in'=lead(O)
 * where lead() is the leading block/byte/bit of the register.
 *
 * After the loop, "cur" and the feedback register are already the next
 * round's text and IV -- except TOFB, whose next text is text0 ^ O[9998].
 *
 * Key update: K1 ^= last 64 output bits, K2 ^= the 64 before those,
 * K3 ^= the 64 before those (3-key) or the last 64 (2-key/1-key), then
 * restore odd parity.
 *
 * state->text/iv/key are updated in place; the round output (the value the
 * .rsp file records as CIPHERTEXT/PLAINTEXT) is written to result.
 */
struct mct_state {
  uint8_t key[24];
  uint8_t iv[8];   /* unused for TECB */
  uint8_t text[8]; /* block; byte in text[0]; bit in text[0] bit 7 */
};

static void mct_round(int mode, int encrypt, struct mct_state* st, uint8_t result[8])
{
  struct TC_DES_ctx ctx;
  uint8_t hist[24];
  uint8_t cur[8], cv[8], tmp[8], text0[8], last_ks[8];
  int j;

  TC_DES_init(&ctx, (TC_bytes){st->key, 24});
  memset(hist, 0, sizeof(hist));
  memcpy(cur, st->text, 8);
  memcpy(cv, st->iv, 8);
  memcpy(text0, st->text, 8);
  memset(last_ks, 0, sizeof(last_ks));

  for (j = 0; j < MCT_INNER; j++) {
    switch (mode) {
    case CAVP_TECB:
      if (encrypt)
        TC_DES_ECB_encrypt(&ctx, (TC_buffer){cur, TC_DES_BLOCKLEN});
      else
        TC_DES_ECB_decrypt(&ctx, (TC_buffer){cur, TC_DES_BLOCKLEN});
      mct_hist_push_block(hist, cur);
      break;

    case CAVP_TCBC:
      if (encrypt) {
        uint8_t k;
        for (k = 0; k < 8; k++)
          tmp[k] = (uint8_t)(cur[k] ^ cv[k]);
        TC_DES_ECB_encrypt(&ctx, (TC_buffer){tmp, TC_DES_BLOCKLEN});
        mct_hist_push_block(hist, tmp);
        memcpy(cur, cv, 8); /* P' = CV */
        memcpy(cv, tmp, 8);
      } else {
        uint8_t k;
        memcpy(tmp, cur, 8);
        TC_DES_ECB_decrypt(&ctx, (TC_buffer){tmp, TC_DES_BLOCKLEN});
        for (k = 0; k < 8; k++)
          tmp[k] ^= cv[k];
        mct_hist_push_block(hist, tmp);
        memcpy(cv, cur, 8);  /* CV' = C */
        memcpy(cur, tmp, 8); /* C' = P */
      }
      break;

    case CAVP_TOFB: {
      uint8_t k;
      memcpy(tmp, cv, 8); /* cv doubles as the OFB feedback register */
      TC_DES_ECB_encrypt(&ctx, (TC_buffer){tmp, TC_DES_BLOCKLEN}); /* O = E(FB) */
      for (k = 0; k < 8; k++)
        last_ks[k] = (uint8_t)(cur[k] ^ tmp[k]); /* R = in ^ O (reuse) */
      mct_hist_push_block(hist, last_ks);
      memcpy(cur, cv, 8); /* in' = FB */
      memcpy(cv, tmp, 8); /* FB' = O */
      break;
    }

    case CAVP_TCFB64: {
      uint8_t k;
      memcpy(tmp, cv, 8);
      TC_DES_ECB_encrypt(&ctx, (TC_buffer){tmp, TC_DES_BLOCKLEN}); /* O = E(CV) */
      for (k = 0; k < 8; k++)
        tmp[k] ^= cur[k]; /* R = in ^ O; O = R ^ in later if needed */
      mct_hist_push_block(hist, tmp);
      if (encrypt) {
        memcpy(last_ks, cv, 8);  /* remember CV for in' */
        memcpy(cv, tmp, 8);      /* CV' = C */
        memcpy(cur, last_ks, 8); /* in' = CV */
      } else {
        uint8_t o[8];
        for (k = 0; k < 8; k++)
          o[k] = (uint8_t)(tmp[k] ^ cur[k]); /* recover keystream */
        memcpy(cv, cur, 8);                  /* CV' = C */
        memcpy(cur, o, 8);                   /* in' = O */
      }
      break;
    }

    case CAVP_TCFB8: {
      uint8_t o, res, in = cur[0];
      memcpy(tmp, cv, 8);
      TC_DES_ECB_encrypt(&ctx, (TC_buffer){tmp, TC_DES_BLOCKLEN});
      o = tmp[0];
      res = (uint8_t)(in ^ o);
      mct_hist_push_byte(hist, res);
      if (encrypt) {
        cur[0] = cv[0]; /* in' = lead(CV) */
        mct_shift_iv_byte(cv, res);
      } else {
        mct_shift_iv_byte(cv, in);
        cur[0] = o; /* in' = keystream byte */
      }
      result[0] = res;
      break;
    }

    default: /* CAVP_TCFB1 */
    {
      uint8_t o, res, in = (uint8_t)(cur[0] >> 7);
      memcpy(tmp, cv, 8);
      TC_DES_ECB_encrypt(&ctx, (TC_buffer){tmp, TC_DES_BLOCKLEN});
      o = (uint8_t)(tmp[0] >> 7);
      res = (uint8_t)(in ^ o);
      mct_hist_push_bit(hist, res);
      if (encrypt) {
        cur[0] = (uint8_t)((cv[0] >> 7) << 7); /* in' = lead(CV) */
        mct_shift_iv_bit(cv, res);
      } else {
        mct_shift_iv_bit(cv, in);
        cur[0] = (uint8_t)(o << 7); /* in' = keystream bit */
      }
      result[0] = (uint8_t)(res << 7);
      break;
    }
    }
  }

  /* Round output = the last 64 output bits */
  if (mode == CAVP_TCFB8)
    result[0] = hist[23];
  else if (mode != CAVP_TCFB1)
    memcpy(result, hist + 16, 8);
  else
    result[0] = (uint8_t)((hist[23] & 1U) << 7);

  /* Next-round text and IV */
  if (mode == CAVP_TOFB) {
    uint8_t k;
    for (k = 0; k < 8; k++)
      st->text[k] = (uint8_t)(text0[k] ^ cur[k]); /* cur = O[9998] here */
  } else {
    memcpy(st->text, cur, 8);
  }
  memcpy(st->iv, cv, 8);

  /* Key update with odd-parity restoration */
  {
    int two_key = (memcmp(st->key, st->key + 16, 8) == 0);
    int one_key = two_key && (memcmp(st->key, st->key + 8, 8) == 0);
    uint8_t k;
    for (k = 0; k < 8; k++) {
      st->key[k] ^= hist[16 + k];
      st->key[8 + k] ^= one_key ? hist[16 + k] : hist[8 + k];
      st->key[16 + k] ^= (two_key || one_key) ? hist[16 + k] : hist[k];
    }
    mct_set_odd_parity(st->key, 24);
  }
}

/* ------------------------------------------------------------------------- */
/* File driver                                                               */
/* ------------------------------------------------------------------------- */

struct mct_chain {
  struct mct_state st;
  int active;
};

static int cavp_mct_case(int mode, const char* file, int encrypt, const struct cavp_record* r,
                         struct mct_chain* chain)
{
  const uint8_t* input = encrypt ? r->pt : r->ct;
  const uint8_t* expected = encrypt ? r->ct : r->pt;
  size_t cmp = (mode == CAVP_TCFB1 || mode == CAVP_TCFB8) ? 1 : 8;
  uint8_t result[8];

  if (!chain->active) {
    memcpy(chain->st.key, r->key, 24);
    memcpy(chain->st.iv, r->have_iv ? r->iv : (const uint8_t*)"\0\0\0\0\0\0\0\0", 8);
    memset(chain->st.text, 0, 8);
    memcpy(chain->st.text, input, cmp);
    chain->active = 1;
  } else {
    /* Our computed chain state must reproduce the recorded case inputs */
    if (memcmp(chain->st.key, r->key, 24) != 0 ||
        (r->have_iv && memcmp(chain->st.iv, r->iv, 8) != 0) ||
        memcmp(chain->st.text, input, cmp) != 0) {
      fprintf(stderr, "CAVP MCT chain mismatch: %s Count=%ld [%s]\n", file, r->count,
              encrypt ? "ENCRYPT" : "DECRYPT");
      tc_cavp_print_bytes("state key ", chain->st.key, 24);
      tc_cavp_print_bytes("record key", r->key, 24);
      if (r->have_iv) {
        tc_cavp_print_bytes("state iv  ", chain->st.iv, 8);
        tc_cavp_print_bytes("record iv ", r->iv, 8);
      }
      tc_cavp_print_bytes("state txt ", chain->st.text, cmp);
      tc_cavp_print_bytes("record txt", input, cmp);
      chain->active = 0;
      return 0;
    }
  }

  mct_round(mode, encrypt, &chain->st, result);
  if (memcmp(result, expected, cmp) != 0) {
    fprintf(stderr, "CAVP MCT failure: %s Count=%ld [%s]\n", file, r->count,
            encrypt ? "ENCRYPT" : "DECRYPT");
    tc_cavp_print_bytes("expected", expected, cmp);
    tc_cavp_print_bytes("actual  ", result, cmp);
    chain->active = 0;
    return 0;
  }
  return 1;
}

/* CAVS 11.1 KAT/MCT and 18.0 MMT repeat these files for each mode.
 * The two-key MMT and MCT groups contain only decryption cases. */
static const char* const mode_names[] = {"TECB", "TCBC", "TCFB1", "TCFB8", "TCFB64", "TOFB"};

struct cavp_set {
  enum cavp_suite suite;
  const char* suffix;
  long encrypt;
  long decrypt;
};

static const struct cavp_set sets[] = {
    {CAVP_KAT, "invperm", 64, 64}, {CAVP_KAT, "permop", 32, 32},  {CAVP_KAT, "subtab", 19, 19},
    {CAVP_KAT, "varkey", 56, 56},  {CAVP_KAT, "vartext", 64, 64}, {CAVP_MMT, "MMT2", 0, 10},
    {CAVP_MMT, "MMT3", 10, 10},    {CAVP_MCT, "Monte2", 0, 400},  {CAVP_MCT, "Monte3", 400, 400}};

static int cavp_run_file(int mode, const struct cavp_set* set)
{
  static const char* const subdirs[] = {"kat", "mmt", "mct"};
  char relative[512];
  char line[512];
  tc_cavp_reader reader;
  tc_cavp_event event;
  struct cavp_record rec = {.count = -1};
  struct mct_chain chain;
  int bitmode = (mode == CAVP_TCFB1);
  int encrypt = -1;
  int ok = 1;
  long encrypted = 0, decrypted = 0;

  snprintf(relative, sizeof relative, "%s/%s%s.rsp", subdirs[set->suite], mode_names[mode],
           set->suffix);
  if (!tc_cavp_open(&reader, CAVP_VECTOR_DIR, relative, line, sizeof line)) {
    fprintf(stderr, "CAVP file not found: %s/%s\n", CAVP_VECTOR_DIR, relative);
    return 0;
  }

  chain.active = 0;

  while ((event = tc_cavp_next(&reader)) != TC_CAVP_END) {
    const char* v = reader.value;
    int n;

    if (event == TC_CAVP_FAILURE) {
      ok = 0;
      break;
    }
    if (event == TC_CAVP_HEADER) {
      encrypt = tc_cavp_is(&reader, "ENCRYPT");
      if (rec.count >= 0 || (!encrypt && !tc_cavp_is(&reader, "DECRYPT"))) {
        fprintf(stderr, "CAVP invalid section in %s at line %lu\n", relative, reader.line_number);
        ok = 0;
        break;
      }
      chain.active = 0;
      continue;
    }
    if (event != TC_CAVP_FIELD)
      continue;

    if (tc_cavp_is(&reader, "COUNT")) {
      char expected[32];
      long next = encrypt ? encrypted : decrypted;
      snprintf(expected, sizeof expected, "%ld", next);
      if (encrypt < 0 || rec.count >= 0 || strcmp(v, expected) != 0) {
        fprintf(stderr, "CAVP invalid COUNT in %s at line %lu\n", relative, reader.line_number);
        ok = 0;
        break;
      }
      rec = (struct cavp_record){.count = next};
      continue;
    }
    if (rec.count < 0) {
      ok = 0;
      break;
    }
    if (tc_cavp_is(&reader, "KEYs")) {
      if (tc_test_hex(v, rec.key, 8) != 8) {
        ok = 0;
        break;
      }
      memcpy(rec.key + 8, rec.key, 8);
      memcpy(rec.key + 16, rec.key, 8);
      rec.have_key = 1;
      continue;
    }
    if (tc_cavp_is(&reader, "KEY1")) {
      ok &= tc_test_hex(v, rec.key, 8) == 8;
      rec.have_key = 1;
      continue;
    }
    if (tc_cavp_is(&reader, "KEY2")) {
      ok &= tc_test_hex(v, rec.key + 8, 8) == 8;
      continue;
    }
    if (tc_cavp_is(&reader, "KEY3")) {
      ok &= tc_test_hex(v, rec.key + 16, 8) == 8;
      continue;
    }
    if (tc_cavp_is(&reader, "IV")) {
      ok &= tc_test_hex(v, rec.iv, 8) == 8;
      rec.have_iv = 1;
      continue;
    }
    if (tc_cavp_is(&reader, "PLAINTEXT")) {
      n = bitmode ? cavp_parse_bits(v, rec.pt, sizeof(rec.pt))
                  : (int)tc_test_hex(v, rec.pt, sizeof(rec.pt));
      if (n < 0) {
        ok = 0;
        break;
      }
      rec.pt_len = (size_t)n;
      rec.have_pt = 1;
    } else if (tc_cavp_is(&reader, "CIPHERTEXT")) {
      n = bitmode ? cavp_parse_bits(v, rec.ct, sizeof(rec.ct))
                  : (int)tc_test_hex(v, rec.ct, sizeof(rec.ct));
      if (n < 0) {
        ok = 0;
        break;
      }
      rec.ct_len = (size_t)n;
      rec.have_ct = 1;
    } else {
      continue;
    }

    /* A case is complete once both payload fields have been read */
    if (rec.have_pt && rec.have_ct && rec.have_key) {
      if (set->suite == CAVP_MCT)
        ok &= cavp_mct_case(mode, relative, encrypt, &rec, &chain);
      else
        ok &= cavp_standard_case(mode, relative, encrypt, &rec);
      if (encrypt)
        ++encrypted;
      else
        ++decrypted;
      rec.count = -1;
    }
  }

  tc_cavp_close(&reader);
  if (rec.count >= 0) {
    fprintf(stderr, "CAVP unfinished COUNT %ld in %s\n", rec.count, relative);
    return 0;
  }
  if (encrypted != set->encrypt || decrypted != set->decrypt) {
    fprintf(stderr, "CAVP incomplete %s: ENCRYPT %ld/%ld, DECRYPT %ld/%ld\n", relative, encrypted,
            set->encrypt, decrypted, set->decrypt);
    return 0;
  }
  return ok;
}

static MunitResult cavp_run_group(enum cavp_suite suite, int selected_mode)
{
  size_t ran = 0;
  int failures = 0;
  for (int mode = CAVP_TECB; mode <= CAVP_TOFB; ++mode) {
    if (selected_mode >= 0 && mode != selected_mode)
      continue;
    for (size_t i = 0; i < sizeof sets / sizeof sets[0]; ++i) {
      if (sets[i].suite == suite) {
        failures += !cavp_run_file(mode, &sets[i]);
        ++ran;
      }
    }
  }
  munit_assert_size(ran, ==, suite == CAVP_KAT ? 30 : suite == CAVP_MMT ? 12 : 2);
  munit_assert_int(failures, ==, 0);
  return MUNIT_OK;
}

TC_TEST_SHARED(test_cavp_kat)
{
  return cavp_run_group(CAVP_KAT, -1);
}

TC_TEST_SHARED(test_cavp_mmt)
{
  return cavp_run_group(CAVP_MMT, -1);
}

#define TC_DES_CAVP_MCT_TEST(name, mode)                                                           \
  TC_TEST_SHARED(test_cavp_mct_##name)                                                             \
  {                                                                                                \
    return cavp_run_group(CAVP_MCT, mode);                                                         \
  }

TC_DES_CAVP_MCT_TEST(ecb, CAVP_TECB)
TC_DES_CAVP_MCT_TEST(cbc, CAVP_TCBC)
TC_DES_CAVP_MCT_TEST(cfb1, CAVP_TCFB1)
TC_DES_CAVP_MCT_TEST(cfb8, CAVP_TCFB8)
TC_DES_CAVP_MCT_TEST(cfb64, CAVP_TCFB64)
TC_DES_CAVP_MCT_TEST(ofb, CAVP_TOFB)

#undef TC_DES_CAVP_MCT_TEST

#endif /* TC_DES_CAVP */
