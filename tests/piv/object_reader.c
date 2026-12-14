/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/piv_cvc.h>
#include <tiny_crypto/piv_chuid.h>
#include <tiny_crypto/piv_printed.h>
#include <tiny_crypto/piv_card_objects.h>
#include <tiny_crypto/piv_discovery.h>
#include <tiny_crypto/cms.h>
#include <tiny_crypto/x509.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Distinguish expected schema rejection from process and sanitizer failures. */
enum { SCHEMA_REJECTED = 3 };

static void field(const char* name, TC_bytes span)
{
  size_t i;
  printf("%s=", name);
  for (i = 0; i < span.length; ++i)
    printf("%02x", span.data[i]);
  putchar('\n');
}

int main(int argc, char** argv)
{
  uint8_t data[4096];
  size_t length, i;
  FILE* file;
  TC_PIV_CVC cvc, saved;
  TC_TLV_result result;
  /* reader CVC_FILE
   * reader printed|ccc|discovery|cms-bundle FILE
   * reader get-data|contents piv|sp800-73-4 CHUID_FILE */
  if (argc != 2 && argc != 3 && argc != 4)
    return 2;
  if (argc == 3 && strcmp(argv[1], "cms-bundle") == 0) {
    /* Read large CMS cert-bag / MasterList bundles dynamically. */
    file = fopen(argv[2], "rb");
    if (!file)
      return 2;
    if (fseek(file, 0, SEEK_END) != 0) {
      fclose(file);
      return 2;
    }
    long size = ftell(file);
    if (size <= 0 || fseek(file, 0, SEEK_SET) != 0) {
      fclose(file);
      return 2;
    }
    uint8_t* buf = malloc((size_t)size);
    if (!buf || fread(buf, 1, (size_t)size, file) != (size_t)size) {
      free(buf);
      fclose(file);
      return 2;
    }
    fclose(file);
    TC_TLV_limits limits = {(size_t)size, (size_t)size, 65536, 24};
    TC_TLV_frame frames[24];
    TC_CMS_verification_policy policy = {.envelope = TC_CMS_ENVELOPE_BER};
    TC_CMS_signed_data signed_data;
    size_t work = (size_t)size * 8u + 4096u;
    result = TC_CMS_signed_data_read((TC_bytes){buf, (size_t)size}, &policy, &limits,
                                     (TC_TLV_frames){frames, 24}, &work, &signed_data);
    if (result != TC_TLV_OK) {
      free(buf);
      fprintf(stderr, "%s: %d\n", argv[2], result);
      return 1;
    }
    printf("certificates=%zu\nsigners=%zu\n", signed_data.certificates.length,
           signed_data.signers.length);
    if (signed_data.has_content) {
      field("content_type", signed_data.content_type);
      field("content", signed_data.content);
    }
    if (signed_data.certificates.length)
      field("certificate_set", signed_data.certificates);
    free(buf);
    return 0;
  }
  file = fopen(argv[argc - 1], "rb");
  if (!file)
    return 2;
  length = fread(data, 1, sizeof data, file);
  if (ferror(file) || !feof(file)) {
    fclose(file);
    return 2;
  }
  fclose(file);
  if (argc == 3) {
    /* Give each truncated read a fully initialized output to check byte for byte. */
    if (strcmp(argv[1], "printed") == 0) {
      TC_PIV_printed printed, saved_p;
      TC_PIV_printed_encoding enc =
          (length && data[0] == 0x53) ? TC_PIV_PRINTED_CONTAINER : TC_PIV_PRINTED_CONTENTS;
      result =
          TC_PIV_printed_read((TC_bytes){data, length}, enc, TC_PIV_PRINTED_PROFILE_PIV, &printed);
      if (result != TC_TLV_OK)
        return 1;
      memset(&printed, 0xa5, sizeof printed);
      memcpy(&saved_p, &printed, sizeof saved_p);
      for (i = 0; i < length; ++i)
        if (TC_PIV_printed_read((TC_bytes){data, i}, enc, TC_PIV_PRINTED_PROFILE_PIV, &printed) ==
                TC_TLV_OK ||
            memcmp(&printed, &saved_p, sizeof printed))
          return 1;
      return 0;
    }
    if (strcmp(argv[1], "ccc") == 0) {
      TC_PIV_CCC ccc, saved_c;
      TC_PIV_container_encoding enc =
          (length && data[0] == 0x53) ? TC_PIV_CONTAINER : TC_PIV_CONTENTS;
      result = TC_PIV_CCC_read((TC_bytes){data, length}, enc, &ccc);
      if (result != TC_TLV_OK)
        return 1;
      memset(&ccc, 0xa5, sizeof ccc);
      memcpy(&saved_c, &ccc, sizeof saved_c);
      for (i = 0; i < length; ++i)
        if (TC_PIV_CCC_read((TC_bytes){data, i}, enc, &ccc) == TC_TLV_OK ||
            memcmp(&ccc, &saved_c, sizeof ccc))
          return 1;
      return 0;
    }
    if (strcmp(argv[1], "discovery") == 0) {
      TC_PIV_discovery disc, saved_d;
      result = TC_PIV_discovery_read((TC_bytes){data, length}, TC_PIV_DISCOVERY_PIV, &disc);
      if (result != TC_TLV_OK) {
        fprintf(stderr, "%s: %d\n", argv[2], result);
        return SCHEMA_REJECTED;
      }
      memset(&disc, 0xa5, sizeof disc);
      memcpy(&saved_d, &disc, sizeof saved_d);
      for (i = 0; i < length; ++i)
        if (TC_PIV_discovery_read((TC_bytes){data, i}, TC_PIV_DISCOVERY_PIV, &disc) == TC_TLV_OK ||
            memcmp(&disc, &saved_d, sizeof disc))
          return 1;
      return 0;
    }
    if (strcmp(argv[1], "spki") == 0) {
      TC_X509_public_key key;
      result = TC_X509_subject_public_key((TC_bytes){data, length}, &key);
      if (result != TC_TLV_OK) {
        fprintf(stderr, "%s: %d\n", argv[2], result);
        return 1;
      }
      printf("type=%d\nbits=%u\n", (int)key.type, key.bits);
      printf("kind=%s\n", key.type == TC_KEY_RSA       ? "rsa"
                          : key.type == TC_KEY_EC      ? "ec"
                          : key.type == TC_KEY_UNKNOWN ? "unknown"
                                                       : "other");
      field("oid", key.algorithm.oid);
      field("key", key.key);
      field("modulus", key.modulus);
      field("exponent", key.exponent);
      return 0;
    }
    return 2;
  }
  if (argc == 4) {
    TC_PIV_CHUID chuid, previous;
    TC_PIV_CHUID_encoding encoding =
        strcmp(argv[1], "contents") == 0 ? TC_PIV_CHUID_CONTENTS : TC_PIV_CHUID_CONTAINER;
    TC_PIV_CHUID_profile profile =
        strcmp(argv[2], "sp800-73-4") == 0 ? TC_CHUID_PROFILE_PIV_SP800_73_4 : TC_CHUID_PROFILE_PIV;
    result = TC_PIV_CHUID_read((TC_bytes){data, length}, encoding, profile, &chuid);
    if (result != TC_TLV_OK) {
      fprintf(stderr, "%s: %d\n", argv[3], result);
      return SCHEMA_REJECTED;
    }
    field("fascn", chuid.fascn);
    field("card_uuid", chuid.card_uuid);
    field("cardholder_uuid", chuid.cardholder_uuid);
    field("expiration", chuid.expiration);
    field("signature", chuid.signature);
    field("signed_content_0", chuid.signed_content[0]);
    field("signed_content_1", chuid.signed_content[1]);
    memcpy(&previous, &chuid, sizeof previous);
    for (i = 0; i < length; ++i) {
      if (TC_PIV_CHUID_read((TC_bytes){data, i}, encoding, profile, &chuid) == TC_TLV_OK ||
          memcmp(&chuid, &previous, sizeof chuid))
        return 1;
    }
    return 0;
  }
  result = TC_PIV_CVC_read((TC_bytes){data, length}, &cvc);
  if (result != TC_TLV_OK) {
    fprintf(stderr, "%s: %d\n", argv[1], result);
    return 1;
  }
  field("iin", cvc.issuer);
  field("subject", cvc.subject);
  field("public_key_oid", cvc.curve_oid);
  field("public_key_raw_hex", cvc.public_key);
  field("signature_oid", cvc.signature_algorithm.oid);
  field("signature_value", cvc.signature);
  field("signed_data", cvc.signed_data);
  printf("role=%02x\nkey_bits=%u\n", cvc.role, cvc.key_bits);
  memcpy(&saved, &cvc, sizeof saved);
  for (i = 0; i < length; ++i) {
    if (TC_PIV_CVC_read((TC_bytes){data, i}, &cvc) == TC_TLV_OK || memcmp(&cvc, &saved, sizeof cvc))
      return 1;
  }
  data[0] ^= 1;
  if (TC_PIV_CVC_read((TC_bytes){data, length}, &cvc) == TC_TLV_OK ||
      memcmp(&cvc, &saved, sizeof cvc))
    return 1;
  return 0;
}
