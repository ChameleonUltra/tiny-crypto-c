/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ec.h>
#include <tiny_crypto/hash.h>
#include <stdlib.h>

/* The signature covers the complete image. Keep the verified bytes stable through use.
 * The caller lends an exclusive workspace disjoint from all three inputs. */
static TC_result verify_image(TC_bytes trusted_key, TC_bytes image, TC_bytes signature,
                              TC_ECDSA_workspace* workspace)
{
  uint8_t digest[TC_SHA256_DIGESTLEN];
  if (!image.length)
    return TC_RESULT_INVALID;
  TC_work_budget work = {TC_EC_operation_work(TC_EC_P256, TC_EC_OPERATION_VERIFY)};
  TC_result result = TC_SHA256_digest(image, digest);
  if (result == TC_OK)
    result = TC_ECDSA_verify_digest(TC_EC_P256, trusted_key, (TC_bytes){digest, sizeof digest},
                                    signature, workspace, &work);
  TC_secure_zero(digest, sizeof digest);
  return result;
}

int main(void)
{
  /* RFC 6979 A.2.5, P-256 with SHA-256. The test key's private scalar is published.
   * Provision a separate trusted key in protected device storage for deployment. */
  static const uint8_t trusted_key[] = {
      0x04, 0x60, 0xfe, 0xd4, 0xba, 0x25, 0x5a, 0x9d, 0x31, 0xc9, 0x61, 0xeb, 0x74,
      0xc6, 0x35, 0x6d, 0x68, 0xc0, 0x49, 0xb8, 0x92, 0x3b, 0x61, 0xfa, 0x6c, 0xe6,
      0x69, 0x62, 0x2e, 0x60, 0xf2, 0x9f, 0xb6, 0x79, 0x03, 0xfe, 0x10, 0x08, 0xb8,
      0xbc, 0x99, 0xa4, 0x1a, 0xe9, 0xe9, 0x56, 0x28, 0xbc, 0x64, 0xf2, 0xf1, 0xb2,
      0x0c, 0x2d, 0x7e, 0x9f, 0x51, 0x77, 0xa3, 0xc2, 0x94, 0xd4, 0x46, 0x22, 0x99};
  static uint8_t image[] = "sample";
  static uint8_t signature[] = {0xef, 0xd4, 0x8b, 0x2a, 0xac, 0xb6, 0xa8, 0xfd, 0x11, 0x40, 0xdd,
                                0x9c, 0xd4, 0x5e, 0x81, 0xd6, 0x9d, 0x2c, 0x87, 0x7b, 0x56, 0xaa,
                                0xf9, 0x91, 0xc3, 0x4d, 0x0e, 0xa8, 0x4e, 0xaf, 0x37, 0x16, 0xf7,
                                0xcb, 0x1c, 0x94, 0x2d, 0x65, 0x7c, 0x41, 0xd4, 0x36, 0xc7, 0xa1,
                                0xb6, 0xe2, 0x9f, 0x65, 0xf3, 0xe9, 0x00, 0xdb, 0xb9, 0xaf, 0xf4,
                                0x06, 0x4d, 0xc4, 0xab, 0x2f, 0x84, 0x3a, 0xcd, 0xa8};
  static TC_ECDSA_workspace workspace;
  const TC_bytes key = {trusted_key, sizeof trusted_key};
  const TC_bytes payload = {image, sizeof image - 1};
  const TC_bytes proof = {signature, sizeof signature};

  if (verify_image(key, payload, proof, &workspace) != TC_EC_OK)
    return EXIT_FAILURE;

  image[0] ^= 1;
  if (verify_image(key, payload, proof, &workspace) != TC_EC_INVALID)
    return EXIT_FAILURE;
  image[0] ^= 1;
  signature[0] ^= 1;
  if (verify_image(key, payload, proof, &workspace) != TC_EC_INVALID)
    return EXIT_FAILURE;
  signature[0] ^= 1;
  const TC_bytes truncated = {signature, sizeof signature - 1};
  if (verify_image(key, payload, truncated, &workspace) != TC_EC_INVALID)
    return EXIT_FAILURE;
  if (verify_image(key, (TC_bytes){NULL, 0}, proof, &workspace) != TC_RESULT_INVALID)
    return EXIT_FAILURE;
  return EXIT_SUCCESS;
}
