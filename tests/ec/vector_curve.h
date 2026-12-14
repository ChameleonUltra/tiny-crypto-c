/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_TEST_EC_VECTOR_CURVE_H
#define TC_TEST_EC_VECTOR_CURVE_H

#include <tiny_crypto/ec.h>
#include "munit.h"
#include <string.h>

/* Distinguish curves that share a coordinate width. */
static TC_EC_curve vector_curve(const char* name)
{
  static const struct {
    const char* name;
    TC_EC_curve curve;
  } curves[] = {
      {"secp192r1", TC_EC_P192},
      {"secp256r1", TC_EC_P256},
      {"secp384r1", TC_EC_P384},
      {"secp521r1", TC_EC_P521},
      {"brainpoolP256r1", TC_EC_BRAINPOOL_P256},
      {"brainpoolP384r1", TC_EC_BRAINPOOL_P384},
      {"brainpoolP512r1", TC_EC_BRAINPOOL_P512},
  };
  for (size_t i = 0; i < sizeof curves / sizeof curves[0]; ++i)
    if (strcmp(name, curves[i].name) == 0) {
      munit_assert_size(TC_EC_coordinate_bytes(curves[i].curve), >, 0);
      return curves[i].curve;
    }
  munit_errorf("Unknown EC vector curve: %s", name);
}

#endif
