/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TC_TEST_FIXTURE_PAIR_H_
#define TC_TEST_FIXTURE_PAIR_H_

#include "munit.h"
#include <stdlib.h>

/* A partial override must never select or mix in a default fixture. */
static inline int tc_test_fixture_pair(const char* name, const char* companion, const char** value,
                                       const char** associated)
{
  *value = getenv(name);
  *associated = getenv(companion);
  if (!*value && !*associated)
    return 0;
  if (!*value || !**value || !*associated || !**associated)
    munit_errorf("Supply both %s and %s or unset both", name, companion);
  return 1;
}

#endif
