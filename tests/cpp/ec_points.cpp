/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <cstring>
#include <tiny_crypto/ec.hpp>
#include "doctest.h"
#include "../ec/point_vectors.h"

TEST_CASE("SEC 1 point operations over a mapped Brainpool base")
{
  using namespace tiny_crypto;
  const bytes base = {mapped_generator, sizeof mapped_generator};
  const bytes scalar = {terminal_private, sizeof terminal_private};
  const auto curve = TC_EC_BRAINPOOL_P256;
  ec_workspace workspace;
  TC_work_budget work = {UINT32_MAX};
  uint8_t output[65], doubled[65], two[32] = {0};
  two[31] = 2;
  REQUIRE(ec_point_multiply(curve, scalar, base, output, workspace, work) == TC_EC_OK);
  CHECK(std::memcmp(output, terminal_public, sizeof output) == 0);
  REQUIRE(ec_point_add(curve, base, base, doubled, workspace, work) == TC_EC_OK);
  REQUIRE(ec_point_multiply(curve, {two, sizeof two}, base, output, workspace, work) == TC_EC_OK);
  CHECK(std::memcmp(output, doubled, sizeof output) == 0);
  CHECK(ec_point_add(curve, base, base, {output, 64}, workspace, work) == TC_EC_LIMIT);
  work.remaining = 0;
  CHECK(ec_point_multiply(curve, scalar, base, output, workspace, work) == TC_EC_LIMIT);
}
