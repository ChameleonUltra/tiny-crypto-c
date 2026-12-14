/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "doctest.h"
#include <tiny_crypto/tiny_crypto.hpp>
#include <type_traits>

namespace ccl = tiny_crypto::twic_ccl;
using tiny_crypto::bytes;

static_assert(!std::is_copy_constructible<ccl::Reader>::value, "A reader owns one acquisition");
static_assert(!std::is_move_constructible<ccl::Slot>::value, "Slot addresses must stay stable");
static_assert(!std::is_copy_constructible<ccl::Store>::value, "The revision has one owner");
static_assert(!std::is_copy_constructible<ccl::Stream>::value, "A stream owns its callback state");

namespace {
TC_status collect(void* context, const ccl::record* row)
{
  *static_cast<ccl::record*>(context) = *row;
  return TC_OK;
}
TC_status read_key(void* context, size_t position, TC_bytes* out)
{
  if (position)
    return TC_ERROR;
  *out = *static_cast<bytes*>(context);
  return TC_OK;
}
} // namespace

TEST_CASE("TWIC CCL parses rows and carries stream limits across chunks")
{
  const uint8_t csv[] = "00000000000000000000000000000000000000000000000001,29Feb2024\n";
  const bytes input{csv, sizeof csv - 1};
  ccl::record row{};
  REQUIRE(ccl::read({csv, input.length - 1}, row) == TC_OK);
  const bytes key{row.fascn, sizeof row.fascn};
  int listed = 7;
  CHECK(ccl::contains(input, key, 0, listed) == TC_RESULT_LIMIT);
  CHECK(listed == 7);
  REQUIRE(ccl::contains(input, key, 1, listed) == TC_OK);
  CHECK(listed == 1);
  ccl::Stream stream;
  ccl::record staged{};
  REQUIRE(stream.init(input.length, 1, collect, &staged) == TC_OK);
  REQUIRE(stream.update({csv, 15}) == TC_OK);
  REQUIRE(stream.update({csv + 15, input.length - 15}) == TC_OK);
  REQUIRE(stream.finish() == TC_OK);
  CHECK(staged.year == 2024);
  CHECK(staged.fascn[24] == 1);
  REQUIRE(stream.init(input.length - 1, 1, collect, &staged) == TC_OK);
  CHECK(stream.update(input) == TC_RESULT_LIMIT);
  CHECK(stream.finish() == TC_RESULT_LIMIT);
}

TEST_CASE("TWIC CCL keeps a retired slot until the reader leaves scope")
{
  uint8_t key[TC_TWIC_CCL_FASCN_BYTES] = {};
  bytes image{key, sizeof key};
  ccl::Index index;
  REQUIRE(index.prepare({&image, 1, read_key}, 1) == TC_OK);
  int listed = 0;
  REQUIRE(index.contains(image, 1, listed) == TC_OK);
  CHECK(listed == 1);
  REQUIRE(index.from_memory(image, 1) == TC_OK);
  const ccl::metadata publication{10, 11};
  CHECK(ccl::check_freshness(publication, {12, 2, 0}) == TC_OK);
  CHECK(ccl::check_freshness(publication, {13, 2, 0}) == TC_RESULT_STALE);
  ccl::Slot first, second;
  ccl::Store store;
  {
    ccl::Reader reader;
    CHECK(store.acquire(reader) == TC_RESULT_UNAVAILABLE);
    REQUIRE(first.prepare(index, publication) == TC_OK);
    REQUIRE(store.publish(store.revision(), first) == TC_OK);
    REQUIRE(store.acquire(reader) == TC_OK);
    REQUIRE(reader.publication() != nullptr);
    CHECK(reader.publication()->published_at == 10);
    CHECK(store.acquire(reader) == TC_RESULT_ARGUMENT);
    REQUIRE(reader.contains(image, 1, listed) == TC_OK);
    CHECK(listed == 1);
    REQUIRE(second.prepare(index, {12, 12}) == TC_OK);
    CHECK(store.publish(0, second) == TC_RESULT_INVALID);
    REQUIRE(store.publish(store.revision(), second) == TC_OK);
    listed = 7;
    CHECK(reader.contains(image, 1, listed) == TC_RESULT_STALE);
    CHECK(listed == 7);
    CHECK(first.state() == TC_SNAPSHOT_RETIRED);
  }
  CHECK(first.state() == TC_SNAPSHOT_FREE);
  REQUIRE(first.prepare(index, publication) == TC_OK);
  CHECK(first.discard() == TC_OK);
  ccl::Reader current;
  REQUIRE(store.acquire(current) == TC_OK);
  REQUIRE(current.release() == TC_OK);
  CHECK(current.publication() == nullptr);
  CHECK(current.release() == TC_RESULT_ARGUMENT);
}
