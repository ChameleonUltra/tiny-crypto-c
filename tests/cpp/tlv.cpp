/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/tlv.hpp>
#include "doctest.h"

namespace tlv = tiny_crypto::tlv;

TEST_CASE("TLV encoding sizes a definite element and leaves short output intact")
{
  const uint8_t tag[] = {4};
  const uint8_t value[] = {42, 43};
  uint8_t output[] = {1, 2, 3, 4};
  size_t size = 0;
  REQUIRE(tlv::encoded_size({tag, 1}, sizeof value, TC_TLV_DER, size) == TC_TLV_OK);
  REQUIRE(size == sizeof output);
  size_t written = 7;
  CHECK(tlv::encode({tag, 1}, {value, 2}, TC_TLV_DER, {output, size - 1}, written) == TC_TLV_LIMIT);
  CHECK(written == 7);
  for (size_t i = 0; i < size; ++i)
    CHECK(output[i] == i + 1);
  REQUIRE(tlv::encode({tag, 1}, {value, 2}, TC_TLV_DER, {output, size}, written) == TC_TLV_OK);
  CHECK(written == size);
  CHECK(output[0] == 4);
  CHECK(output[1] == 2);
  CHECK(output[2] == 42);
  CHECK(output[3] == 43);
}

TEST_CASE("TLV prefix readers distinguish a complete header, value and tree")
{
  const uint8_t input[] = {0x30, 3, 4, 1, 42, 5, 0};
  const TC_TLV_limits limits{sizeof input, sizeof input, 3, 1};
  TC_TLV_header header{};
  REQUIRE(tlv::read_header({input, 2}, TC_TLV_DER, limits, header) == TC_TLV_OK);
  CHECK(header.length == 3);
  TC_TLV_element item{};
  CHECK(tlv::read({input, 2}, TC_TLV_DER, limits, item) == TC_TLV_MORE);
  REQUIRE(tlv::read({input, sizeof input}, TC_TLV_DER, limits, item) == TC_TLV_OK);
  CHECK(item.encoded.length == 5);
  CHECK(item.value.data == input + 2);
  const uint8_t ber[] = {0x30, 0x80, 4, 1, 42, 0, 0};
  const TC_bytes encoded{ber, sizeof ber};
  CHECK(tlv::read(encoded, TC_TLV_BER, limits, item) == TC_TLV_UNSUPPORTED);
  CHECK(tlv::read_tree(encoded, TC_TLV_BER, limits, {}, item) == TC_TLV_LIMIT);
  CHECK(item.value.data == input + 2);
  TC_TLV_frame frames[1];
  REQUIRE(tlv::read_tree(encoded, TC_TLV_BER, limits, tlv::make_frames(frames), item) == TC_TLV_OK);
  CHECK(item.encoded.length == sizeof ber);
  CHECK(item.value.data == ber + 2);
  CHECK(item.value.length == 3);
}

namespace {
void count_values(void* context, const TC_TLV_event* event)
{
  if (event->kind == TC_TLV_VALUE)
    *static_cast<size_t*>(context) += event->bytes.length;
}
} // namespace

TEST_CASE("TLV walks and streams share framing limits and borrow caller frames")
{
  const uint8_t data[] = {0x30, 4, 4, 2, 42, 43};
  const TC_TLV_limits limits{sizeof data, sizeof data, 2, 1};
  TC_TLV_frame frames[1];
  const auto scratch = tlv::make_frames(frames);
  size_t seen = 0;
  REQUIRE(tlv::walk({data, sizeof data}, TC_TLV_DER, limits, scratch, count_values, &seen) ==
          TC_TLV_OK);
  CHECK(seen == 2);
  CHECK(tlv::walk({data, 5}, TC_TLV_DER, limits, scratch) == TC_TLV_INVALID);

  tiny_crypto::TLVStream stream;
  CHECK(stream.finish() == TC_TLV_ARGUMENT);
  REQUIRE(stream.init(TC_TLV_DER, limits, scratch) == TC_TLV_OK);
  seen = 0;
  CHECK(stream.feed({data, 5}, count_values, &seen) == TC_TLV_MORE);
  CHECK(stream.feed({data + 5, 1}, count_values, &seen) == TC_TLV_OK);
  CHECK(stream.finish() == TC_TLV_OK);
  CHECK(seen == 2);
  CHECK(stream.feed({}) == TC_TLV_ARGUMENT);
  REQUIRE(stream.init(TC_TLV_DER, limits, scratch) == TC_TLV_OK);
  CHECK(stream.feed({data, 5}) == TC_TLV_MORE);
  CHECK(stream.finish() == TC_TLV_INVALID);
  CHECK(stream.feed({data + 5, 1}) == TC_TLV_INVALID);
  CHECK(stream.init(TC_TLV_DER, limits, {nullptr, 1}) == TC_TLV_ARGUMENT);
  CHECK(stream.feed({}) == TC_TLV_ARGUMENT);
  CHECK(stream.finish() == TC_TLV_ARGUMENT);
}

TEST_CASE("TLV reader borrows input and reports incomplete values")
{
  const uint8_t bytes[] = {4, 1, 42};
  const TC_TLV_limits limits = {32, 16, 4, 2};
  tiny_crypto::TLVReader reader;
  TC_TLV_element element;
  CHECK(reader.next(element) == TC_TLV_ARGUMENT);
  CHECK(reader.init(bytes, TC_TLV_DER, limits) == TC_TLV_OK);
  CHECK(reader.next(element) == TC_TLV_OK);
  CHECK(element.value.data == bytes + 2);
  CHECK(reader.next(element) == TC_TLV_END);
  CHECK(reader.init(TC_bytes{bytes, 2}, TC_TLV_DER, limits) == TC_TLV_OK);
  CHECK(reader.next(element) == TC_TLV_MORE);
}

TEST_CASE("A failed re-init leaves the TLV reader unusable")
{
  const uint8_t bytes[] = {4, 1, 42, 4, 1, 43};
  const TC_TLV_limits limits = {32, 16, 4, 2};
  tiny_crypto::TLVReader reader;
  TC_TLV_element element;
  CHECK(reader.init(bytes, TC_TLV_DER, limits) == TC_TLV_OK);
  CHECK(reader.next(element) == TC_TLV_OK);
  CHECK(reader.init(TC_bytes{NULL, 3}, TC_TLV_DER, limits) != TC_TLV_OK);
  CHECK(reader.next(element) == TC_TLV_ARGUMENT);
}

TEST_CASE("A child TLV reader rejects padding inside a template")
{
  const uint8_t bytes[] = {0, 0x70, 2, 4, 0, 0xff, 0x70, 3, 0, 4, 0};
  const TC_TLV_limits limits = {32, 16, 8, 2};
  tiny_crypto::TLVReader root, child, unready;
  TC_TLV_element element = TC_TLV_element(), inner = TC_TLV_element();
  CHECK(child.init_child(unready, element) == TC_TLV_ARGUMENT);
  CHECK(root.init(TC_bytes{bytes, sizeof bytes}, TC_TLV_ISO7816_PAD_ZERO_FF, limits) == TC_TLV_OK);
  REQUIRE(root.next(element) == TC_TLV_OK);
  CHECK(child.init_child(root, element) == TC_TLV_OK);
  CHECK(child.next(inner) == TC_TLV_OK);
  CHECK(inner.encoded.data == bytes + 3);
  CHECK(child.next(inner) == TC_TLV_END);
  REQUIRE(root.next(element) == TC_TLV_OK);
  CHECK(child.init_child(root, element) == TC_TLV_OK);
  CHECK(child.next(inner) == TC_TLV_INVALID);
  CHECK(root.next(element) == TC_TLV_END);
}

TEST_CASE("A TLV reader can descend into its own element")
{
  const uint8_t bytes[] = {0x30, 3, 4, 1, 42};
  const TC_TLV_limits limits = {32, 16, 8, 2};
  tiny_crypto::TLVReader reader;
  TC_TLV_element element = TC_TLV_element();
  REQUIRE(reader.init(bytes, TC_TLV_DER, limits) == TC_TLV_OK);
  REQUIRE(reader.next(element) == TC_TLV_OK);
  CHECK(reader.init_child(reader, element) == TC_TLV_OK);
  REQUIRE(reader.next(element) == TC_TLV_OK);
  CHECK(element.value.data == bytes + 4);
  CHECK(reader.next(element) == TC_TLV_END);
}

TEST_CASE("TLV children require a definite constructed element from the parent input")
{
  const uint8_t bytes[] = {0x30, 0, 4, 2, 2, 0};
  const uint8_t foreign[] = {0x30, 0};
  const TC_TLV_limits limits = {32, 16, 8, 2};
  tiny_crypto::TLVReader root, other, child;
  TC_TLV_element element;
  REQUIRE(root.init(bytes, TC_TLV_DER, limits) == TC_TLV_OK);
  REQUIRE(other.init(foreign, TC_TLV_DER, limits) == TC_TLV_OK);
  REQUIRE(other.next(element) == TC_TLV_OK);
  CHECK(child.init_child(root, element) == TC_TLV_ARGUMENT);
  REQUIRE(root.next(element) == TC_TLV_OK);
  REQUIRE(child.init_child(root, element) == TC_TLV_OK);
  CHECK(child.next(element) == TC_TLV_END);
  REQUIRE(root.next(element) == TC_TLV_OK);
  CHECK(child.init_child(root, element) == TC_TLV_ARGUMENT);
  CHECK(child.next(element) == TC_TLV_ARGUMENT);

#if TC_TLV_ENABLE_BER
  const uint8_t indefinite[] = {0x30, 0x80, 0, 0};
  TC_TLV_frame frame;
  REQUIRE(root.init(indefinite, TC_TLV_BER, limits) == TC_TLV_OK);
  REQUIRE(TC_TLV_read_tree(TC_bytes{indefinite, sizeof indefinite}, TC_TLV_BER, &limits,
                           TC_TLV_frames{&frame, 1}, &element) == TC_TLV_OK);
  CHECK(child.init_child(root, element) == TC_TLV_ARGUMENT);
#endif
}

TEST_CASE("A failed init_child leaves a populated TLV reader unusable")
{
  const uint8_t bytes[] = {0x30, 6, 4, 1, 42, 4, 1, 43, 0x30, 3, 4, 1, 44};
  const uint8_t foreign[] = {0x30, 3, 4, 1, 45};
  const TC_TLV_limits limits = {32, 16, 8, 2};
  tiny_crypto::TLVReader root, other, child;
  TC_TLV_element first = TC_TLV_element(), second = TC_TLV_element();
  TC_TLV_element outside = TC_TLV_element(), inner = TC_TLV_element();
  REQUIRE(root.init(bytes, TC_TLV_DER, limits) == TC_TLV_OK);
  REQUIRE(root.next(first) == TC_TLV_OK);
  REQUIRE(root.next(second) == TC_TLV_OK);
  REQUIRE(other.init(foreign, TC_TLV_DER, limits) == TC_TLV_OK);
  REQUIRE(other.next(outside) == TC_TLV_OK);
  REQUIRE(child.init_child(root, first) == TC_TLV_OK);
  REQUIRE(child.next(inner) == TC_TLV_OK);
  CHECK(inner.value.data == bytes + 4);
  /* The child still has an unread sibling. An element outside the parent
   * fails, and the child must not resume at its old position. */
  CHECK(child.init_child(root, outside) == TC_TLV_ARGUMENT);
  CHECK(child.next(inner) == TC_TLV_ARGUMENT);
  CHECK(inner.value.data == bytes + 4);
  REQUIRE(child.init_child(root, second) == TC_TLV_OK);
  REQUIRE(child.next(inner) == TC_TLV_OK);
  CHECK(inner.value.data == bytes + 12);
  CHECK(child.next(inner) == TC_TLV_END);
}

TEST_CASE("A copied TLV reader continues from the saved position")
{
  const uint8_t bytes[] = {4, 1, 42, 4, 1, 43, 4, 1, 44};
  const TC_TLV_limits limits = {32, 16, 8, 2};
  tiny_crypto::TLVReader reader;
  TC_TLV_element element = TC_TLV_element();
  REQUIRE(reader.init(bytes, TC_TLV_DER, limits) == TC_TLV_OK);
  REQUIRE(reader.next(element) == TC_TLV_OK);
  tiny_crypto::TLVReader saved(reader);
  REQUIRE(reader.next(element) == TC_TLV_OK);
  REQUIRE(reader.next(element) == TC_TLV_OK);
  CHECK(element.value.data == bytes + 8);
  CHECK(reader.next(element) == TC_TLV_END);
  /* The copy kept its own cursor at the second element. */
  REQUIRE(saved.next(element) == TC_TLV_OK);
  CHECK(element.value.data == bytes + 5);
  /* Assignment restores a saved position over a finished reader. */
  reader = saved;
  REQUIRE(reader.next(element) == TC_TLV_OK);
  CHECK(element.value.data == bytes + 8);
  REQUIRE(saved.next(element) == TC_TLV_OK);
  CHECK(element.value.data == bytes + 8);
  CHECK(saved.next(element) == TC_TLV_END);
}
