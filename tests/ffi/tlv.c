/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ffi.h>
#include "test_util.h"
#include <string.h>

enum { entries = TC_FFI_TLV_LAYOUT_ENTRIES };
static const TC_FFI_limits bounds = {64, 32, 8, 4};
typedef int32_t(TC_FFI_CALL* reader)(uint32_t, TC_FFI_bytes, TC_FFI_limits, size_t*, size_t);
static const reader readers[] = {TC_FFI_tlv_header_read, TC_FFI_tlv_read, TC_FFI_tlv_read_tree};

TC_TEST(first_object)
{
  /* Application tag 33 is constructed. Its sibling starts at byte six. */
  const uint8_t data[] = {0x7f, 0x21, 3, 4, 1, 'A', 5, 0};
  const uint32_t profiles[] = {TC_FFI_TLV_DER, TC_FFI_TLV_ISO7816, TC_FFI_TLV_BER,
                               TC_FFI_TLV_ISO7816_PAD_ZERO, TC_FFI_TLV_ISO7816_PAD_ZERO_FF};
  size_t layout[entries + 1];
  layout[entries] = SIZE_MAX;
  for (size_t i = 0; i < sizeof profiles / sizeof profiles[0]; ++i) {
    for (size_t j = 0; j < sizeof readers / sizeof readers[0]; ++j) {
      const size_t expected[] = {2, 3, 33, 1, 1, 0, 3, j ? 6 : 0};
      const TC_FFI_bytes input = {data, j ? sizeof data : 3};
      munit_assert_int(readers[j](profiles[i], input, bounds, layout, entries + 1), ==, TC_FFI_OK);
      munit_assert_memory_equal(sizeof expected, layout, expected);
      munit_assert_size(layout[entries], ==, SIZE_MAX);
    }
  }
  const TC_FFI_bytes rest = {data + layout[7], sizeof data - layout[7]};
  const size_t sibling[] = {1, 2, 5, 0, 0, 0, 0, 2};
  munit_assert_int(TC_FFI_tlv_read(TC_FFI_TLV_DER, rest, bounds, layout, entries), ==, TC_FFI_OK);
  munit_assert_memory_equal(sizeof sibling, layout, sibling);
  /* DER requires the shortest length. The same prefix is legal in ISO 7816 and BER. */
  const uint8_t long_form[] = {4, 0x81, 1, 'A'};
  const TC_FFI_bytes field = {long_form, sizeof long_form};
  const size_t long_layout[] = {1, 3, 4, 0, 0, 0, 1, 4};
  for (size_t i = 0; i < sizeof profiles / sizeof profiles[0]; ++i) {
    const int32_t status = TC_FFI_tlv_read_tree(profiles[i], field, bounds, layout, entries);
    if (profiles[i] == TC_FFI_TLV_DER)
      munit_assert_int(status, ==, TC_FFI_INVALID);
    else {
      munit_assert_int(status, ==, TC_FFI_OK);
      munit_assert_memory_equal(sizeof long_layout, layout, long_layout);
    }
  }
  return MUNIT_OK;
}

TC_TEST(constructed_boundaries)
{
  const uint8_t malformed[] = {0x30, 3, 4, 2, 'A'};
  const TC_FFI_bytes bad = {malformed, sizeof malformed};
  const uint8_t indefinite[] = {0x30, 0x80, 4, 1, 'A', 0, 0, 5, 0};
  const TC_FFI_bytes ber = {indefinite, sizeof indefinite};
  const TC_FFI_bytes truncated = {indefinite, 6};
  size_t layout[entries];
  const size_t outer[] = {1, 2, 16, 0, 1, 0, 3, 5};
  const size_t header[] = {1, 2, 16, 0, 1, 1, 0, 0};
  const size_t tree[] = {1, 2, 16, 0, 1, 1, 3, 7};
  munit_assert_int(TC_FFI_tlv_read(TC_FFI_TLV_DER, bad, bounds, layout, entries), ==, TC_FFI_OK);
  munit_assert_memory_equal(sizeof outer, layout, outer);
  munit_assert_int(TC_FFI_tlv_read_tree(TC_FFI_TLV_DER, bad, bounds, layout, entries), ==,
                   TC_FFI_INVALID);
  munit_assert_memory_equal(sizeof outer, layout, outer);
  munit_assert_int(TC_FFI_tlv_header_read(TC_FFI_TLV_BER, ber, bounds, layout, entries), ==,
                   TC_FFI_OK);
  munit_assert_memory_equal(sizeof header, layout, header);
  munit_assert_int(TC_FFI_tlv_read(TC_FFI_TLV_BER, ber, bounds, layout, entries), ==,
                   TC_FFI_UNSUPPORTED);
  munit_assert_int(TC_FFI_tlv_read_tree(TC_FFI_TLV_DER, ber, bounds, layout, entries), ==,
                   TC_FFI_INVALID);
  munit_assert_int(TC_FFI_tlv_read_tree(TC_FFI_TLV_BER, truncated, bounds, layout, entries), ==,
                   TC_FFI_MORE);
  munit_assert_memory_equal(sizeof header, layout, header);
  munit_assert_int(TC_FFI_tlv_read_tree(TC_FFI_TLV_BER, ber, bounds, layout, entries), ==,
                   TC_FFI_OK);
  munit_assert_memory_equal(sizeof tree, layout, tree);
  return MUNIT_OK;
}

TC_TEST(read_limits)
{
  const uint8_t data[] = {0x30, 3, 4, 1, 'A'};
  const TC_FFI_bytes input = {data, sizeof data};
  const TC_FFI_bytes invalid = {NULL, 1};
  size_t layout[entries], saved[entries];
  memset(layout, 0xa5, sizeof layout);
  memcpy(layout, data, sizeof data);
  memcpy(saved, layout, sizeof saved);
  const TC_FFI_bytes overlap = {(const uint8_t*)layout, sizeof data};
  const uint32_t der = TC_FFI_TLV_DER;
  for (size_t i = 0; i < sizeof readers / sizeof readers[0]; ++i) {
    reader call = readers[i];
    munit_assert_int(call(der, input, bounds, layout, entries - 1), ==, TC_FFI_LIMIT);
    munit_assert_int(call(der, input, bounds, layout, SIZE_MAX), ==, TC_FFI_ARGUMENT);
    munit_assert_int(call(der, input, bounds, NULL, entries), ==, TC_FFI_ARGUMENT);
    munit_assert_int(call(der, invalid, bounds, layout, entries), ==, TC_FFI_ARGUMENT);
    munit_assert_int(call(der, overlap, bounds, layout, entries), ==, TC_FFI_ARGUMENT);
    munit_assert_int(call(UINT32_MAX, input, bounds, layout, entries), ==, TC_FFI_ARGUMENT);
    for (size_t n = 0; n < (i ? sizeof data : 2); ++n) {
      const TC_FFI_bytes prefix = {data, n};
      munit_assert_int(call(der, prefix, bounds, layout, entries), ==, TC_FFI_MORE);
    }
    TC_FFI_limits small = bounds;
    small.max_input = sizeof data - 1;
    munit_assert_int(call(der, input, small, layout, entries), ==, TC_FFI_LIMIT);
    small = bounds;
    small.max_value = 2;
    munit_assert_int(call(der, input, small, layout, entries), ==, TC_FFI_LIMIT);
    munit_assert_memory_equal(sizeof saved, layout, saved);
  }
  TC_FFI_limits limited = bounds;
  limited.max_elements = 1;
  munit_assert_int(TC_FFI_tlv_read_tree(der, input, limited, layout, entries), ==, TC_FFI_LIMIT);
  limited = bounds;
  limited.max_depth = 0;
  munit_assert_int(TC_FFI_tlv_read_tree(der, input, limited, layout, entries), ==, TC_FFI_LIMIT);
  munit_assert_memory_equal(sizeof saved, layout, saved);
  return MUNIT_OK;
}

TC_TEST(frame_capacity)
{
  /* Each SEQUENCE adds one open frame. The innermost primitive is NULL. */
  uint8_t nested[2 * 33 + 2] = {0};
  for (size_t i = 0; i < 33; ++i) {
    nested[2 * i] = 0x30;
    nested[2 * i + 1] = (uint8_t)(sizeof nested - 2 * i - 2);
  }
  nested[sizeof nested - 2] = 5;
  const TC_FFI_bytes depth32 = {nested + 2, sizeof nested - 2};
  const TC_FFI_bytes depth33 = {nested, sizeof nested};
  TC_FFI_limits limits = {sizeof nested, sizeof nested, 34, 33};
  size_t layout[entries];
  const size_t expected[] = {1, 2, 16, 0, 1, 0, 64, 66};
  munit_assert_int(TC_FFI_tlv_read_tree(TC_FFI_TLV_DER, depth32, limits, layout, entries), ==,
                   TC_FFI_OK);
  munit_assert_memory_equal(sizeof expected, layout, expected);
  munit_assert_int(TC_FFI_tlv_read_tree(TC_FFI_TLV_DER, depth33, limits, layout, entries), ==,
                   TC_FFI_LIMIT);
  limits.max_depth = 31;
  munit_assert_int(TC_FFI_tlv_read_tree(TC_FFI_TLV_DER, depth32, limits, layout, entries), ==,
                   TC_FFI_LIMIT);
  munit_assert_memory_equal(sizeof expected, layout, expected);
  return MUNIT_OK;
}

TC_TEST(cursor)
{
  const uint8_t data[] = {0, 0x30, 3, 4, 1, 'A', 0xff, 5, 0, 0};
  const TC_FFI_bytes input = {data, sizeof data}, parent = {data + 1, 5};
  const uint32_t profile = TC_FFI_TLV_ISO7816_PAD_ZERO_FF;
  enum { count = TC_FFI_TLV_CURSOR_ENTRIES };
  size_t root[count] = {0}, child[count] = {0};
  munit_assert_int(TC_FFI_tlv_next(profile, input, bounds, 0, root, count - 1), ==, TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_tlv_next(profile, input, bounds, 0, root, count), ==, TC_FFI_OK);
  munit_assert_size(root[0], ==, 6);
  munit_assert_size(root[1], ==, 1);
  munit_assert_size(root[9], ==, 5);
  munit_assert_int(TC_FFI_tlv_next(profile, parent, bounds, 1, child, count), ==, TC_FFI_OK);
  munit_assert_size(child[0], ==, 5);
  munit_assert_size(child[9], ==, 3);
  munit_assert_int(TC_FFI_tlv_next(profile, parent, bounds, 1, child, count), ==, TC_FFI_END);
  munit_assert_int(TC_FFI_tlv_next(profile, input, bounds, 0, root, count), ==, TC_FFI_OK);
  munit_assert_size(root[0], ==, 9);
  munit_assert_int(TC_FFI_tlv_next(profile, input, bounds, 0, root, count), ==, TC_FFI_END);
  munit_assert_size(root[0], ==, sizeof data);
  munit_assert_int(TC_FFI_tlv_next(profile, input, bounds, 1, child, count), ==, TC_FFI_ARGUMENT);
  root[0] = SIZE_MAX;
  munit_assert_int(TC_FFI_tlv_next(profile, input, bounds, 0, root, count), ==, TC_FFI_ARGUMENT);
  munit_assert_size(root[0], ==, SIZE_MAX);
  return MUNIT_OK;
}

typedef struct {
  size_t calls, begins, closes, bytes;
  const TC_FFI_workspace* state;
  int fail;
} events;

static int32_t TC_FFI_CALL record_event(void* user, uint32_t kind, size_t offset, size_t depth,
                                        const uint8_t* data, size_t length, const size_t* header)
{
  events* log = user;
  ++log->calls;
  if (log->state)
    munit_assert_int(TC_FFI_tlv_stream_finish(log->state), ==, TC_FFI_STATE);
  munit_assert_size(depth, <=, 1);
  munit_assert_size(offset, <=, 8);
  if (kind == TC_FFI_TLV_BEGIN) {
    munit_assert_not_null(header);
    munit_assert_size(header[1], ==, length);
    munit_assert_size(length, ==, 2);
    ++log->begins;
  } else {
    munit_assert_null(header);
    if (kind == TC_FFI_TLV_VALUE) {
      munit_assert_size(log->bytes + length, <=, 2);
      munit_assert_memory_equal(length, data, &"AB"[log->bytes]);
      log->bytes += length;
    } else {
      munit_assert_uint32(kind, ==, TC_FFI_TLV_CLOSE);
      ++log->closes;
    }
  }
  return log->fail;
}

TC_TEST(traversal)
{
  const uint8_t data[] = {0x30, 0x80, 4, 2, 'A', 'B', 0, 0};
  const TC_FFI_bytes input = {data, sizeof data};
  const uint32_t profile = TC_FFI_TLV_BER;
  events log = {0};
  munit_assert_int(TC_FFI_tlv_walk(profile, input, bounds, record_event, &log), ==, TC_FFI_OK);
  munit_assert_size(log.calls, ==, 5);
  munit_assert_int(TC_FFI_tlv_walk(profile, input, bounds, NULL, NULL), ==, TC_FFI_OK);
  uint8_t storage[2049], moved[2049];
  const size_t n = TC_FFI_tlv_stream_size();
  munit_assert_size(n, >, 0);
  munit_assert_size(n, <=, sizeof storage - 1);
  TC_FFI_workspace state = {storage + 1, n - 1};
  munit_assert_int(TC_FFI_tlv_stream_init(&state, profile, bounds), ==, TC_FFI_LIMIT);
  state.capacity = n;
  munit_assert_int(TC_FFI_tlv_stream_init(&state, profile, bounds), ==, TC_FFI_OK);
  log = (events){.state = &state};
  for (size_t i = 0; i < sizeof data; ++i) {
    const TC_FFI_bytes chunk = {data + i, 1};
    munit_assert_int(TC_FFI_tlv_stream_feed(&state, chunk, record_event, &log), ==,
                     i + 1 == sizeof data ? TC_FFI_OK : TC_FFI_MORE);
    if (i == 2) {
      memcpy(moved + 1, state.data, n);
      memset(state.data, 0, n);
      state.data = moved + 1;
    }
  }
  munit_assert_int(TC_FFI_tlv_stream_finish(&state), ==, TC_FFI_OK);
  munit_assert_size(log.begins, ==, 2);
  munit_assert_size(log.closes, ==, 2);
  munit_assert_size(log.bytes, ==, 2);
  munit_assert_int(TC_FFI_tlv_stream_feed(&state, input, NULL, NULL), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_tlv_stream_init(&state, profile, bounds), ==, TC_FFI_OK);
  log = (events){.fail = 1};
  munit_assert_int(TC_FFI_tlv_stream_feed(&state, input, record_event, &log), ==,
                   TC_FFI_SINK_ERROR);
  munit_assert_size(log.calls, ==, 1);
  munit_assert_int(TC_FFI_tlv_stream_finish(&state), ==, TC_FFI_SINK_ERROR);
  munit_assert_int(TC_FFI_tlv_stream_init(&state, profile, bounds), ==, TC_FFI_OK);
  const TC_FFI_bytes prefix = {data, sizeof data - 1};
  munit_assert_int(TC_FFI_tlv_stream_feed(&state, prefix, NULL, NULL), ==, TC_FFI_MORE);
  munit_assert_int(TC_FFI_tlv_stream_finish(&state), ==, TC_FFI_INVALID);
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {
      {"/cursor", cursor, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/traversal", traversal, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/first-object", first_object, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/constructed-boundaries", constructed_boundaries, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/read-limits", read_limits, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/frame-capacity", frame_capacity, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  const MunitSuite suite = {"/ffi/tlv", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
