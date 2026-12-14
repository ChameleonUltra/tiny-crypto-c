/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ffi.h>
#include "test_util.h"
#include <stdlib.h>
#include <string.h>

enum { KEY_BYTES = 25, ROW_BYTES = 60 };
static const uint8_t csv[] = "11111111111111111111111111111111111111111111111111,29Feb2024\r\n"
                             "22222222222222222222222222222222222222222222222222,01Mar2024\n";
static const TC_FFI_bytes input = {csv, sizeof csv - 1};

static TC_FFI_workspace allocate(size_t size, size_t alignment)
{
  munit_assert_size(size, >, 0);
  munit_assert_size(alignment, >, 0);
  TC_FFI_workspace result = {munit_calloc(1, size), size};
  munit_assert_size((uintptr_t)result.data % alignment, ==, 0);
  return result;
}

static void dispose(TC_FFI_workspace workspace)
{
  munit_assert_int(TC_FFI_twic_ccl_clear(&workspace), ==, TC_FFI_OK);
  munit_assert_true(tc_test_all_value(workspace.data, workspace.capacity, 0));
  free(workspace.data);
}

typedef struct {
  size_t count;
  uint8_t rows[2][TC_FFI_TWIC_CCL_RECORD_BYTES];
} batch;

static int32_t TC_FFI_CALL collect(void* context, const uint8_t* record)
{
  batch* staged = context;
  if (!staged || staged->count >= 2)
    return TC_FFI_ERROR;
  memcpy(staged->rows[staged->count++], record, TC_FFI_TWIC_CCL_RECORD_BYTES);
  return TC_FFI_OK;
}

TC_TEST(import_rows)
{
  uint8_t record[TC_FFI_TWIC_CCL_RECORD_BYTES];
  const TC_FFI_bytes line = {csv, ROW_BYTES};
  const TC_FFI_workspace out = {record, sizeof record};
  const TC_FFI_workspace short_out = {record, sizeof record - 1};
  const TC_FFI_bytes malformed = {csv, ROW_BYTES - 1};
  memset(record, 0xa5, sizeof record);
  munit_assert_int(TC_FFI_twic_ccl_read(line, short_out), ==, TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_twic_ccl_read(malformed, out), ==, TC_FFI_INVALID);
  munit_assert_true(tc_test_all_value(record, sizeof record, 0xa5));
  munit_assert_int(TC_FFI_twic_ccl_read(line, out), ==, TC_FFI_OK);
  munit_assert_true(tc_test_all_value(record, KEY_BYTES, 0x11));
  const uint8_t february[] = {0x07, 0xe8, 2, 29}, march[] = {0x07, 0xe8, 3, 1};
  munit_assert_memory_equal(4, record + KEY_BYTES, february);

  TC_FFI_workspace stream =
      allocate(TC_FFI_twic_ccl_stream_size(), TC_FFI_twic_ccl_stream_alignment());
  const TC_FFI_bytes head = {csv, ROW_BYTES + 1};
  const TC_FFI_bytes tail = {csv + head.length, input.length - head.length};
  batch staged = {0};
  munit_assert_int(TC_FFI_twic_ccl_stream_init(&stream, input.length, 2), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_twic_ccl_stream_update(&stream, head, collect, &staged), ==, TC_FFI_OK);
  munit_assert_size(staged.count, ==, 0);
  munit_assert_int(TC_FFI_twic_ccl_stream_update(&stream, tail, collect, &staged), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_twic_ccl_stream_finish(&stream), ==, TC_FFI_OK);
  munit_assert_size(staged.count, ==, 2);
  munit_assert_memory_equal(sizeof record, staged.rows[0], record);
  munit_assert_true(tc_test_all_value(staged.rows[1], KEY_BYTES, 0x22));
  munit_assert_memory_equal(4, staged.rows[1] + KEY_BYTES, march);
  dispose(stream);
  return MUNIT_OK;
}

TC_TEST(import_failure)
{
  TC_FFI_workspace stream =
      allocate(TC_FFI_twic_ccl_stream_size(), TC_FFI_twic_ccl_stream_alignment());
  batch staged = {0};
  munit_assert_int(TC_FFI_twic_ccl_stream_init(&stream, input.length, 2), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_twic_ccl_stream_update(&stream, input, collect, NULL), ==,
                   TC_FFI_SINK_ERROR);
  munit_assert_int(TC_FFI_twic_ccl_stream_update(&stream, input, collect, &staged), ==,
                   TC_FFI_SINK_ERROR);
  munit_assert_int(TC_FFI_twic_ccl_stream_finish(&stream), ==, TC_FFI_SINK_ERROR);
  munit_assert_size(staged.count, ==, 0);
  munit_assert_int(TC_FFI_twic_ccl_stream_init(&stream, input.length, 1), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_twic_ccl_stream_update(&stream, input, collect, &staged), ==,
                   TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_twic_ccl_stream_finish(&stream), ==, TC_FFI_LIMIT);
  munit_assert_size(staged.count, ==, 1);
  const TC_FFI_bytes partial = {csv, input.length - 1};
  staged.count = 0;
  munit_assert_int(TC_FFI_twic_ccl_stream_init(&stream, input.length, 2), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_twic_ccl_stream_update(&stream, partial, collect, &staged), ==,
                   TC_FFI_OK);
  munit_assert_int(TC_FFI_twic_ccl_stream_finish(&stream), ==, TC_FFI_INVALID);
  dispose(stream);
  return MUNIT_OK;
}

TC_TEST(rejected_chunk)
{
  TC_FFI_workspace stream =
      allocate(TC_FFI_twic_ccl_stream_size(), TC_FFI_twic_ccl_stream_alignment());
  const TC_FFI_bytes first = {csv, ROW_BYTES + 2};
  const TC_FFI_bytes second = {csv + first.length, input.length - first.length};
  const TC_FFI_bytes missing = {NULL, second.length};
  /* The accepted prefix ends at a row boundary. A rejected update must
   * prevent finish from accepting that prefix as a complete list. */
  for (int missing_visit = 0; missing_visit <= 1; ++missing_visit) {
    batch staged = {0};
    munit_assert_int(TC_FFI_twic_ccl_stream_init(&stream, input.length, 2), ==, TC_FFI_OK);
    munit_assert_int(TC_FFI_twic_ccl_stream_update(&stream, first, collect, &staged), ==,
                     TC_FFI_OK);
    int32_t status = missing_visit
                         ? TC_FFI_twic_ccl_stream_update(&stream, second, NULL, &staged)
                         : TC_FFI_twic_ccl_stream_update(&stream, missing, collect, &staged);
    munit_assert_int(status, ==, TC_FFI_ARGUMENT);
    munit_assert_int(TC_FFI_twic_ccl_stream_finish(&stream), ==, TC_FFI_ARGUMENT);
    munit_assert_int(TC_FFI_twic_ccl_stream_update(&stream, second, collect, &staged), ==,
                     TC_FFI_ARGUMENT);
    munit_assert_size(staged.count, ==, 1);
  }

  /* The first callback rejection takes precedence over later bad arguments. */
  munit_assert_int(TC_FFI_twic_ccl_stream_init(&stream, input.length, 2), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_twic_ccl_stream_update(&stream, first, collect, NULL), ==,
                   TC_FFI_SINK_ERROR);
  munit_assert_int(TC_FFI_twic_ccl_stream_update(&stream, second, NULL, NULL), ==,
                   TC_FFI_SINK_ERROR);
  munit_assert_int(TC_FFI_twic_ccl_stream_update(&stream, missing, collect, NULL), ==,
                   TC_FFI_SINK_ERROR);
  munit_assert_int(TC_FFI_twic_ccl_stream_finish(&stream), ==, TC_FFI_SINK_ERROR);
  dispose(stream);
  return MUNIT_OK;
}

typedef struct {
  size_t calls, available;
  uint8_t keys[2 * KEY_BYTES];
} source;

static int32_t TC_FFI_CALL fetch(void* context, size_t position, uint8_t* key)
{
  source* src = context;
  ++src->calls;
  if (position >= src->available)
    return TC_FFI_ERROR;
  memcpy(key, src->keys + position * KEY_BYTES, KEY_BYTES);
  return TC_FFI_OK;
}

static void check_owned_index(const TC_FFI_workspace* index)
{
  uint8_t query[KEY_BYTES];
  memset(query, 0x11, sizeof query);
  const TC_FFI_bytes key = {query, sizeof query};
  uint32_t listed = 7;
  munit_assert_int(TC_FFI_twic_ccl_index_contains(index, key, 0, &listed), ==, TC_FFI_LIMIT);
  munit_assert_uint32(listed, ==, 7);
  munit_assert_int(TC_FFI_twic_ccl_index_contains(index, key, 2, &listed), ==, TC_FFI_OK);
  munit_assert_uint32(listed, ==, 1);
  memset(query, 0x33, sizeof query);
  munit_assert_int(TC_FFI_twic_ccl_index_contains(index, key, 2, &listed), ==, TC_FFI_OK);
  munit_assert_uint32(listed, ==, 0);
}

TC_TEST(owned_indexes)
{
  munit_assert_size(TC_FFI_twic_ccl_index_size(0), ==, 0);
  munit_assert_size(TC_FFI_twic_ccl_index_size(SIZE_MAX), ==, 0);
  const size_t size = TC_FFI_twic_ccl_index_size(2);
  const size_t alignment = TC_FFI_twic_ccl_index_alignment();
  TC_FFI_workspace memory = allocate(size, alignment), callback = allocate(size, alignment);
  source src = {0};
  const TC_FFI_bytes image = {src.keys, sizeof src.keys};
  memset(src.keys, 0x33, KEY_BYTES);
  memset(src.keys + KEY_BYTES, 0x22, KEY_BYTES);
  munit_assert_int(TC_FFI_twic_ccl_index_from_memory(&memory, image, 2), ==, TC_FFI_INVALID);
  memset(src.keys, 0x11, KEY_BYTES);
  munit_assert_int(TC_FFI_twic_ccl_index_from_memory(&memory, image, 1), ==, TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_twic_ccl_index_from_memory(&memory, image, 2), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_twic_ccl_index_prepare(&callback, 2, 1, fetch, &src), ==, TC_FFI_LIMIT);
  munit_assert_size(src.calls, ==, 0);
  src.available = 1;
  munit_assert_int(TC_FFI_twic_ccl_index_prepare(&callback, 2, 2, fetch, &src), ==,
                   TC_FFI_SOURCE_ERROR);
  src.calls = 0;
  src.available = 2;
  munit_assert_int(TC_FFI_twic_ccl_index_prepare(&callback, 2, 2, fetch, &src), ==, TC_FFI_OK);
  munit_assert_size(src.calls, ==, 2);
  memset(&src, 0, sizeof src);
  check_owned_index(&memory);
  check_owned_index(&callback);
  munit_assert_size(src.calls, ==, 0);
  dispose(callback);
  dispose(memory);
  return MUNIT_OK;
}

TC_TEST(replace_snapshot)
{
  munit_assert_size(TC_FFI_twic_ccl_store_size(0, 1), ==, 0);
  munit_assert_size(TC_FFI_twic_ccl_store_size(1, 0), ==, 0);
  munit_assert_size(TC_FFI_twic_ccl_store_size(SIZE_MAX, 2), ==, 0);
  munit_assert_size(TC_FFI_twic_ccl_store_size(2, SIZE_MAX), ==, 0);
  TC_FFI_workspace store =
      allocate(TC_FFI_twic_ccl_store_size(2, 2), TC_FFI_twic_ccl_store_alignment());
  munit_assert_int(TC_FFI_twic_ccl_store_init(&store, 2, 2), ==, TC_FFI_OK);
  uint8_t image[2 * KEY_BYTES], query[KEY_BYTES];
  memset(query, 0x11, KEY_BYTES);
  memcpy(image, query, KEY_BYTES);
  memset(image + KEY_BYTES, 0x22, KEY_BYTES);
  const TC_FFI_bytes all = {image, sizeof image}, second = {image + KEY_BYTES, KEY_BYTES};
  const TC_FFI_bytes key = {query, sizeof query};
  uint64_t published = 0, received = 0;
  size_t old = SIZE_MAX, revision = SIZE_MAX;
  uint32_t listed = 7;
  munit_assert_int(TC_FFI_twic_ccl_store_acquire(&store, &old, &revision, &published, &received),
                   ==, TC_FFI_UNAVAILABLE);
  munit_assert_size(old, ==, SIZE_MAX);
  munit_assert_size(revision, ==, SIZE_MAX);
  munit_assert_int(TC_FFI_twic_ccl_store_prepare(&store, 2, all, 10, 11), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_twic_ccl_store_prepare(&store, 0, all, 11, 10), ==, TC_FFI_INVALID);
  munit_assert_int(TC_FFI_twic_ccl_store_prepare(&store, 0, all, 10, 11), ==, TC_FFI_OK);
  memset(image, 0, KEY_BYTES);
  munit_assert_int(TC_FFI_twic_ccl_store_publish(&store, 0, 0), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_twic_ccl_store_acquire(&store, &old, &old, &published, &received), ==,
                   TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_twic_ccl_store_acquire(&store, &old, &revision, &published, &received),
                   ==, TC_FFI_OK);
  munit_assert_size(old, ==, 0);
  munit_assert_size(revision, ==, 1);
  munit_assert_uint64(published, ==, 10);
  munit_assert_uint64(received, ==, 11);
  munit_assert_int(TC_FFI_twic_ccl_check_freshness(published, received, 12, 2, 10), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_twic_ccl_check_freshness(published, received, 13, 2, 10), ==,
                   TC_FFI_STALE);
  munit_assert_int(TC_FFI_twic_ccl_snapshot_contains(&store, old, key, 2, &listed), ==, TC_FFI_OK);
  munit_assert_uint32(listed, ==, 1);

  munit_assert_int(TC_FFI_twic_ccl_store_prepare(&store, 1, second, 9, 11), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_twic_ccl_store_publish(&store, 1, revision), ==, TC_FFI_STALE);
  munit_assert_int(TC_FFI_twic_ccl_store_discard(&store, 1), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_twic_ccl_store_prepare(&store, 1, second, 12, 13), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_twic_ccl_store_publish(&store, 1, 0), ==, TC_FFI_INVALID);
  munit_assert_int(TC_FFI_twic_ccl_store_publish(&store, 1, revision), ==, TC_FFI_OK);
  listed = 7;
  munit_assert_int(TC_FFI_twic_ccl_snapshot_contains(&store, old, key, 2, &listed), ==,
                   TC_FFI_STALE);
  munit_assert_uint32(listed, ==, 7);
  munit_assert_int(TC_FFI_twic_ccl_store_prepare(&store, old, second, 14, 15), ==, TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_twic_ccl_store_release(&store, old), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_twic_ccl_store_release(&store, old), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_twic_ccl_store_prepare(&store, old, second, 14, 15), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_twic_ccl_store_discard(&store, old), ==, TC_FFI_OK);

  size_t current = SIZE_MAX;
  munit_assert_int(
      TC_FFI_twic_ccl_store_acquire(&store, &current, &revision, &published, &received), ==,
      TC_FFI_OK);
  munit_assert_size(current, ==, 1);
  munit_assert_size(revision, ==, 2);
  munit_assert_uint64(published, ==, 12);
  munit_assert_uint64(received, ==, 13);
  munit_assert_int(TC_FFI_twic_ccl_snapshot_contains(&store, current, key, 1, &listed), ==,
                   TC_FFI_OK);
  munit_assert_uint32(listed, ==, 0);
  munit_assert_int(TC_FFI_twic_ccl_snapshot_contains(&store, current, second, 1, &listed), ==,
                   TC_FFI_OK);
  munit_assert_uint32(listed, ==, 1);
  munit_assert_int(TC_FFI_twic_ccl_store_release(&store, current), ==, TC_FFI_OK);
  dispose(store);
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {
      {"/import", import_rows, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/import-failure", import_failure, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/rejected-chunk", rejected_chunk, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/owned-indexes", owned_indexes, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/replace-snapshot", replace_snapshot, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  const MunitSuite suite = {"/ffi/twic-ccl", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
