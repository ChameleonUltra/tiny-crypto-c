/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ffi.h>
#include "test_util.h"
#include <stdlib.h>
#include <string.h>

static TC_FFI_workspace new_store(void)
{
  const size_t size = TC_FFI_x509_store_size(2, 5);
  munit_assert_size(size, >, 0);
  TC_FFI_workspace store = {munit_malloc(size), size};
  memset(store.data, 0xa5, size);
  munit_assert_int(TC_FFI_x509_store_init(&store, 2, 5), ==, TC_FFI_OK);
  return store;
}

TC_TEST(publication)
{
  TC_FFI_workspace store = new_store();
  uint8_t bytes[] = {1, 2, 3, 4, 5};
  const TC_FFI_bytes root = {bytes, 2}, issuer = {bytes + 2, 2}, crl = {bytes + 4, 1};
  TC_FFI_trust records = {0}, first = {0}, second = {0};
  records.anchors = &root;
  records.candidates = &issuer;
  records.crls = &crl;
  records.anchor_count = records.candidate_count = records.crl_count = 1;
  size_t reader = SIZE_MAX, revision = SIZE_MAX, slot = SIZE_MAX, another, empty;
  munit_assert_int(TC_FFI_x509_store_acquire(&store, &reader, &revision, &first), ==, TC_FFI_END);
  munit_assert_size(reader, ==, SIZE_MAX);
  munit_assert_int(TC_FFI_x509_store_prepare(&store, &records, &slot), ==, TC_FFI_OK);
  memset(bytes, 0, sizeof bytes);
  munit_assert_int(TC_FFI_x509_store_publish(&store, slot, 1), ==, TC_FFI_STALE);
  munit_assert_int(TC_FFI_x509_store_publish(&store, slot, 0), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_x509_store_discard(&store, slot), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_x509_store_acquire(&store, &reader, &revision, &first), ==, TC_FFI_OK);
  munit_assert_size(revision, ==, 1);
  munit_assert_size(reader, ==, slot);
  munit_assert_int(TC_FFI_x509_store_acquire(&store, &another, &revision, &second), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_x509_store_prepare(&store, NULL, &slot), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_x509_store_publish(&store, slot, 1), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_x509_store_acquire(&store, &empty, &revision, &second), ==, TC_FFI_OK);
  munit_assert_size(second.anchor_count, ==, 0);
  munit_assert_size(revision, ==, 2);
  munit_assert_int(TC_FFI_x509_store_release(&store, empty), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_x509_store_release(&store, another), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_x509_store_prepare(&store, NULL, &slot), ==, TC_FFI_LIMIT);
  munit_assert_size(first.anchor_count, ==, 1);
  munit_assert_uint8(first.anchors[0].data[1], ==, 2);
  munit_assert_uint8(first.candidates[0].data[0], ==, 3);
  munit_assert_uint8(first.crls[0].data[0], ==, 5);
  munit_assert_int(TC_FFI_x509_store_release(&store, reader), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_x509_store_release(&store, reader), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_x509_store_prepare(&store, NULL, &slot), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_x509_store_discard(&store, slot), ==, TC_FFI_OK);
  free(store.data);
  return MUNIT_OK;
}

TC_TEST(republish)
{
  TC_FFI_workspace store = new_store();
  const uint8_t der[] = {1, 2};
  const TC_FFI_bytes issuer = {der, sizeof der};
  TC_FFI_trust records = {.candidates = &issuer, .candidate_count = 1}, held, copy;
  size_t slot, reader, revision;
  munit_assert_int(TC_FFI_x509_store_prepare(&store, &records, &slot), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_x509_store_publish(&store, slot, 0), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_x509_store_acquire(&store, &reader, &revision, &held), ==, TC_FFI_OK);
  records = held;
  records.candidate_count++;
  munit_assert_int(TC_FFI_x509_store_prepare(&store, &records, &slot), ==, TC_FFI_ARGUMENT);
  TC_FFI_bytes oversized = {held.candidates[0].data, sizeof der + 1};
  records.candidates = &oversized;
  records.candidate_count = 1;
  munit_assert_int(TC_FFI_x509_store_prepare(&store, &records, &slot), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_x509_store_prepare(&store, &held, &slot), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_x509_store_publish(&store, slot, revision), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_x509_store_acquire(&store, &slot, &revision, &copy), ==, TC_FFI_OK);
  munit_assert_ptr_not_equal(copy.candidates[0].data, held.candidates[0].data);
  munit_assert_int(TC_FFI_x509_store_release(&store, reader), ==, TC_FFI_OK);
  munit_assert_int(TC_FFI_x509_store_prepare(&store, &held, &reader), ==, TC_FFI_ARGUMENT);
  munit_assert_memory_equal(sizeof der, copy.candidates[0].data, der);
  munit_assert_int(TC_FFI_x509_store_release(&store, slot), ==, TC_FFI_OK);
  free(store.data);
  return MUNIT_OK;
}

TC_TEST(storage_bounds)
{
  TC_FFI_workspace store = new_store();
  munit_assert_size(TC_FFI_x509_store_size(0, 1), ==, 0);
  munit_assert_size(TC_FFI_x509_store_size(1, 0), ==, 0);
  munit_assert_size(TC_FFI_x509_store_size(SIZE_MAX, 1), ==, 0);
  munit_assert_size(TC_FFI_x509_store_size(1, SIZE_MAX), ==, 0);
  munit_assert_int(TC_FFI_x509_store_discard(&store, 2), ==, TC_FFI_ARGUMENT);
  TC_FFI_workspace small = {store.data, store.capacity - 1};
  munit_assert_int(TC_FFI_x509_store_init(&small, 2, 5), ==, TC_FFI_LIMIT);
  size_t slot = SIZE_MAX;
  TC_FFI_trust records = {0};
  munit_assert_int(TC_FFI_x509_store_acquire(&store, &slot, &slot, &records), ==, TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_x509_store_prepare(&store, NULL, store.data), ==, TC_FFI_ARGUMENT);
  uint8_t data[6] = {0};
  TC_FFI_bytes span = {data, sizeof data};
  records.anchors = &span;
  records.anchor_count = 1;
  munit_assert_int(TC_FFI_x509_store_prepare(&store, &records, &slot), ==, TC_FFI_LIMIT);
  span.data = store.data;
  span.length = 1;
  munit_assert_int(TC_FFI_x509_store_prepare(&store, &records, &slot), ==, TC_FFI_ARGUMENT);
  records.anchor_count = SIZE_MAX;
  munit_assert_int(TC_FFI_x509_store_prepare(&store, &records, &slot), ==, TC_FFI_LIMIT);
  munit_assert_size(slot, ==, SIZE_MAX);
  free(store.data);
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {
      {"/republish", republish, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/publication", publication, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/storage-bounds", storage_bounds, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  const MunitSuite suite = {"/ffi/x509-store", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
