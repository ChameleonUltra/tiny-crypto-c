/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ffi.h>
#include <tiny_crypto/x509.h>
#include "test_util.h"
#include <string.h>

static const TC_FFI_limits bounds = {64, 64, 16, 4};
#define SPAN(a) ((TC_FFI_bytes){(a), sizeof(a)})

TC_TEST(fields)
{
  const uint8_t basic[] = {0x30, 6, 1, 1, 0xff, 2, 1, 0}, leaf[] = {0x30, 0},
                invalid[] = {0x30, 3, 2, 1, 0};
  const uint8_t usage[] = {3, 2, 1, 6}, ski[] = {4, 3, 0xaa, 0xbb, 0xcc},
                aki[] = {0x30, 5, 0x80, 3, 0xaa, 0xbb, 0xcc};
  const uint8_t policy[] = {0x30, 3, 0x80, 1, 0},
                names[] = {0x30, 0x0f, 0xa0, 13,  0x30, 11,  0x82, 9,  '.',
                           't',  'e',  's',  't', '.',  'o', 'r',  'g'};
  size_t row[8];
  munit_assert_int(TC_FFI_x509_basic_constraints_read(SPAN(basic), bounds, row, 3), ==, TC_FFI_OK);
  munit_assert_size(row[0], ==, 1);
  munit_assert_size(row[1], ==, 1);
  munit_assert_size(row[2], ==, 0);
  munit_assert_int(TC_FFI_x509_basic_constraints_read(SPAN(leaf), bounds, row, 3), ==, TC_FFI_OK);
  munit_assert_size(row[0], ==, 0);
  munit_assert_size(row[1], ==, 0);
  munit_assert_int(TC_FFI_x509_key_usage_read(SPAN(usage), bounds, row, 1), ==, TC_FFI_OK);
  munit_assert_size(row[0], ==, TC_KEY_USAGE_CERT_SIGN | TC_KEY_USAGE_CRL_SIGN);
  munit_assert_int(TC_FFI_x509_subject_key_identifier_read(SPAN(ski), bounds, row, 2), ==,
                   TC_FFI_OK);
  munit_assert_size(row[0], ==, 2);
  munit_assert_size(row[1], ==, 3);
  munit_assert_int(TC_FFI_x509_authority_key_identifier_read(SPAN(aki), bounds, row, 8), ==,
                   TC_FFI_OK);
  const size_t authority[] = {4, 3, SIZE_MAX, 0, SIZE_MAX, 0, 1, 0};
  munit_assert_memory_equal(sizeof authority, authority, row);
  munit_assert_int(TC_FFI_x509_name_constraints_read(SPAN(names), bounds, row, 4), ==, TC_FFI_OK);
  const size_t subtrees[] = {4, 13, SIZE_MAX, 0};
  munit_assert_memory_equal(sizeof subtrees, subtrees, row);
  munit_assert_int(TC_FFI_x509_policy_constraints_read(SPAN(policy), bounds, row, 4), ==,
                   TC_FFI_OK);
  const size_t counters[] = {1, 0, 0, 0};
  munit_assert_memory_equal(sizeof counters, counters, row);
  munit_assert_int(TC_FFI_x509_basic_constraints_read(SPAN(invalid), bounds, row, 3), ==,
                   TC_FFI_INVALID);
  munit_assert_int(TC_FFI_x509_basic_constraints_read(SPAN(basic), bounds, row, 2), ==,
                   TC_FFI_LIMIT);
  munit_assert_int(
      TC_FFI_x509_key_usage_read((TC_FFI_bytes){(const uint8_t*)row, 4}, bounds, row, 1), ==,
      TC_FFI_ARGUMENT);
  munit_assert_memory_equal(sizeof counters, counters, row);
  return MUNIT_OK;
}

TC_TEST(purposes)
{
  uint8_t value[] = {0x30, 15, 6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 1, 6, 3, 0x2a, 3, 4};
  TC_bytes spans[2];
  TC_FFI_workspace scratch = {spans, sizeof spans};
  size_t row[5] = {99};
  munit_assert_size(TC_FFI_x509_list_capacity(TC_FFI_X509_LIST_KEY_PURPOSES, 17, bounds), ==, 5);
  munit_assert_size(TC_FFI_x509_list_capacity(TC_FFI_X509_LIST_KEY_PURPOSES, 64, bounds), ==, 16);
  munit_assert_size(TC_FFI_x509_list_capacity(TC_FFI_X509_LIST_KEY_PURPOSES, 65, bounds), ==, 0);
  munit_assert_size(TC_FFI_x509_list_capacity(0, 17, bounds), ==, 0);
  munit_assert_int(
      TC_FFI_x509_list_read(TC_FFI_X509_LIST_KEY_PURPOSES, SPAN(value), bounds, &scratch, row, 4),
      ==, TC_FFI_LIMIT);
  scratch.capacity = sizeof spans[0];
  munit_assert_int(
      TC_FFI_x509_list_read(TC_FFI_X509_LIST_KEY_PURPOSES, SPAN(value), bounds, &scratch, row, 5),
      ==, TC_FFI_LIMIT);
  scratch.capacity = sizeof spans;
  TC_FFI_limits small = bounds;
  small.max_elements = 2;
  munit_assert_int(
      TC_FFI_x509_list_read(TC_FFI_X509_LIST_KEY_PURPOSES, SPAN(value), small, &scratch, row, 5),
      ==, TC_FFI_LIMIT);
  munit_assert_int(TC_FFI_x509_list_read(TC_FFI_X509_LIST_KEY_PURPOSES, SPAN(value), bounds,
                                         &scratch, (size_t*)spans, 3),
                   ==, TC_FFI_ARGUMENT);
  munit_assert_size(row[0], ==, 99);
  munit_assert_int(
      TC_FFI_x509_list_read(TC_FFI_X509_LIST_KEY_PURPOSES, SPAN(value), bounds, &scratch, row, 5),
      ==, TC_FFI_OK);
  const size_t expected[] = {2, 4, 8, 14, 3};
  munit_assert_memory_equal(sizeof expected, expected, row);
  value[16] = 0x80;
  munit_assert_int(
      TC_FFI_x509_list_read(TC_FFI_X509_LIST_KEY_PURPOSES, SPAN(value), bounds, &scratch, row, 5),
      ==, TC_FFI_INVALID);
  munit_assert_memory_equal(sizeof expected, expected, row);
  return MUNIT_OK;
}

TC_TEST(lists)
{
  const uint8_t name[] = {0x30, 12, 0x31, 10, 0x30, 8, 6, 3, 0x55, 4, 3, 12, 1, 'A'};
  const uint8_t exts[] = {0x30, 17,   0x30, 15, 6,    3, 0x55, 0x1d, 19,  1,
                          1,    0xff, 4,    5,  0x30, 3, 1,    1,    0xff};
  const uint8_t policies[] = {0x30, 15, 0x30, 13, 6, 2, 42, 3, 0x30, 7, 0x30, 5, 6, 1, 42, 5, 0};
  const uint8_t dup[] = {0x30, 12, 0x30, 4, 6, 2, 42, 3, 0x30, 4, 6, 2, 42, 3};
  const uint8_t mappings[] = {0x30, 10, 0x30, 8, 6, 2, 42, 3, 6, 2, 42, 4};
  const uint8_t dns[] = {0x30, 8, 0x82, 6, 'a', '.', 't', 'e', 's', 't'};
  const uint8_t subtrees[] = {0x30, 11, 0x82, 9, '.', 't', 'e', 's', 't', '.', 'o', 'r', 'g'};
  const uint8_t late[] = {0x30, 6, 0x82, 1, 'a', 0x82, 1, 0};
  TC_bytes seen[2];
  const TC_FFI_workspace scratch = {seen, sizeof seen};
  const TC_FFI_bytes absent = {NULL, 0};
  size_t row[1 + 2 * TC_FFI_X509_ROW_ENTRIES];
  const size_t n = sizeof row / sizeof row[0];
  const struct {
    uint32_t kind;
    TC_FFI_bytes input;
    size_t fields[8];
  } cases[] = {{TC_FFI_X509_LIST_RDNS, SPAN(name), {4, 10}},
               {TC_FFI_X509_LIST_ATTRIBUTES, {name + 4, 10}, {0, 10, 4, 3, 7, 3}},
               {TC_FFI_X509_LIST_EXTENSIONS, SPAN(exts), {6, 3, 14, 5, 1}},
               {TC_FFI_X509_LIST_POLICIES, SPAN(policies), {6, 2, 8, 9}},
               {TC_FFI_X509_LIST_QUALIFIERS, {policies + 8, 9}, {6, 1, 7, 2}},
               {TC_FFI_X509_LIST_MAPPINGS, SPAN(mappings), {6, 2, 10, 2}},
               {TC_FFI_X509_LIST_GENERAL_NAMES, SPAN(dns), {2, 8, 4, 6, 2}},
               {TC_FFI_X509_LIST_GENERAL_NAMES_CONTENTS, {dns + 2, 8}, {0, 8, 2, 6, 2}},
               {TC_FFI_X509_LIST_SUBTREES, SPAN(subtrees), {2, 11, 4, 9, 2}}};
  for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
    munit_assert_size(TC_FFI_x509_list_capacity(cases[i].kind, cases[i].input.length, bounds), >=,
                      1);
    const TC_FFI_workspace* storage = cases[i].kind == TC_FFI_X509_LIST_POLICIES ? &scratch : NULL;
    munit_assert_int(TC_FFI_x509_list_read(cases[i].kind, cases[i].input, bounds, storage, row, n),
                     ==, TC_FFI_OK);
    munit_assert_size(row[0], ==, 1);
    munit_assert_memory_equal(sizeof cases[i].fields, cases[i].fields, row + 1);
    munit_assert_int(TC_FFI_x509_list_read(cases[i].kind, cases[i].input, bounds, storage, row, 8),
                     ==, TC_FFI_LIMIT);
  }
  munit_assert_int(TC_FFI_x509_list_read(TC_FFI_X509_LIST_EXTENSIONS, absent, bounds, NULL, row, 1),
                   ==, TC_FFI_OK);
  munit_assert_size(row[0], ==, 0);
  munit_assert_int(
      TC_FFI_x509_list_read(TC_FFI_X509_LIST_GENERAL_NAMES, SPAN(late), bounds, NULL, row, n), ==,
      TC_FFI_INVALID);
  munit_assert_int(
      TC_FFI_x509_list_read(TC_FFI_X509_LIST_POLICIES, SPAN(dup), bounds, &scratch, row, n), ==,
      TC_FFI_INVALID);
  munit_assert_int(
      TC_FFI_x509_list_read(TC_FFI_X509_LIST_POLICIES, SPAN(dup), bounds, NULL, row, n), ==,
      TC_FFI_ARGUMENT);
  munit_assert_int(TC_FFI_x509_list_read(0, absent, bounds, NULL, row, n), ==, TC_FFI_ARGUMENT);
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {{"/lists", lists, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {"/fields", fields, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {"/purposes", purposes, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
                       {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  const MunitSuite suite = {"/ffi/x509-extensions", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
