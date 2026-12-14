/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "../../src/x509_revocation_internal.h"
#include "../../src/pki_source_internal.h"
#include "../../src/pki_distribution_internal.h"
#include "munit.h"
#include "test_util.h"
#include <string.h>
#include "x509_crl_harness.h"

typedef struct {
  TC_TLV_result result;
  unsigned calls;
} signer_cursor;

static TC_TLV_result signer_next(void* context, const tc_pki_tree_workspace* tree,
                                 const TC_X509_workspace* parser, TC_X509_certificate* out)
{
  signer_cursor* cursor = context;
  (void)tree;
  (void)parser;
  (void)out;
  ++cursor->calls;
  return cursor->result;
}

/* Seal the given writes as an operation's preflight would, then run one input step. */
static tc_pki_storage_plan sealed_plan(TC_bytes* writes, size_t count, size_t work)
{
  tc_pki_storage_plan plan;
  tc_pki_storage_plan_begin(&plan, writes, count, work);
  for (size_t i = 0; i < count; ++i)
    tc_pki_storage_plan_write_span(&plan, writes[i]);
  tc_pki_storage_plan_seal(&plan);
  return plan;
}

static TC_TLV_result index_inputs(const TC_X509_crl_index* index, TC_bytes write, size_t* work)
{
  tc_pki_storage_plan plan = sealed_plan(&write, 1, *work);
  tc_x509_crl_index_plan_inputs(&plan, index);
  return tc_pki_storage_plan_finish(&plan, work);
}

static TC_TLV_result scope_inputs_result(const tc_x509_crl_scope_processing* processing,
                                         const tc_x509_crl_trust* trust, TC_bytes write,
                                         size_t* work)
{
  tc_pki_storage_plan plan = sealed_plan(&write, 1, *work);
  tc_x509_crl_scope_plan_inputs(&plan, processing, trust);
  return tc_pki_storage_plan_finish(&plan, work);
}

static TC_TLV_result path_inputs_result(const tc_x509_crl_held_path* path, TC_bytes write,
                                        size_t* work)
{
  tc_pki_storage_plan plan = sealed_plan(&write, 1, *work);
  tc_x509_crl_path_plan_inputs(&plan, path);
  return tc_pki_storage_plan_finish(&plan, work);
}

static TC_TLV_result extra_inputs_result(const tc_x509_crl_extra_storage* extra, TC_bytes write,
                                         size_t* work)
{
  tc_pki_storage_plan plan = sealed_plan(&write, 1, *work);
  tc_x509_crl_extra_plan_inputs(&plan, extra);
  return tc_pki_storage_plan_finish(&plan, work);
}

/* Record the scope writes through CRL_SCOPE_SIGNER_POLICIES. */
static TC_TLV_result scope_writes_result(const tc_x509_crl_scope_processing* processing,
                                         const tc_x509_crl_trust* trust, TC_X509_search_report* out,
                                         TC_bytes writes[CRL_SCOPE_WRITES])
{
  tc_pki_storage_plan plan;
  tc_pki_storage_plan_begin(&plan, writes, CRL_SCOPE_WRITES, 0);
  tc_x509_crl_scope_plan_writes(&plan, processing, trust, out);
  return tc_pki_storage_plan_finish(&plan, NULL);
}

/* Append operation outputs after the prefix slots and seal every write. */
static TC_TLV_result scope_outputs_result(const tc_x509_crl_extra_storage* extra,
                                          const tc_x509_crl_held_path* path,
                                          TC_bytes writes[CRL_SCOPE_WRITES], size_t* work)
{
  tc_pki_storage_plan plan;
  tc_pki_storage_plan_begin(&plan, writes, CRL_SCOPE_WRITES, *work);
  for (size_t i = 0; i < CRL_SCOPE_NODES; ++i)
    tc_pki_storage_plan_write_span(&plan, writes[i]);
  tc_x509_crl_scope_plan_outputs(&plan, extra, path);
  tc_pki_storage_plan_seal(&plan);
  return tc_pki_storage_plan_finish(&plan, work);
}

TC_TEST(signer_search)
{
  const TC_X509_path_options options = {0};
  const TC_X509_path_workspace validation = {0};
  const TC_X509_search_workspace search = {0};
  const TC_X509_store_source source = {NULL, 0, 1, NULL, tc_pki_source_guard_anchor};
  const TC_X509_crl crl = {0};
  const TC_X509_crl_extensions extensions = {0};
  const TC_TLV_result results[] = {TC_TLV_END, TC_TLV_INVALID, TC_TLV_LIMIT, TC_TLV_ARGUMENT};
  TC_X509_search_report out, saved;
  memset(&saved, 0xa5, sizeof saved);
  for (size_t i = 0; i < sizeof results / sizeof *results; ++i) {
    size_t work = 100;
    const tc_pki_tree_workspace tree = {NULL, 0, &work};
    const tc_x509_crl_trust trust = {&source,
                                     0,
                                     &options,
                                     &tree,
                                     &validation,
                                     &search,
                                     &(TC_X509_revocation_time){(&options)->at, 0, 0}};
    signer_cursor cursor = {results[i], 0};
    int failed = 0;
    out = saved;
    munit_assert_int(
        tc_x509_crl_search_candidates(&cursor, signer_next,
                                      &(tc_x509_crl_signer_query){&crl, &extensions, NULL, NULL},
                                      &trust, &out, &failed),
        ==, TC_TLV_ARGUMENT);
    munit_assert_uint(cursor.calls, ==, 0);
    munit_assert_int(
        tc_x509_crl_search_candidates(
            &cursor, signer_next,
            &(tc_x509_crl_signer_query){&crl, &extensions, tc_x509_crl_check_signer, NULL}, &trust,
            &out, &failed),
        ==, results[i] == TC_TLV_END ? TC_TLV_INVALID : results[i]);
    munit_assert_uint(cursor.calls, ==, 1);
    munit_assert_int(failed, ==, results[i] != TC_TLV_END);
    munit_assert_memory_equal(sizeof out, &out, &saved);
    munit_assert_size(work, ==, 100);
  }
  return MUNIT_OK;
}

TC_TEST(trust_arguments)
{
  enum {
    VALID,
    SOURCE,
    OPTIONS,
    TREE,
    WORK,
    VALIDATION,
    SEARCH,
    ANCHOR_CALLBACK,
    ANCHOR_INDEX,
    EMPTY_ANCHORS,
    CASE_COUNT
  };
  const TC_X509_path_options options = {0};
  const TC_X509_path_workspace validation = {0};
  const TC_X509_search_workspace search = {0};
  munit_assert_false(tc_x509_crl_trust_valid(NULL));
  for (unsigned scenario = VALID; scenario < CASE_COUNT; ++scenario) {
    size_t work = 100;
    tc_pki_tree_workspace tree = {NULL, 0, &work};
    TC_X509_store_source source = {NULL, 0, 1, NULL, tc_pki_source_guard_anchor};
    tc_x509_crl_trust trust = {&source,
                               0,
                               &options,
                               &tree,
                               &validation,
                               &search,
                               &(TC_X509_revocation_time){(&options)->at, 0, 0}};
    switch (scenario) {
    case SOURCE:
      trust.source = NULL;
      break;
    case OPTIONS:
      trust.options = NULL;
      break;
    case TREE:
      trust.tree = NULL;
      break;
    case WORK:
      tree.work = NULL;
      break;
    case VALIDATION:
      trust.validation = NULL;
      break;
    case SEARCH:
      trust.search = NULL;
      break;
    case ANCHOR_CALLBACK:
      source.anchor = NULL;
      break;
    case ANCHOR_INDEX:
      trust.anchor_index = source.anchor_count;
      break;
    case EMPTY_ANCHORS:
      source.anchor_count = 0;
      break;
    default:
      break;
    }
    munit_assert_int(tc_x509_crl_trust_valid(&trust), ==, scenario == VALID);
    munit_assert_size(work, ==, 100);
  }
  return MUNIT_OK;
}

TC_TEST(dependencies)
{
  static const uint8_t first[] = {1, 2}, duplicate[] = {1, 2}, second[] = {1, 3};
  const TC_bytes a = {first, sizeof first}, b = {second, sizeof second};
  TC_X509_revocation_node nodes[1] = {0}, saved[1];
  size_t count = 0, index = SIZE_MAX, work = 0;
  munit_assert_int(tc_x509_crl_dependency_find(nodes, 1, &count, a, &work, &index), ==, TC_TLV_OK);
  munit_assert_size(count, ==, 1);
  munit_assert_size(index, ==, 0);
  munit_assert_ptr_equal(nodes[0].certificate.data, first);
  nodes[0].status = TC_X509_REVOCATION_REVOKED;
  memcpy(saved, nodes, sizeof nodes);
  for (size_t budget = 0; budget <= sizeof first; ++budget) {
    work = budget;
    index = SIZE_MAX;
    munit_assert_int(tc_x509_crl_dependency_find(nodes, 1, &count, a, &work, &index), ==,
                     TC_TLV_LIMIT);
    munit_assert_size(index, ==, SIZE_MAX);
    munit_assert_size(count, ==, 1);
    munit_assert_memory_equal(sizeof nodes, nodes, saved);
  }
  work = 1 + sizeof first;
  munit_assert_int(tc_x509_crl_dependency_find(
                       nodes, 1, &count, (TC_bytes){duplicate, sizeof duplicate}, &work, &index),
                   ==, TC_TLV_OK);
  munit_assert_size(index, ==, 0);
  munit_assert_size(work, ==, 0);
  munit_assert_memory_equal(sizeof nodes, nodes, saved);
  work = 1 + sizeof first;
  index = SIZE_MAX;
  munit_assert_int(tc_x509_crl_dependency_find(nodes, 1, &count, b, &work, &index), ==,
                   TC_TLV_LIMIT);
  munit_assert_size(index, ==, SIZE_MAX);
  munit_assert_memory_equal(sizeof nodes, nodes, saved);
  return MUNIT_OK;
}

TC_TEST(indexed_dependencies)
{
  static const uint8_t bytes[] = {0, 1, 2, 3, 0};
  TC_X509_revocation_node nodes[4] = {0};
  size_t count = 0, index = SIZE_MAX, work = 100;
  for (size_t i = 0; i < 4; ++i) {
    if (i == 3)
      work = 2;
    munit_assert_int(tc_x509_crl_dependency_find_indexed(nodes, 4, &count, (TC_bytes){bytes + i, 1},
                                                         &work, &index),
                     ==, TC_TLV_OK);
    munit_assert_size(index, ==, i);
  }
  munit_assert_size(count, ==, 4);
  work = 10;
  munit_assert_int(tc_x509_crl_dependency_find_indexed(nodes, 4, &count, (TC_bytes){bytes + 4, 1},
                                                       &work, &index),
                   ==, TC_TLV_OK);
  munit_assert_size(index, ==, 0);
  count = 0;
  work = 100;
  static const uint8_t collision[] = {0, 4, 8, 12};
  for (size_t i = 0; i < sizeof collision; ++i) {
    munit_assert_int(tc_x509_crl_dependency_find_indexed(
                         nodes, 4, &count, (TC_bytes){collision + i, 1}, &work, &index),
                     ==, TC_TLV_OK);
    munit_assert_size(index, ==, i);
  }
  work = 10;
  munit_assert_int(tc_x509_crl_dependency_find_indexed(nodes, 4, &count,
                                                       (TC_bytes){collision + 1, 1}, &work, &index),
                   ==, TC_TLV_OK);
  munit_assert_size(index, ==, 1);
  return MUNIT_OK;
}

TC_TEST(indexed_scopes)
{
  const uint8_t issuer[] = {0x30, 12, 0x31, 10, 0x30, 8, 6, 3, 0x55, 4, 3, 0x0c, 1, 'A'};
  const uint8_t other[] = {0x30, 12, 0x31, 10, 0x30, 8, 6, 3, 0x55, 4, 3, 0x0c, 1, 'B'};
  const uint8_t distribution[] = {1, 2}, different[] = {5, 2};
  TC_X509_crl_record records[4] = {0};
  TC_X509_revocation_scope slots[4] = {0};
  TC_TLV_frame frames[16];
  uint32_t left[16], right[16];
  uint8_t used[2];
  const TC_X509_name_workspace names = {left, right, 16, used, 2};
  const TC_TLV_limits limits = {128, 128, 16, 16};
  size_t work = 1000;
  const tc_pki_tree_workspace tree = {frames, 16, &work};
  const TC_X509_crl_index index = {records, 4, 0};
  for (size_t i = 0; i < 4; ++i) {
    records[i].crl.issuer = (TC_bytes){issuer, sizeof issuer};
    records[i].extensions.present = TC_X509_CRL_EXT_DISTRIBUTION;
    records[i].extensions.distribution_encoded = (TC_bytes){distribution, sizeof distribution};
  }
  records[2].crl.issuer = (TC_bytes){other, sizeof other};
  records[3].extensions.distribution_encoded = (TC_bytes){different, sizeof different};
  munit_assert_int(tc_x509_crl_scopes_index(&index, &limits, &tree, &names, slots, 3), ==,
                   TC_TLV_LIMIT);
  munit_assert_int(tc_x509_crl_scopes_index(&index, &limits, &tree, &names, slots, 4), ==,
                   TC_TLV_OK);
  munit_assert_size(slots[0].representative, ==, 0);
  munit_assert_size(slots[1].representative, ==, 0);
  munit_assert_size(slots[2].representative, ==, 2);
  munit_assert_size(slots[3].representative, ==, 3);
  return MUNIT_OK;
}

TC_TEST(dependency_status)
{
  static const uint8_t encoded[] = {1, 2};
  const TC_bytes certificate = {encoded, sizeof encoded};
  const TC_X509_revocation_status statuses[] = {TC_X509_REVOCATION_GOOD, TC_X509_REVOCATION_REVOKED,
                                                TC_X509_REVOCATION_UNDETERMINED,
                                                (TC_X509_revocation_status)-1};
  const TC_X509_path_status expected[] = {TC_X509_PATH_VALID, TC_X509_PATH_INVALID,
                                          TC_X509_PATH_UNSUPPORTED, TC_X509_PATH_ERROR};
  TC_X509_search_report path = {0};
  path.path = &certificate;
  path.count = 1;
  TC_X509_revocation_node node = {.certificate = certificate,
                                  .status = TC_X509_REVOCATION_UNDETERMINED};
  tc_x509_crl_resolution_workspace workspace = {0};
  workspace.nodes = &node;
  workspace.node_capacity = 1;
  for (size_t i = 0; i < sizeof statuses / sizeof *statuses; ++i) {
    size_t count = 1, work = 100;
    node.status = statuses[i];
    munit_assert_int(
        tc_x509_crl_dependencies_path(&path, &workspace, &count, NULL, 0, SIZE_MAX, &work), ==,
        expected[i]);
    munit_assert_size(count, ==, 1);
    munit_assert_int(node.status, ==, statuses[i]);
  }
  size_t count = 1, work = 100;
  node.status = TC_X509_REVOCATION_REVOKED;
  munit_assert_int(tc_x509_crl_dependencies_path(&path, &workspace, &count, NULL, 0, 0, &work), ==,
                   TC_X509_PATH_INVALID);
  node.status = TC_X509_REVOCATION_UNDETERMINED;
  munit_assert_int(tc_x509_crl_dependencies_path(&path, &workspace, &count, NULL, 0, 0, &work), ==,
                   TC_X509_PATH_VALID);
  munit_assert_int(node.status, ==, TC_X509_REVOCATION_UNDETERMINED);
  count = 0;
  munit_assert_int(
      tc_x509_crl_dependencies_path(&path, &workspace, &count, NULL, 0, SIZE_MAX, &work), ==,
      TC_X509_PATH_UNSUPPORTED);
  munit_assert_size(count, ==, 1);
  munit_assert_int(node.status, ==, TC_X509_REVOCATION_UNDETERMINED);
  munit_assert_ptr_equal(node.certificate.data, encoded);

  /* An uncovered signer stays unresolved unless the caller reports
   * uncovered members, which records that the signer was accepted. */
  node.status = (TC_X509_revocation_status)TC_X509_CRL_NODE_UNCOVERED;
  count = 1;
  munit_assert_int(
      tc_x509_crl_dependencies_path(&path, &workspace, &count, NULL, 0, SIZE_MAX, &work), ==,
      TC_X509_PATH_UNSUPPORTED);
  uint8_t uncovered_used = 0;
  workspace.uncovered_used = &uncovered_used;
  munit_assert_int(
      tc_x509_crl_dependencies_path(&path, &workspace, &count, NULL, 0, SIZE_MAX, &work), ==,
      TC_X509_PATH_VALID);
  munit_assert_uint8(uncovered_used, ==, 1);
  munit_assert_int(node.status, ==, TC_X509_CRL_NODE_UNCOVERED);

  static const uint8_t ancestor_bytes[] = {3, 4};
  const TC_bytes chain[] = {{ancestor_bytes, sizeof ancestor_bytes}, certificate};
  TC_X509_revocation_node chain_nodes[] = {
      {.certificate = chain[0], .status = TC_X509_REVOCATION_UNDETERMINED},
      {.certificate = chain[1], .status = TC_X509_REVOCATION_UNDETERMINED},
  };
  path.path = chain;
  path.count = 2;
  workspace.nodes = chain_nodes;
  workspace.node_capacity = 2;
  count = 2;
  work = 100;
  munit_assert_int(tc_x509_crl_dependencies_path(&path, &workspace, &count, NULL, 0, 1, &work), ==,
                   TC_X509_PATH_UNSUPPORTED);
  chain_nodes[0].status = TC_X509_REVOCATION_GOOD;
  munit_assert_int(tc_x509_crl_dependencies_path(&path, &workspace, &count, NULL, 0, 1, &work), ==,
                   TC_X509_PATH_VALID);
  return MUNIT_OK;
}

TC_TEST(self_issued_intermediate_cannot_override_anchor_crl)
{
  static const uint8_t anchor_bytes[] = {0x30, 1, 0};
  static const uint8_t intermediate_bytes[] = {0x30, 1, 1};
  const TC_bytes signer_path[] = {{anchor_bytes, sizeof anchor_bytes},
                                  {intermediate_bytes, sizeof intermediate_bytes}};
  TC_X509_revocation_node nodes[] = {
      {.certificate = signer_path[0], .status = TC_X509_REVOCATION_GOOD},
      {.certificate = signer_path[1], .status = TC_X509_REVOCATION_REVOKED},
  };
  const TC_X509_search_report path = {.path = signer_path, .count = 2};
  const tc_x509_crl_resolution_workspace workspace = {
      .nodes = nodes,
      .node_capacity = sizeof nodes / sizeof *nodes,
  };
  size_t count = sizeof nodes / sizeof *nodes;
  size_t work = 100;

  /* This gate runs after CRL signature and cRLSign checks. The trust anchor's
   * authenticated CRL has already revoked the intermediate. */
  munit_assert_int(
      tc_x509_crl_dependencies_path(&path, &workspace, &count, NULL, 0, SIZE_MAX, &work), ==,
      TC_X509_PATH_INVALID);

  /* Scope evaluation holds a fresher proposal pending until this gate
   * succeeds. A separate attempt by the self-issued intermediate remains
   * unresolved and cannot replace the authenticated revocation result. */
  nodes[1].status = TC_X509_REVOCATION_UNDETERMINED;
  work = 100;
  munit_assert_int(
      tc_x509_crl_dependencies_path(&path, &workspace, &count, NULL, 0, SIZE_MAX, &work), ==,
      TC_X509_PATH_UNSUPPORTED);
  munit_assert_int(nodes[1].status, ==, TC_X509_REVOCATION_UNDETERMINED);
  return MUNIT_OK;
}

TC_TEST(dependency_failures)
{
  enum {
    PATH,
    WORKSPACE,
    COUNT,
    WORK,
    PATH_BYTES,
    WRITES,
    NODES,
    COUNT_RANGE,
    OVERLAP,
    NO_WORK,
    CASE_COUNT
  };
  static const uint8_t encoded[] = {1, 2};
  const TC_bytes certificate = {encoded, sizeof encoded};
  for (unsigned scenario = 0; scenario < CASE_COUNT; ++scenario) {
    TC_X509_revocation_node node = {.certificate = certificate, .status = TC_X509_REVOCATION_GOOD},
                            saved;
    memcpy(&saved, &node, sizeof node);
    TC_X509_search_report path = {0};
    path.path = scenario == PATH_BYTES ? NULL : &certificate;
    path.count = 1;
    tc_x509_crl_resolution_workspace workspace = {0};
    workspace.nodes = scenario == NODES ? NULL : &node;
    workspace.node_capacity = 1;
    size_t count = scenario == COUNT_RANGE ? 2 : 1;
    const size_t initial_count = count;
    size_t work = scenario == NO_WORK ? 0 : 100;
    const TC_bytes* writes = scenario == OVERLAP ? &certificate : NULL;
    const size_t write_count = scenario == WRITES || scenario == OVERLAP ? 1 : 0;
    munit_assert_int(tc_x509_crl_dependencies_path(
                         scenario == PATH ? NULL : &path, scenario == WORKSPACE ? NULL : &workspace,
                         scenario == COUNT ? NULL : &count, writes, write_count, SIZE_MAX,
                         scenario == WORK ? NULL : &work),
                     ==, scenario == NO_WORK ? TC_X509_PATH_LIMIT : TC_X509_PATH_ERROR);
    munit_assert_size(count, ==, initial_count);
    munit_assert_memory_equal(sizeof node, &node, &saved);
  }
  return MUNIT_OK;
}

enum {
  RESOLVE_CHAIN,
  RESOLVE_CYCLE,
  RESOLVE_STOP,
  RESOLVE_WORK_INCREASE,
  RESOLVE_COUNT_INCREASE,
  RESOLVE_COUNT_DECREASE,
  RESOLVE_STOP_OK,
  RESOLVE_BAD_EVIDENCE,
  RESOLVE_PARTIAL,
  RESOLVE_INVALID,
  RESOLVE_LIMIT,
  RESOLVE_NO_EVIDENCE,
  RESOLVE_CASE_COUNT
};
typedef struct {
  TC_X509_revocation_node* nodes;
  size_t* count;
  size_t* work;
  unsigned scenario, calls;
} resolution_fixture;

static TC_TLV_result evaluate_node(void* context, size_t index, TC_X509_crl_evidence* evidence,
                                   int* stop)
{
  resolution_fixture* state = context;
  ++state->calls;
  if (state->scenario == RESOLVE_STOP) {
    *stop = 1;
    return TC_TLV_INVALID;
  }
  if (state->scenario == RESOLVE_WORK_INCREASE) {
    ++*state->work;
    return TC_TLV_UNSUPPORTED;
  }
  if (state->scenario == RESOLVE_COUNT_INCREASE) {
    *state->count = 3;
    return TC_TLV_UNSUPPORTED;
  }
  if (state->scenario == RESOLVE_COUNT_DECREASE) {
    *state->count = 0;
    return TC_TLV_UNSUPPORTED;
  }
  if (state->scenario == RESOLVE_STOP_OK) {
    *stop = 1;
    return TC_TLV_OK;
  }
  if (state->scenario == RESOLVE_BAD_EVIDENCE) {
    evidence->revocation.found = 2;
    return TC_TLV_OK;
  }
  if (state->scenario == RESOLVE_PARTIAL)
    return TC_TLV_OK;
  if (state->scenario == RESOLVE_INVALID)
    return TC_TLV_INVALID;
  if (state->scenario == RESOLVE_LIMIT)
    return TC_TLV_LIMIT;
  if (state->scenario == RESOLVE_CYCLE)
    return TC_TLV_UNSUPPORTED;
  if (state->scenario == RESOLVE_NO_EVIDENCE)
    return TC_TLV_END;
  if (index == 0 && *state->count == 1) {
    *state->count = 2;
    return TC_TLV_UNSUPPORTED;
  }
  if (index == 0 && state->nodes[1].status != TC_X509_REVOCATION_GOOD)
    return TC_TLV_UNSUPPORTED;
  evidence->reasons = TC_X509_CRL_ALL_REASONS;
  return TC_TLV_OK;
}

TC_TEST(resolution)
{
  const TC_TLV_result expected[] = {TC_TLV_OK,       TC_TLV_UNSUPPORTED, TC_TLV_INVALID,
                                    TC_TLV_ARGUMENT, TC_TLV_ARGUMENT,    TC_TLV_ARGUMENT,
                                    TC_TLV_ARGUMENT, TC_TLV_ARGUMENT,    TC_TLV_UNSUPPORTED,
                                    TC_TLV_INVALID,  TC_TLV_LIMIT,       TC_TLV_END};
  for (unsigned scenario = RESOLVE_CHAIN; scenario < RESOLVE_CASE_COUNT; ++scenario) {
    TC_X509_revocation_node nodes[2] = {0};
    size_t count = 1, work = 100;
    resolution_fixture state = {nodes, &count, &work, scenario, 0};
    TC_X509_crl_evidence out, saved;
    memset(&out, 0xa5, sizeof out);
    memcpy(&saved, &out, sizeof out);
    munit_assert_int(
        tc_x509_crl_nodes_resolve(nodes, 2, &count, 0, &work, evaluate_node, &state, &out), ==,
        expected[scenario]);
    if (scenario == RESOLVE_CHAIN) {
      munit_assert_uint(state.calls, ==, 3);
      munit_assert_uint(out.reasons, ==, TC_X509_CRL_ALL_REASONS);
      munit_assert_int(nodes[0].status, ==, TC_X509_REVOCATION_GOOD);
      munit_assert_int(nodes[1].status, ==, TC_X509_REVOCATION_GOOD);
    } else {
      munit_assert_uint(state.calls, ==, 1);
      munit_assert_memory_equal(sizeof out, &out, &saved);
    }
  }
  return MUNIT_OK;
}

typedef struct {
  size_t calls, fail_at, revoked_at;
  TC_TLV_result result;
  int complete;
  size_t uncovered_at;
} path_fixture;

static TC_TLV_result resolve_certificate(void* context, size_t index, TC_bytes certificate,
                                         TC_X509_crl_evidence* evidence)
{
  path_fixture* state = context;
  munit_assert_size(certificate.length, ==, 1);
  munit_assert_size(index, ==, state->calls);
  munit_assert_size(certificate.data[0], ==, state->calls);
  if (state->calls == state->uncovered_at) {
    ++state->calls;
    return TC_TLV_END;
  }
  if (state->calls++ == state->fail_at)
    return state->result;
  if (state->complete)
    evidence->reasons = TC_X509_CRL_ALL_REASONS;
  if (state->calls - 1 == state->revoked_at) {
    evidence->revocation.found = 1;
    evidence->revocation.revoked_at = (TC_X509_time){2025, 1, 2, 3, 4, 5};
  }
  return TC_TLV_OK;
}

TC_TEST(held_path)
{
  enum { COMPLETE, LATER_LIMIT, INCOMPLETE, FIRST_REVOKED, LAST_REVOKED, CASE_COUNT };
  static const uint8_t bytes[] = {0, 1};
  const TC_bytes chain[] = {{bytes, 1}, {bytes + 1, 1}};
  for (unsigned scenario = 0; scenario < CASE_COUNT; ++scenario) {
    const size_t revoked_at = scenario == FIRST_REVOKED  ? 0
                              : scenario == LAST_REVOKED ? 1
                                                         : SIZE_MAX;
    path_fixture state = {0,
                          scenario == LATER_LIMIT ? 1 : SIZE_MAX,
                          revoked_at,
                          TC_TLV_LIMIT,
                          scenario != INCOMPLETE,
                          SIZE_MAX};
    TC_X509_revocation_report out, saved;
    memset(&out, 0xa5, sizeof out);
    memcpy(&saved, &out, sizeof out);
    munit_assert_int(tc_x509_crl_path_resolve(chain, 2, resolve_certificate, &state, 0, &out), ==,
                     scenario == LATER_LIMIT  ? TC_TLV_LIMIT
                     : scenario == INCOMPLETE ? TC_TLV_UNSUPPORTED
                                              : TC_TLV_OK);
    munit_assert_size(state.calls, ==, scenario == INCOMPLETE || scenario == FIRST_REVOKED ? 1 : 2);
    if (scenario == COMPLETE) {
      munit_assert_int(out.status, ==, TC_X509_REVOCATION_GOOD);
      munit_assert_size(out.certificate_index, ==, SIZE_MAX);
    } else if (revoked_at != SIZE_MAX) {
      munit_assert_int(out.status, ==, TC_X509_REVOCATION_REVOKED);
      munit_assert_size(out.certificate_index, ==, revoked_at);
      munit_assert_int(out.evidence.revocation.found, ==, 1);
      munit_assert_uint(out.evidence.revocation.revoked_at.year, ==, 2025);
      munit_assert_uint(out.evidence.revocation.revoked_at.second, ==, 5);
    } else
      munit_assert_memory_equal(sizeof out, &out, &saved);
  }
  return MUNIT_OK;
}

/* A member without evidence (END from its resolver, or incomplete reasons)
 * fails the whole path unless the caller asks for uncovered members to be
 * reported. Reporting still checks every later member, and REVOKED or a
 * later failure takes precedence over the uncovered member. */
TC_TEST(held_path_uncovered)
{
  enum { LATER_GOOD, LATER_REVOKED, LATER_LIMIT, INCOMPLETE, CASE_COUNT };
  static const uint8_t bytes[] = {0, 1};
  const TC_bytes chain[] = {{bytes, 1}, {bytes + 1, 1}};
  for (unsigned scenario = 0; scenario < CASE_COUNT; ++scenario) {
    for (int report = 0; report <= 1; ++report) {
      path_fixture state = {0,
                            scenario == LATER_LIMIT ? 1 : SIZE_MAX,
                            scenario == LATER_REVOKED ? 1 : SIZE_MAX,
                            TC_TLV_LIMIT,
                            scenario != INCOMPLETE,
                            scenario == INCOMPLETE ? SIZE_MAX : 0};
      TC_X509_revocation_report out, saved;
      memset(&out, 0xa5, sizeof out);
      memcpy(&saved, &out, sizeof out);
      const TC_TLV_result result =
          tc_x509_crl_path_resolve(chain, 2, resolve_certificate, &state, report, &out);
      if (!report) {
        munit_assert_int(result, ==, TC_TLV_UNSUPPORTED);
        munit_assert_size(state.calls, ==, 1);
        munit_assert_memory_equal(sizeof out, &out, &saved);
        continue;
      }
      munit_assert_size(state.calls, ==, 2);
      if (scenario == LATER_LIMIT) {
        munit_assert_int(result, ==, TC_TLV_LIMIT);
        munit_assert_memory_equal(sizeof out, &out, &saved);
        continue;
      }
      munit_assert_int(result, ==, TC_TLV_OK);
      if (scenario == LATER_REVOKED) {
        munit_assert_int(out.status, ==, TC_X509_REVOCATION_REVOKED);
        munit_assert_size(out.certificate_index, ==, 1);
        munit_assert_int(out.evidence.revocation.found, ==, 1);
      } else {
        munit_assert_int(out.status, ==, TC_X509_REVOCATION_UNDETERMINED);
        munit_assert_size(out.certificate_index, ==, 0);
        munit_assert_uint(out.evidence.reasons, ==, 0);
        munit_assert_int(out.evidence.revocation.found, ==, 0);
      }
    }
  }
  return MUNIT_OK;
}

TC_TEST(storage_spans)
{
  enum { TREE_LARGER, VALIDATION_LARGER, SEPARATE, MISSING_STATES, FRAME_OVERFLOW, CASE_COUNT };
  TC_TLV_frame frames[2], other[2];
  uint8_t states[2];
  const TC_X509_path_options options = {0};
  const TC_X509_search_workspace search = {0};
  const TC_X509_store_source source = {NULL, 0, 1, NULL, tc_pki_source_guard_anchor};
  for (unsigned scenario = 0; scenario < CASE_COUNT; ++scenario) {
    size_t work = 100;
    TC_X509_path_workspace validation = {0};
    validation.frames.data = frames;
    validation.frames.capacity = scenario == VALIDATION_LARGER ? 2 : 1;
    tc_pki_tree_workspace tree = {scenario == SEPARATE ? other : frames,
                                  scenario == VALIDATION_LARGER ? 1 : 2, &work};
    if (scenario == FRAME_OVERFLOW)
      tree.capacity = SIZE_MAX;
    const tc_x509_crl_trust trust = {&source,
                                     0,
                                     &options,
                                     &tree,
                                     &validation,
                                     &search,
                                     &(TC_X509_revocation_time){(&options)->at, 0, 0}};
    TC_X509_crl_evidence evidence = {0};
    tc_x509_crl_scope_processing processing = {0};
    processing.states = scenario == MISSING_STATES ? NULL : states;
    processing.capacity = sizeof states;
    processing.evidence = &evidence;
    TC_X509_search_report out;
    TC_bytes writes[CRL_SCOPE_WRITES], saved[CRL_SCOPE_WRITES];
    memset(writes, 0xa5, sizeof writes);
    memcpy(saved, writes, sizeof writes);
    munit_assert_int(scope_writes_result(&processing, &trust, &out, writes), ==,
                     scenario == MISSING_STATES || scenario == FRAME_OVERFLOW ? TC_TLV_ARGUMENT
                                                                              : TC_TLV_OK);
    munit_assert_size(work, ==, 100);
    munit_assert_memory_equal(sizeof writes - CRL_SCOPE_NODES * sizeof *writes,
                              writes + CRL_SCOPE_NODES, saved + CRL_SCOPE_NODES);
    if (scenario <= SEPARATE) {
      munit_assert_ptr_equal(writes[TC_X509_PATH_STORAGE_FRAMES].data, frames);
      munit_assert_size(writes[TC_X509_PATH_STORAGE_FRAMES].length, ==,
                        (scenario == SEPARATE ? 1 : 2) * sizeof *frames);
      munit_assert_size(writes[CRL_SCOPE_TREE].length, ==, scenario == SEPARATE ? sizeof other : 0);
      munit_assert_ptr_equal(writes[CRL_SCOPE_STATES].data, states);
      munit_assert_ptr_equal(writes[CRL_SCOPE_EVIDENCE].data, &evidence);
      munit_assert_ptr_equal(writes[CRL_SCOPE_RESULT].data, &out);
      munit_assert_ptr_equal(writes[CRL_SCOPE_WORK].data, &work);
    }
  }
  return MUNIT_OK;
}

TC_TEST(record_storage)
{
  uint8_t byte = 0;
  const TC_bytes write = {&byte, 1};
  TC_X509_crl_record record = {0};
  TC_X509_crl_index index = {0};
  index.records = &record;
  index.count = 1;
  TC_bytes* fields[] = {&record.crl.encoded,
                        &record.crl.tbs,
                        &record.crl.issuer,
                        &record.crl.signature,
                        &record.crl.revoked,
                        &record.crl.extensions,
                        &record.crl.signature_algorithm.oid,
                        &record.crl.signature_algorithm.parameters,
                        &record.extensions.number,
                        &record.extensions.base_number,
                        &record.extensions.distribution_encoded,
                        &record.extensions.freshest,
                        &record.extensions.issuer_alt,
                        &record.extensions.unknown_critical_oid,
                        &record.extensions.authority.key_identifier,
                        &record.extensions.authority.issuer,
                        &record.extensions.authority.serial,
                        &record.extensions.distribution.name.encoded,
                        &record.extensions.distribution.name.contents};
  for (size_t i = 0; i < sizeof fields / sizeof *fields; ++i) {
    size_t work = 1000;
    *fields[i] = write;
    munit_assert_int(index_inputs(&index, write, &work), ==, TC_TLV_ARGUMENT);
    *fields[i] = (TC_bytes){NULL, 0};
  }
  size_t work = 1000;
  munit_assert_int(index_inputs(&index, write, &work), ==, TC_TLV_OK);
  return MUNIT_OK;
}

TC_TEST(scope_inputs)
{
  uint8_t byte = 0;
  const TC_bytes bytes = {&byte, 1};
  TC_X509_certificate certificate = {0};
  tc_pki_distribution_point point = {0};
  tc_x509_crl_query query = {&certificate, &point, 0};
  TC_X509_crl_index index = {0};
  TC_X509_path_options options = {0};
  TC_X509_path_workspace validation = {0};
  TC_X509_search_workspace search = {0};
  TC_X509_store_source source = {NULL, 0, 1, NULL, tc_pki_source_guard_anchor};
  size_t work = 1000;
  tc_pki_tree_workspace tree = {NULL, 0, &work};
  const tc_x509_crl_trust trust = {&source,
                                   0,
                                   &options,
                                   &tree,
                                   &validation,
                                   &search,
                                   &(TC_X509_revocation_time){(&options)->at, 0, 0}};
  tc_x509_crl_scope_processing processing = {0};
  processing.index = &index;
  processing.query = &query;
#define OBJECT_SPAN(object)                                                                        \
  {                                                                                                \
    (const uint8_t*)&(object), sizeof(object)                                                      \
  }
  const TC_bytes metadata[] = {
      OBJECT_SPAN(index),      OBJECT_SPAN(query),  OBJECT_SPAN(certificate),
      OBJECT_SPAN(point),      OBJECT_SPAN(source), OBJECT_SPAN(options),
      OBJECT_SPAN(validation), OBJECT_SPAN(search), OBJECT_SPAN(tree)};
#undef OBJECT_SPAN
  TC_bytes* fields[] = {&certificate.encoded,
                        &certificate.extensions,
                        &certificate.issuer,
                        &certificate.serial,
                        &point.name.encoded,
                        &point.name.contents,
                        &point.issuer,
                        &options.purpose,
                        &options.anchor_names.permitted,
                        &options.anchor_names.excluded};
  for (size_t i = 0; i < sizeof metadata / sizeof *metadata; ++i) {
    work = 1000;
    munit_assert_int(scope_inputs_result(&processing, &trust, metadata[i], &work), ==,
                     TC_TLV_ARGUMENT);
  }
  for (size_t i = 0; i < sizeof fields / sizeof *fields; ++i) {
    work = 1000;
    *fields[i] = bytes;
    munit_assert_int(scope_inputs_result(&processing, &trust, bytes, &work), ==, TC_TLV_ARGUMENT);
    *fields[i] = (TC_bytes){NULL, 0};
  }
  work = 1000;
  munit_assert_int(scope_inputs_result(&processing, &trust, bytes, &work), ==, TC_TLV_OK);
  work = 0;
  munit_assert_int(scope_inputs_result(&processing, &trust, bytes, &work), ==, TC_TLV_LIMIT);
  return MUNIT_OK;
}

static TC_TLV_result unexpected_search(const void* candidates,
                                       const tc_x509_crl_signer_query* query,
                                       const tc_x509_crl_trust* trust, TC_X509_search_report* out,
                                       int* failed)
{
  const TC_X509_crl* crl = query->crl;
  const TC_X509_crl_extensions* extensions = query->extensions;
  tc_x509_crl_attempt attempt = query->attempt;
  const void* context = query->context;
  (void)candidates;
  (void)crl;
  (void)extensions;
  (void)trust;
  (void)attempt;
  (void)context;
  (void)out;
  (void)failed;
  munit_error("Rejected CRL records must be filtered before signer search");
}

TC_TEST(scope_traversal)
{
  enum {
    EMPTY,
    BAD_REFERENCE,
    MISSING_RECORDS,
    INVALID_RECORD,
    UNSUPPORTED_RECORD,
    NO_WORK,
    CASE_COUNT
  };
  const TC_X509_path_options options = {0};
  const TC_X509_path_workspace validation = {0};
  const TC_X509_search_workspace search = {0};
  const TC_X509_certificate certificate = {0};
  const tc_pki_distribution_point point = {0};
  tc_x509_crl_query query = {0};
  query.certificate = &certificate;
  query.point = &point;
  TC_X509_search_report out, saved;
  memset(&saved, 0xa5, sizeof saved);
  for (unsigned scenario = EMPTY; scenario < CASE_COUNT; ++scenario) {
    size_t work = scenario == NO_WORK ? 0 : 100;
    const tc_pki_tree_workspace tree = {NULL, 0, &work};
    const TC_X509_store_source source = {NULL, 0, 1, NULL, tc_pki_source_guard_anchor};
    const tc_x509_crl_trust trust = {&source,
                                     0,
                                     &options,
                                     &tree,
                                     &validation,
                                     &search,
                                     &(TC_X509_revocation_time){(&options)->at, 0, 0}};
    TC_X509_crl_record record = {0};
    record.policy = TC_TLV_INVALID;
    TC_X509_crl_index index = {0};
    index.records = &record;
    index.count = 1;
    TC_X509_crl_evidence evidence = {0};
    const TC_X509_crl_evidence before = evidence;
    tc_x509_crl_scope_processing processing = {0};
    processing.index = &index;
    processing.query = &query;
    processing.evidence = &evidence;
    tc_x509_crl_certificate_fields fields = {0};
    TC_TLV_reader reader = {0};
    int failed = 0;
    TC_TLV_result expected = TC_TLV_ARGUMENT;
    switch (scenario) {
    case EMPTY:
      index.count = 0;
      expected = TC_TLV_END;
      break;
    case BAD_REFERENCE:
      processing.reference = index.count + 1;
      break;
    case MISSING_RECORDS:
      index.records = NULL;
      break;
    case INVALID_RECORD:
      expected = TC_TLV_INVALID;
      break;
    case UNSUPPORTED_RECORD:
      record.policy = expected = TC_TLV_UNSUPPORTED;
      break;
    case NO_WORK:
      expected = TC_TLV_LIMIT;
      break;
    }
    out = saved;
    munit_assert_int(tc_x509_crl_scopes(&(tc_x509_crl_searcher){NULL, unexpected_search},
                                        &processing, &trust, &fields, &reader, 1, &failed, &out),
                     ==, expected);
    munit_assert_memory_equal(sizeof evidence, &evidence, &before);
    munit_assert_memory_equal(sizeof out, &out, &saved);
    munit_assert_int(failed, ==, 0);
    munit_assert_size(
        work, ==,
        scenario == NO_WORK
            ? 0
            : (scenario == INVALID_RECORD || scenario == UNSUPPORTED_RECORD ? 99 : 100));
  }
  return MUNIT_OK;
}

TC_TEST(path_inputs)
{
  enum {
    VALID,
    CHAIN_OVERLAP,
    CERTIFICATE_OVERLAP,
    OPTIONS_OVERLAP,
    WORKSPACE_OVERLAP,
    MISSING_CHAIN,
    EMPTY_CERTIFICATE,
    MISSING_CERTIFICATE,
    COUNT_OVERFLOW,
    NO_WORK,
    CASE_COUNT
  };
  const uint8_t encoded[] = {1, 2};
  uint8_t scratch;
  for (unsigned scenario = VALID; scenario < CASE_COUNT; ++scenario) {
    TC_bytes chain[] = {{encoded, sizeof encoded}};
    TC_bytes writes = {&scratch, sizeof scratch};
    tc_x509_crl_held_path path = {0};
    path.chain = chain;
    path.count = 1;
    path.metadata[CRL_PATH_OPTIONS] = (TC_bytes){encoded, sizeof encoded};
    path.metadata[CRL_PATH_WORKSPACE] = (TC_bytes){encoded, sizeof encoded};
    size_t work = scenario == NO_WORK ? 0 : 1000;
    switch (scenario) {
    case CHAIN_OVERLAP:
      writes = (TC_bytes){(const uint8_t*)chain, sizeof chain};
      break;
    case CERTIFICATE_OVERLAP:
      chain[0] = writes;
      break;
    case OPTIONS_OVERLAP:
      path.metadata[CRL_PATH_OPTIONS] = writes;
      break;
    case WORKSPACE_OVERLAP:
      path.metadata[CRL_PATH_WORKSPACE] = writes;
      break;
    case MISSING_CHAIN:
      path.chain = NULL;
      break;
    case EMPTY_CERTIFICATE:
      chain[0].length = 0;
      break;
    case MISSING_CERTIFICATE:
      chain[0].data = NULL;
      break;
    case COUNT_OVERFLOW:
      path.count = SIZE_MAX;
      break;
    default:
      break;
    }
    const tc_x509_crl_held_path saved = path;
    const TC_bytes saved_chain = chain[0];
    munit_assert_int(path_inputs_result(&path, writes, &work), ==,
                     scenario == VALID     ? TC_TLV_OK
                     : scenario == NO_WORK ? TC_TLV_LIMIT
                                           : TC_TLV_ARGUMENT);
    munit_assert_memory_equal(sizeof path, &path, &saved);
    munit_assert_memory_equal(sizeof saved_chain, chain, &saved_chain);
  }
  return MUNIT_OK;
}

TC_TEST(dependency_context)
{
  const uint8_t encoded[] = {1, 2};
  const TC_bytes certificate = {encoded, sizeof encoded};
  const TC_X509_path_options options = {0};
  const TC_X509_path_workspace validation = {0};
  const TC_X509_store_anchor anchor = {0};
  TC_X509_revocation_node nodes[1] = {0};
  tc_x509_crl_resolution_workspace workspace = {0};
  workspace.validation = &validation;
  workspace.nodes = nodes;
  workspace.node_capacity = 1;
  tc_x509_crl_dependencies dependencies = {&options, 0, &workspace, &anchor, NULL, 0, 0, SIZE_MAX};
  TC_X509_search_report path = {0};
  size_t work = 100, index = SIZE_MAX;
  munit_assert_int(tc_x509_crl_dependencies_check(NULL, &path, NULL, &work), ==,
                   TC_X509_PATH_ERROR);
  /* No current pair: nothing to establish, and the scope result stands. */
  munit_assert_int(tc_x509_crl_dependencies_check(&dependencies, &path, NULL, &work), ==,
                   TC_X509_PATH_VALID);
  path.anchor_index = 1;
  munit_assert_int(tc_x509_crl_dependencies_check(&dependencies, &path, NULL, &work), ==,
                   TC_X509_PATH_ERROR);
  munit_assert_size(work, ==, 100);
  munit_assert_int(tc_x509_crl_dependency_add(&dependencies, certificate, &work, &index), ==,
                   TC_TLV_OK);
  munit_assert_size(index, ==, 0);
  munit_assert_size(dependencies.count, ==, 1);
  munit_assert_ptr_equal(nodes[0].certificate.data, encoded);
  const TC_X509_revocation_node saved = nodes[0];
  dependencies.writes = &certificate;
  dependencies.write_count = 1;
  index = SIZE_MAX;
  munit_assert_int(tc_x509_crl_dependency_add(&dependencies, certificate, &work, &index), ==,
                   TC_TLV_ARGUMENT);
  munit_assert_size(index, ==, SIZE_MAX);
  munit_assert_size(dependencies.count, ==, 1);
  munit_assert_memory_equal(sizeof saved, nodes, &saved);
  dependencies.writes = NULL;
  munit_assert_int(tc_x509_crl_dependency_add(&dependencies, certificate, &work, &index), ==,
                   TC_TLV_ARGUMENT);
  dependencies.write_count = 0;
  work = 0;
  munit_assert_int(tc_x509_crl_dependency_add(&dependencies, certificate, &work, &index), ==,
                   TC_TLV_LIMIT);
  munit_assert_memory_equal(sizeof saved, nodes, &saved);
  munit_assert_size(index, ==, SIZE_MAX);
  return MUNIT_OK;
}

TC_TEST(dependency_read)
{
  enum { FRAME_CAPACITY = 8, OID_CAPACITY = 8, WORK_BUDGET = 100, ELEMENT_LIMIT = 20 };
  enum { TRUNCATED, BAD_INDEX, BAD_COUNT, MISSING_TREE, MISSING_BYTES, NO_WORK, CASE_COUNT };
  const uint8_t encoded[] = {0x30};
  TC_TLV_frame frames[FRAME_CAPACITY];
  TC_bytes oids[OID_CAPACITY];
  TC_X509_path_options options = {0};
  options.parsing = (TC_TLV_limits){WORK_BUDGET, WORK_BUDGET, ELEMENT_LIMIT, FRAME_CAPACITY};
  TC_X509_path_workspace validation = {0};
  validation.frames.data = frames;
  validation.frames.capacity = FRAME_CAPACITY;
  validation.oids = oids;
  validation.oid_capacity = OID_CAPACITY;
  TC_X509_certificate out, saved;
  memset(&saved, 0xa5, sizeof saved);
  for (unsigned scenario = TRUNCATED; scenario < CASE_COUNT; ++scenario) {
    size_t work = scenario == NO_WORK ? 0 : WORK_BUDGET;
    const tc_pki_tree_workspace tree = {frames, FRAME_CAPACITY, &work};
    TC_X509_revocation_node node = {.certificate = {encoded, sizeof encoded},
                                    .status = TC_X509_REVOCATION_UNDETERMINED};
    tc_x509_crl_resolution_workspace workspace = {0};
    workspace.tree = &tree;
    workspace.validation = &validation;
    workspace.nodes = &node;
    workspace.node_capacity = 1;
    tc_x509_crl_dependencies dependencies = {0};
    dependencies.options = &options;
    dependencies.workspace = &workspace;
    dependencies.count = 1;
    size_t index = 0;
    TC_TLV_result expected = TC_TLV_ARGUMENT;
    switch (scenario) {
    case TRUNCATED:
      expected = TC_TLV_MORE;
      break;
    case BAD_INDEX:
      index = 1;
      break;
    case BAD_COUNT:
      dependencies.count = 2;
      break;
    case MISSING_TREE:
      workspace.tree = NULL;
      break;
    case MISSING_BYTES:
      node.certificate.data = NULL;
      break;
    case NO_WORK:
      expected = TC_TLV_LIMIT;
      break;
    }
    out = saved;
    munit_assert_int(tc_x509_crl_dependency_read(&dependencies, index, &out), ==, expected);
    munit_assert_memory_equal(sizeof out, &out, &saved);
  }
  return MUNIT_OK;
}

TC_TEST(extra_inputs)
{
  enum {
    VALID,
    RESOLUTION_OVERLAP,
    WORKSPACE_OVERLAP,
    NODE_OVERLAP,
    MISSING_NODES,
    NO_WORK,
    CASE_COUNT
  };
  const uint8_t encoded[] = {1, 2};
  uint8_t scratch;
  const TC_bytes writes = {&scratch, sizeof scratch};
  for (unsigned scenario = VALID; scenario < CASE_COUNT; ++scenario) {
    TC_X509_revocation_node node;
    tc_x509_crl_extra_storage extra;
    memset(&node, 0, sizeof node);
    memset(&extra, 0, sizeof extra);
    node.certificate = (TC_bytes){encoded, sizeof encoded};
    node.status = TC_X509_REVOCATION_UNDETERMINED;
    extra.nodes = &node;
    extra.count = 1;
    extra.inputs[CRL_EXTRA_RESOLUTION] = node.certificate;
    extra.inputs[CRL_EXTRA_WORKSPACE] = node.certificate;
    size_t work = scenario == NO_WORK ? 0 : 100;
    switch (scenario) {
    case RESOLUTION_OVERLAP:
      extra.inputs[CRL_EXTRA_RESOLUTION] = writes;
      break;
    case WORKSPACE_OVERLAP:
      extra.inputs[CRL_EXTRA_WORKSPACE] = writes;
      break;
    case NODE_OVERLAP:
      node.certificate = writes;
      break;
    case MISSING_NODES:
      extra.nodes = NULL;
      break;
    default:
      break;
    }
    const tc_x509_crl_extra_storage saved = extra;
    const TC_X509_revocation_node saved_node = node;
    munit_assert_int(extra_inputs_result(&extra, writes, &work), ==,
                     scenario == VALID     ? TC_TLV_OK
                     : scenario == NO_WORK ? TC_TLV_LIMIT
                                           : TC_TLV_ARGUMENT);
    munit_assert_memory_equal(sizeof extra, &extra, &saved);
    munit_assert_memory_equal(sizeof node, &node, &saved_node);
  }
  return MUNIT_OK;
}

TC_TEST(resolve_dependencies)
{
  enum { NEW_CHAIN, CACHED, CYCLE, OVERLAP, NO_WORK, CASE_COUNT };
  const uint8_t first[] = {1, 2}, second[] = {1, 3};
  const TC_bytes target = {first, sizeof first};
  for (unsigned scenario = NEW_CHAIN; scenario < CASE_COUNT; ++scenario) {
    TC_X509_revocation_node nodes[2] = {
        {.certificate = target, .status = TC_X509_REVOCATION_UNDETERMINED},
        {.certificate = {second, sizeof second}, .status = TC_X509_REVOCATION_UNDETERMINED}};
    size_t work = scenario == NO_WORK ? 0 : 100;
    const tc_pki_tree_workspace tree = {NULL, 0, &work};
    tc_x509_crl_resolution_workspace workspace = {0};
    workspace.tree = &tree;
    workspace.nodes = nodes;
    workspace.node_capacity = 2;
    tc_x509_crl_dependencies dependencies = {0};
    dependencies.workspace = &workspace;
    tc_x509_crl_held_path path = {0};
    if (scenario == CACHED || scenario == NO_WORK)
      dependencies.count = path.dependency_count = 1;
    if (scenario == CACHED)
      nodes[0].status = TC_X509_REVOCATION_GOOD;
    if (scenario == OVERLAP) {
      dependencies.writes = &target;
      dependencies.write_count = 1;
    }
    const size_t initial_count = path.dependency_count;
    resolution_fixture state = {nodes, &dependencies.count, &work,
                                scenario == CYCLE ? RESOLVE_CYCLE : RESOLVE_CHAIN, 0};
    TC_X509_crl_evidence out, saved;
    memset(&saved, 0xa5, sizeof saved);
    out = saved;
    const TC_TLV_result expected = scenario == CYCLE     ? TC_TLV_UNSUPPORTED
                                   : scenario == OVERLAP ? TC_TLV_ARGUMENT
                                   : scenario == NO_WORK ? TC_TLV_LIMIT
                                                         : TC_TLV_OK;
    munit_assert_int(
        tc_x509_crl_resolve_dependencies(target, &dependencies, evaluate_node, &state, &path, &out),
        ==, expected);
    if (expected == TC_TLV_OK) {
      munit_assert_uint(out.reasons, ==, TC_X509_CRL_ALL_REASONS);
      munit_assert_size(path.dependency_count, ==, scenario == CACHED ? 1 : 2);
    } else {
      munit_assert_memory_equal(sizeof out, &out, &saved);
      /* An unresolved target keeps its nodes for later path members. */
      munit_assert_size(path.dependency_count, ==,
                        scenario == CYCLE ? dependencies.count : initial_count);
    }
    munit_assert_uint(state.calls, ==, scenario == NEW_CHAIN ? 3 : scenario == CYCLE ? 1 : 0);
  }
  return MUNIT_OK;
}

TC_TEST(scope_arguments)
{
  enum {
    VALID,
    BAD_CA,
    MISSING_QUERY,
    MISSING_RECORDS,
    BAD_DELTA,
    BAD_ORDER,
    MISSING_STATES,
    SHORT_STATES,
    MISSING_CHECK,
    BAD_REFERENCE,
    RECORD_POLICY,
    DETERMINED,
    BAD_EVIDENCE,
    CASE_COUNT
  };
  const TC_X509_path_options options = {0};
  const TC_X509_path_workspace validation = {0};
  const TC_X509_search_workspace search = {0};
  const TC_X509_store_source source = {NULL, 0, 1, NULL, tc_pki_source_guard_anchor};
  const TC_X509_certificate certificate = {0};
  const tc_pki_distribution_point point = {0};
  const tc_x509_crl_path_check check = {0};
  TC_X509_search_report out, saved;
  memset(&saved, 0xa5, sizeof saved);
  for (unsigned scenario = VALID; scenario < CASE_COUNT; ++scenario) {
    size_t work = 100;
    const tc_pki_tree_workspace tree = {NULL, 0, &work};
    const tc_x509_crl_trust trust = {&source,
                                     0,
                                     &options,
                                     &tree,
                                     &validation,
                                     &search,
                                     &(TC_X509_revocation_time){(&options)->at, 0, 0}};
    TC_X509_crl_record record = {0};
    record.policy = TC_TLV_OK;
    TC_X509_crl_index index = {0};
    index.records = &record;
    index.count = 1;
    tc_x509_crl_query query = {&certificate, &point, 0};
    TC_X509_crl_evidence evidence = {0};
    uint8_t state = 0;
    tc_x509_crl_scope_processing processing = {&index,
                                               0,
                                               TC_X509_CRL_COMPLETE_ONLY,
                                               TC_X509_CRL_ORDER_NUMBER,
                                               &query,
                                               &state,
                                               1,
                                               &evidence,
                                               NULL,
                                               NULL,
                                               NULL,
                                               NULL,
                                               NULL};
    TC_TLV_result expected = TC_TLV_ARGUMENT;
    switch (scenario) {
    case VALID:
      expected = TC_TLV_OK;
      break;
    case BAD_CA:
      query.certificate_ca = 2;
      break;
    case MISSING_QUERY:
      processing.query = NULL;
      break;
    case MISSING_RECORDS:
      index.records = NULL;
      break;
    case BAD_DELTA:
      processing.delta_policy = (TC_X509_crl_delta_policy)-1;
      break;
    case BAD_ORDER:
      processing.order_policy = (TC_X509_crl_order_policy)-1;
      break;
    case MISSING_STATES:
      processing.states = NULL;
      break;
    case SHORT_STATES:
      processing.capacity = 0;
      expected = TC_TLV_LIMIT;
      break;
    case MISSING_CHECK:
      processing.check = &check;
      break;
    case BAD_REFERENCE:
      processing.reference = index.count;
      break;
    case RECORD_POLICY:
      record.policy = expected = TC_TLV_UNSUPPORTED;
      break;
    case DETERMINED:
      evidence.reasons = TC_X509_CRL_ALL_REASONS;
      expected = TC_TLV_END;
      break;
    case BAD_EVIDENCE:
      evidence.revocation.found = 2;
      break;
    }
    out = saved;
    munit_assert_int(tc_x509_crl_scope_arguments(&processing, &trust, 0, &out), ==, expected);
    munit_assert_memory_equal(sizeof out, &out, &saved);
    munit_assert_size(work, ==, 100);
    munit_assert_uint(state, ==, 0);
  }
  return MUNIT_OK;
}

TC_TEST(scope_storage_check)
{
  enum {
    VALID,
    EMPTY,
    NODE_OVERLAP,
    OUTPUT_OVERLAP,
    PATH_OVERLAP,
    MISSING_PATH_OUTPUT,
    BAD_SPAN,
    NO_WORK,
    CASE_COUNT
  };
  uint8_t bytes[3];
  TC_X509_revocation_report output = {0};
  for (unsigned scenario = VALID; scenario < CASE_COUNT; ++scenario) {
    TC_bytes writes[CRL_SCOPE_WRITES] = {{NULL, 0}};
    const TC_bytes prefix = {bytes, 1};
    writes[0] = prefix;
    tc_x509_crl_extra_storage extra = {0};
    extra.nodes_storage = (TC_bytes){bytes + 1, 1};
    extra.output_storage = (TC_bytes){bytes + 2, 1};
    tc_x509_crl_held_path path = {0};
    path.out = &output;
    size_t work = scenario == NO_WORK ? 0 : 1000;
    switch (scenario) {
    case NODE_OVERLAP:
      extra.nodes_storage = prefix;
      break;
    case OUTPUT_OVERLAP:
      extra.output_storage = extra.nodes_storage;
      break;
    case PATH_OVERLAP:
      extra.output_storage = (TC_bytes){(const uint8_t*)&output, sizeof output};
      break;
    case MISSING_PATH_OUTPUT:
      path.out = NULL;
      break;
    case BAD_SPAN:
      extra.nodes_storage.data = NULL;
      break;
    default:
      break;
    }
    munit_assert_int(scope_outputs_result(scenario == EMPTY ? NULL : &extra,
                                          scenario == EMPTY ? NULL : &path, writes, &work),
                     ==,
                     scenario == VALID || scenario == EMPTY ? TC_TLV_OK
                     : scenario == NO_WORK                  ? TC_TLV_LIMIT
                                                            : TC_TLV_ARGUMENT);
    munit_assert_ptr_equal(writes[0].data, prefix.data);
    munit_assert_size(writes[0].length, ==, prefix.length);
    if (scenario == VALID) {
      munit_assert_ptr_equal(writes[CRL_SCOPE_NODES].data, extra.nodes_storage.data);
      munit_assert_ptr_equal(writes[CRL_SCOPE_OUTPUT].data, extra.output_storage.data);
      munit_assert_ptr_equal(writes[CRL_SCOPE_PATH_OUTPUT].data, &output);
      munit_assert_size(writes[CRL_SCOPE_PATH_OUTPUT].length, ==, sizeof output);
    } else if (scenario == EMPTY) {
      munit_assert_size(writes[CRL_SCOPE_NODES].length, ==, 0);
      munit_assert_size(writes[CRL_SCOPE_OUTPUT].length, ==, 0);
      munit_assert_size(writes[CRL_SCOPE_PATH_OUTPUT].length, ==, 0);
    }
  }
  return MUNIT_OK;
}

typedef struct {
  TC_TLV_result result;
  TC_bytes encoded;
  unsigned calls;
} store_search_fixture;

static TC_TLV_result store_search_record(void* context, size_t index, size_t* work, TC_bytes* out)
{
  store_search_fixture* fixture = context;
  (void)index;
  (void)work;
  ++fixture->calls;
  if (fixture->result == TC_TLV_OK)
    *out = fixture->encoded;
  return fixture->result;
}

TC_TEST(store_search)
{
  enum { FRAME_CAPACITY = 8, WORK_BUDGET = 100, ELEMENT_LIMIT = 20 };
  enum {
    EMPTY,
    NO_RECORDS,
    NO_BYTES,
    READ_LIMIT,
    READ_ERROR,
    TRUNCATED,
    BAD_INDEX,
    NO_WORK,
    CASE_COUNT
  };
  const TC_TLV_result expected[] = {TC_TLV_INVALID,  TC_TLV_LIMIT, TC_TLV_LIMIT,    TC_TLV_LIMIT,
                                    TC_TLV_ARGUMENT, TC_TLV_MORE,  TC_TLV_ARGUMENT, TC_TLV_LIMIT};
  const uint8_t encoded[] = {0x30};
  const TC_X509_crl crl = {0};
  const TC_X509_crl_extensions extensions = {0};
  TC_TLV_frame frames[FRAME_CAPACITY];
  TC_X509_path_options options = {0};
  options.parsing = (TC_TLV_limits){WORK_BUDGET, WORK_BUDGET, ELEMENT_LIMIT, FRAME_CAPACITY};
  TC_X509_path_workspace validation = {0};
  validation.frames.data = frames;
  validation.frames.capacity = FRAME_CAPACITY;
  const TC_X509_search_workspace search = {0};
  TC_X509_search_report out, saved;
  memset(&saved, 0xa5, sizeof saved);
  for (unsigned scenario = EMPTY; scenario < CASE_COUNT; ++scenario) {
    size_t work = scenario == NO_WORK ? 0 : WORK_BUDGET;
    const tc_pki_tree_workspace tree = {frames, FRAME_CAPACITY, &work};
    store_search_fixture fixture = {TC_TLV_OK, {encoded, sizeof encoded}, 0};
    TC_X509_store_source source = {&fixture, 1, 1, store_search_record, tc_pki_source_guard_anchor};
    const tc_x509_crl_trust trust = {&source,
                                     0,
                                     &options,
                                     &tree,
                                     &validation,
                                     &search,
                                     &(TC_X509_revocation_time){(&options)->at, 0, 0}};
    tc_pki_store_candidates cursor = {&source, options.parsing, 0, 1, sizeof encoded};
    switch (scenario) {
    case EMPTY:
      source.candidate_count = 0;
      break;
    case NO_RECORDS:
      cursor.remaining = 0;
      break;
    case NO_BYTES:
      cursor.bytes_left = 0;
      break;
    case READ_LIMIT:
      fixture.result = TC_TLV_LIMIT;
      break;
    case READ_ERROR:
      fixture.result = TC_TLV_INVALID;
      break;
    case BAD_INDEX:
      cursor.index = 2;
      break;
    default:
      break;
    }
    const tc_pki_store_candidates initial = cursor;
    int failed = 0;
    out = saved;
    munit_assert_int(
        tc_x509_crl_store_search(
            &cursor, &(tc_x509_crl_signer_query){&crl, &extensions, tc_x509_crl_check_signer, NULL},
            &trust, &out, &failed),
        ==, expected[scenario]);
    munit_assert_memory_equal(sizeof cursor, &cursor, &initial);
    munit_assert_memory_equal(sizeof out, &out, &saved);
    munit_assert_int(failed, ==, scenario != EMPTY);
    munit_assert_uint(fixture.calls, ==,
                      scenario == EMPTY || scenario == NO_RECORDS || scenario == BAD_INDEX ||
                              scenario == NO_WORK
                          ? 0
                          : 1);
    /* The bound operation supplies its guarded source without changing the snapshot. */
    cursor.source = NULL;
    const tc_pki_store_candidates unbound = cursor;
    tc_x509_crl_candidate_source bound = {&cursor, &source, tc_x509_crl_store_source_search};
    fixture.calls = 0;
    failed = 0;
    work = scenario == NO_WORK ? 0 : WORK_BUDGET;
    out = saved;
    munit_assert_int(
        tc_x509_crl_source_search(
            &bound, &(tc_x509_crl_signer_query){&crl, &extensions, tc_x509_crl_check_signer, NULL},
            &trust, &out, &failed),
        ==, expected[scenario]);
    munit_assert_memory_equal(sizeof cursor, &cursor, &unbound);
    munit_assert_memory_equal(sizeof out, &out, &saved);
    munit_assert_int(failed, ==, scenario != EMPTY);
    munit_assert_uint(fixture.calls, ==,
                      scenario == EMPTY || scenario == NO_RECORDS || scenario == BAD_INDEX ||
                              scenario == NO_WORK
                          ? 0
                          : 1);
    bound.search = NULL;
    const unsigned calls = fixture.calls;
    munit_assert_int(
        tc_x509_crl_source_search(
            &bound, &(tc_x509_crl_signer_query){&crl, &extensions, tc_x509_crl_check_signer, NULL},
            &trust, &out, &failed),
        ==, TC_TLV_ARGUMENT);
    munit_assert_uint(fixture.calls, ==, calls);
    munit_assert_memory_equal(sizeof out, &out, &saved);
  }
  return MUNIT_OK;
}

static TC_TLV_result guarded_scope_search(const void* candidates,
                                          const TC_X509_store_source* external,
                                          const tc_x509_crl_signer_query* query,
                                          const tc_x509_crl_trust* trust,
                                          TC_X509_search_report* out, int* source_failed)
{
  const TC_X509_crl* crl = query->crl;
  const TC_X509_crl_extensions* extensions = query->extensions;
  tc_x509_crl_attempt attempt = query->attempt;
  const void* context = query->context;
  (void)crl;
  (void)extensions;
  (void)attempt;
  (void)context;
  (void)out;
  (void)source_failed;
  munit_assert_ptr_not_equal(external, candidates);
  munit_assert_ptr_not_equal(trust->source, candidates);
  TC_bytes encoded;
  TC_TLV_result result = tc_pki_source_candidate(external, 0, trust->tree->work, &encoded);
  return result == TC_TLV_OK ? TC_TLV_END : result;
}

TC_TEST(scope_operation)
{
  enum { FRAME_CAPACITY = 8, WORK_BUDGET = 10000, ELEMENT_LIMIT = 20 };
  enum {
    VALID,
    ISSUER_FALLBACK,
    UNRELATED_ISSUER,
    UNRELATED_PARTITION,
    OVERLAP,
    MISSING_ADAPTER,
    BAD_POINTS,
    NO_WORK,
    CASE_COUNT
  };
  const uint8_t issuer[] = {0x30, 12, 0x31, 10, 0x30, 8, 6, 3, 0x55, 4, 3, 0x0c, 1, 'A'};
  const uint8_t other[] = {0x30, 12, 0x31, 10, 0x30, 8, 6, 3, 0x55, 4, 3, 0x0c, 1, 'B'};
  const uint8_t named_point[] = {0x30, 9, 0x30, 7, 0xa0, 5, 0xa0, 3, 0x86, 1, 'a'};
  const uint8_t issuer_name[] = {0xa0, 16, 0xa4, 14,   0x30, 12, 0x31, 10, 0x30,
                                 8,    6,  3,    0x55, 4,    3,  0x0c, 1,  'A'};
  const uint8_t partition_name[] = {0xa0, 3, 0x86, 1, 'b'};
  const uint8_t encoded[] = {1, 2}, bad_points[] = {0x30};
  TC_TLV_frame frames[FRAME_CAPACITY];
  TC_X509_path_options options = {0};
  options.parsing = (TC_TLV_limits){WORK_BUDGET, WORK_BUDGET, ELEMENT_LIMIT, FRAME_CAPACITY};
  TC_X509_path_workspace validation = {0};
  validation.frames.data = frames;
  validation.frames.capacity = FRAME_CAPACITY;
  uint32_t left[16], right[16];
  uint8_t used[1];
  validation.names = (TC_X509_name_workspace){left, right, 16, used, 1};
  const TC_X509_search_workspace search = {0};
  TC_X509_search_report out, saved;
  memset(&saved, 0xa5, sizeof saved);
  for (unsigned scenario = VALID; scenario < CASE_COUNT; ++scenario) {
    size_t work = scenario == NO_WORK ? 0 : WORK_BUDGET;
    const tc_pki_tree_workspace tree = {frames, FRAME_CAPACITY, &work};
    store_search_fixture fixture = {TC_TLV_OK, {encoded, sizeof encoded}, 0};
    const TC_X509_store_source external = {&fixture, 1, 1, store_search_record,
                                           tc_pki_source_guard_anchor};
    const tc_x509_crl_trust trust = {&external,
                                     0,
                                     &options,
                                     &tree,
                                     &validation,
                                     &search,
                                     &(TC_X509_revocation_time){(&options)->at, 0, 0}};
    tc_x509_crl_candidate_source adapter = {&external, &external, guarded_scope_search};
    TC_X509_certificate certificate = {0};
    certificate.issuer = (TC_bytes){issuer, sizeof issuer};
    const tc_pki_distribution_point point = {0};
    const tc_x509_crl_query query = {&certificate, &point, 0};
    TC_X509_crl_record record = {0};
    record.crl.issuer = certificate.issuer;
    record.policy = TC_TLV_OK;
    const int named = scenario >= ISSUER_FALLBACK && scenario <= UNRELATED_PARTITION;
    if (named) {
      TC_bytes idp = {issuer_name, sizeof issuer_name};
      if (scenario == UNRELATED_ISSUER)
        record.crl.issuer = (TC_bytes){other, sizeof other};
      if (scenario == UNRELATED_PARTITION)
        idp = (TC_bytes){partition_name, sizeof partition_name};
      record.extensions.present = record.extensions.critical = TC_X509_CRL_EXT_DISTRIBUTION;
      munit_assert_int(tc_pki_distribution_name_read(idp, &options.parsing, &tree,
                                                     &record.extensions.distribution.name),
                       ==, TC_TLV_OK);
    }
    TC_X509_crl_index index = {0};
    index.records = &record;
    index.count = 1;
    TC_X509_crl_evidence evidence = {0};
    const TC_X509_crl_evidence initial = evidence;
    uint8_t state = 0;
    const tc_x509_crl_scope_processing processing = {&index,
                                                     0,
                                                     TC_X509_CRL_COMPLETE_ONLY,
                                                     TC_X509_CRL_ORDER_NUMBER,
                                                     &query,
                                                     &state,
                                                     1,
                                                     &evidence,
                                                     NULL,
                                                     NULL,
                                                     NULL,
                                                     NULL,
                                                     NULL};
    TC_bytes metadata[] = {scenario == OVERLAP
                               ? (TC_bytes){&state, sizeof state}
                               : (TC_bytes){(const uint8_t*)&external, sizeof external},
                           fixture.encoded};
    if (scenario == MISSING_ADAPTER)
      adapter.search = NULL;
    const tc_x509_crl_operation_source source = {adapter, metadata,
                                                 sizeof metadata / sizeof *metadata};
    const TC_bytes points = named ? (TC_bytes){named_point, sizeof named_point}
                                  : (TC_bytes){bad_points, sizeof bad_points};
    const tc_x509_crl_scope_selection selection = {scenario == BAD_POINTS || named ? &points : NULL,
                                                   named, 0};
    out = saved;
    munit_assert_int(tc_x509_crl_scope_execute(&source, &processing, &trust, &selection, &out), ==,
                     (scenario == VALID || named) ? TC_TLV_END
                     : scenario == BAD_POINTS     ? TC_TLV_MORE
                     : scenario == NO_WORK        ? TC_TLV_LIMIT
                                                  : TC_TLV_ARGUMENT);
    /* RFC 5280 6.3.3 permits issuer fallback after the named point misses.
     * An unrelated issuer or issuing distribution point never reaches signer search. */
    munit_assert_uint(fixture.calls, ==, scenario == VALID || scenario == ISSUER_FALLBACK ? 1 : 0);
    munit_assert_memory_equal(sizeof out, &out, &saved);
    munit_assert_memory_equal(sizeof evidence, &evidence, &initial);
  }
  return MUNIT_OK;
}

int main(int argc, char** argv)
{
  MunitTest tests[] = {
      {"/trust-arguments", trust_arguments, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/signer-search", signer_search, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/dependencies", dependencies, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/indexed_dependencies", indexed_dependencies, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/indexed_scopes", indexed_scopes, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/dependency-status", dependency_status, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/self-issued-intermediate-cannot-override-anchor-crl",
       self_issued_intermediate_cannot_override_anchor_crl, NULL, NULL, MUNIT_TEST_OPTION_NONE,
       NULL},
      {"/dependency-failures", dependency_failures, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/resolution", resolution, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/held-path", held_path, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/held-path-uncovered", held_path_uncovered, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/storage-spans", storage_spans, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/record-storage", record_storage, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/scope-inputs", scope_inputs, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/scope-traversal", scope_traversal, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/path-inputs", path_inputs, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/dependency-context", dependency_context, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/dependency-read", dependency_read, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/extra-inputs", extra_inputs, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/resolve-dependencies", resolve_dependencies, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/scope-arguments", scope_arguments, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/scope-storage-check", scope_storage_check, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/store-search", store_search, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {"/scope-operation", scope_operation, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL},
      {NULL, NULL, NULL, NULL, MUNIT_TEST_OPTION_NONE, NULL}};
  MunitSuite suite = {"/x509/revocation", tests, NULL, 1, MUNIT_SUITE_OPTION_NONE};
  return munit_suite_main(&suite, NULL, argc, argv);
}
