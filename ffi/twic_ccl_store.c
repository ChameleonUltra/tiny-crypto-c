/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/twic_ccl.h>
#include "internal_ffi.h"
#include <string.h>

#include "twic_ccl_internal.h"
#if TC_CCL_SELECTED(SNAPSHOT)
typedef struct {
  TC_TWIC_CCL_snapshot native;
  TC_bytes image;
} ccl_slot;

typedef struct {
  TC_TWIC_CCL_store native;
  size_t count, capacity;
  const void* address;
} ccl_store;

typedef struct {
  ccl_store header;
  ccl_slot first;
} ccl_layout;

typedef struct {
  char pad;
  ccl_layout layout;
} aligned_store;

static ccl_slot* slots_of(ccl_store* store)
{
  return (ccl_slot*)((uint8_t*)store + offsetof(ccl_layout, first));
}

static ccl_store* store_of(const TC_FFI_workspace* workspace)
{
  if (!ffi_workspace_valid(workspace, offsetof(aligned_store, layout)) ||
      workspace->capacity < sizeof(ccl_store))
    return NULL;
  ccl_store* store = workspace->data;
  if (store->address != store)
    return NULL;
  const size_t required = TC_FFI_twic_ccl_store_size(store->count, store->capacity);
  return required && workspace->capacity >= required ? store : NULL;
}

static ccl_slot* slot_of(const TC_FFI_workspace* workspace, size_t slot)
{
  ccl_store* store = store_of(workspace);
  return store && slot < store->count ? &slots_of(store)[slot] : NULL;
}

static void wipe_if_free(ccl_slot* item)
{
  if (item && item->native.state == TC_SNAPSHOT_FREE && item->image.length) {
    TC_secure_zero((void*)item->image.data, item->image.length);
    item->image = (TC_bytes){0};
  }
}
#endif

size_t TC_FFI_CALL TC_FFI_twic_ccl_store_size(size_t slots, size_t records_per_slot)
{
#if TC_CCL_SELECTED(SNAPSHOT)
  if (records_per_slot > SIZE_MAX / TC_TWIC_CCL_FASCN_BYTES)
    return 0;
  return ffi_store_size(offsetof(ccl_layout, first), sizeof(ccl_slot), slots,
                        records_per_slot * TC_TWIC_CCL_FASCN_BYTES);
#else
  (void)slots;
  (void)records_per_slot;
  return 0;
#endif
}

size_t TC_FFI_CALL TC_FFI_twic_ccl_store_alignment(void)
{
#if TC_CCL_SELECTED(SNAPSHOT)
  return offsetof(aligned_store, layout);
#else
  return 0;
#endif
}

int32_t TC_FFI_CALL TC_FFI_twic_ccl_store_init(const TC_FFI_workspace* workspace, size_t slots,
                                               size_t records_per_slot)
{
#if TC_CCL_SELECTED(SNAPSHOT)
  if (!slots || !records_per_slot ||
      !ffi_workspace_valid(workspace, offsetof(aligned_store, layout)))
    return TC_FFI_ARGUMENT;
  const size_t required = TC_FFI_twic_ccl_store_size(slots, records_per_slot);
  if (!required || required > workspace->capacity)
    return TC_FFI_LIMIT;
  ccl_store* store = workspace->data;
  memset(store, 0, required);
  store->address = store;
  store->count = slots;
  store->capacity = records_per_slot;
  return TC_FFI_OK;
#else
  (void)workspace;
  (void)slots;
  (void)records_per_slot;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_twic_ccl_store_prepare(const TC_FFI_workspace* workspace, size_t slot,
                                                  TC_FFI_bytes image, uint64_t published_at,
                                                  uint64_t received_at)
{
#if TC_CCL_SELECTED(SNAPSHOT)
  ccl_store* store = store_of(workspace);
  if (!store || slot >= store->count ||
      !ffi_workspace_disjoint(workspace, image.data, image.length))
    return TC_FFI_ARGUMENT;
  if (!image.length || image.length % TC_TWIC_CCL_FASCN_BYTES)
    return TC_FFI_INVALID;
  ccl_slot* item = &slots_of(store)[slot];
  if (item->native.state != TC_SNAPSHOT_FREE ||
      image.length / TC_TWIC_CCL_FASCN_BYTES > store->capacity)
    return TC_FFI_LIMIT;
  /* Keep both the descriptor and the validated bytes in this slot until
 * the last reader releases it. */
  uint8_t* data =
      (uint8_t*)(slots_of(store) + store->count) + slot * store->capacity * TC_TWIC_CCL_FASCN_BYTES;
  memcpy(data, image.data, image.length);
  item->image = (TC_bytes){data, image.length};
  TC_TWIC_CCL_index index;
  TC_result result = tc_twic_ccl_index_from_memory(&item->image, store->capacity, &index);
  if (result == TC_TWIC_CCL_OK) {
    const TC_TWIC_CCL_metadata metadata = {published_at, received_at};
    result = TC_TWIC_CCL_store_prepare(&item->native, &index, &metadata);
  }
  wipe_if_free(item);
  return ffi_result(result);
#else
  (void)workspace;
  (void)slot;
  (void)image;
  (void)published_at;
  (void)received_at;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_twic_ccl_store_publish(const TC_FFI_workspace* workspace, size_t slot,
                                                  size_t revision)
{
#if TC_CCL_SELECTED(SNAPSHOT)
  ccl_store* store = store_of(workspace);
  if (!store || slot >= store->count)
    return TC_FFI_ARGUMENT;
  ccl_slot* previous = (ccl_slot*)store->native.current;
  TC_result result =
      TC_TWIC_CCL_store_publish(&store->native, revision, &slots_of(store)[slot].native);
  if (result == TC_TWIC_CCL_OK)
    wipe_if_free(previous);
  return ffi_result(result);
#else
  (void)workspace;
  (void)slot;
  (void)revision;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_twic_ccl_store_acquire(const TC_FFI_workspace* workspace, size_t* slot,
                                                  size_t* revision, uint64_t* published_at,
                                                  uint64_t* received_at)
{
#if TC_CCL_SELECTED(SNAPSHOT)
  ccl_store* store = store_of(workspace);
  if (!store)
    return TC_FFI_ARGUMENT;
  const TC_bytes input[] = {{workspace->data, workspace->capacity},
                            {(const uint8_t*)workspace, sizeof *workspace}};
  const TC_bytes outputs[] = {{(const uint8_t*)slot, sizeof *slot},
                              {(const uint8_t*)revision, sizeof *revision},
                              {(const uint8_t*)published_at, sizeof *published_at},
                              {(const uint8_t*)received_at, sizeof *received_at}};
  if (!tc_internal_writes_disjoint(outputs, 4, input, 2))
    return TC_FFI_ARGUMENT;
  TC_TWIC_CCL_snapshot* current;
  TC_result result = TC_TWIC_CCL_store_acquire(&store->native, &current);
  if (result == TC_TWIC_CCL_OK) {
    *slot = (size_t)((ccl_slot*)current - slots_of(store));
    *revision = store->native.revision;
    *published_at = current->metadata.published_at;
    *received_at = current->metadata.received_at;
  }
  return ffi_result(result);
#else
  (void)workspace;
  (void)slot;
  (void)revision;
  (void)published_at;
  (void)received_at;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_twic_ccl_snapshot_contains(const TC_FFI_workspace* workspace,
                                                      size_t slot, TC_FFI_bytes fascn,
                                                      size_t max_reads, uint32_t* listed)
{
#if TC_CCL_SELECTED(SNAPSHOT)
  ccl_slot* item = slot_of(workspace, slot);
  if (!item || !ffi_query_disjoint(workspace, fascn, listed))
    return TC_FFI_ARGUMENT;
  int found;
  const TC_result result =
      TC_TWIC_CCL_snapshot_contains(&item->native, ffi_bytes(fascn), max_reads, &found);
  if (result == TC_TWIC_CCL_OK)
    *listed = (uint32_t)found;
  return ffi_result(result);
#else
  (void)workspace;
  (void)slot;
  (void)fascn;
  (void)max_reads;
  (void)listed;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_twic_ccl_store_release(const TC_FFI_workspace* workspace, size_t slot)
{
#if TC_CCL_SELECTED(SNAPSHOT)
  ccl_slot* item = slot_of(workspace, slot);
  if (!item)
    return TC_FFI_ARGUMENT;
  TC_result result = TC_TWIC_CCL_store_release(&item->native);
  if (result == TC_TWIC_CCL_OK)
    wipe_if_free(item);
  return ffi_result(result);
#else
  (void)workspace;
  (void)slot;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_twic_ccl_store_discard(const TC_FFI_workspace* workspace, size_t slot)
{
#if TC_CCL_SELECTED(SNAPSHOT)
  ccl_slot* item = slot_of(workspace, slot);
  if (!item)
    return TC_FFI_ARGUMENT;
  TC_result result = TC_TWIC_CCL_store_discard(&item->native);
  if (result == TC_TWIC_CCL_OK)
    wipe_if_free(item);
  return ffi_result(result);
#else
  (void)workspace;
  (void)slot;
  return TC_FFI_UNSUPPORTED;
#endif
}
