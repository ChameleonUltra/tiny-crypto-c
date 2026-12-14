/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "internal_ffi.h"
#include <tiny_crypto/x509_store.h>
#include <string.h>

#if TC_X509_NEEDS_STORE_SNAPSHOT
/* The header and slot table stay at fixed addresses. The final arena
 * contains one byte partition per slot, so publication never moves DER. */
typedef struct {
  TC_X509_store native;
  size_t count, capacity;
  void* address;
} store_header;

typedef struct {
  TC_X509_store_snapshot snapshot;
  TC_FFI_trust records;
  size_t used;
  TC_FFI_bytes anchors[TC_FFI_VALIDATION_MAX_ANCHORS];
  TC_FFI_bytes candidates[TC_FFI_VALIDATION_MAX_CANDIDATES];
  TC_FFI_bytes crls[TC_FFI_VALIDATION_MAX_CRLS];
} store_slot;

typedef struct {
  store_header header;
  store_slot first;
} store_layout;

typedef struct {
  char pad;
  store_layout layout;
} aligned_store;

static store_slot* slots_of(store_header* header)
{
  return (store_slot*)((uint8_t*)header + offsetof(store_layout, first));
}

static store_header* checked_store(const TC_FFI_workspace* store)
{
  if (!ffi_workspace_valid(store, offsetof(aligned_store, layout)) ||
      store->capacity < sizeof(store_header))
    return NULL;
  store_header* header = store->data;
  if (header->address != store->data)
    return NULL;
  const size_t required = TC_FFI_x509_store_size(header->count, header->capacity);
  if (!required || store->capacity < required)
    return NULL;
  return header;
}

static store_slot* slot_at(const TC_FFI_workspace* store, size_t index)
{
  store_header* header = checked_store(store);
  return header && index < header->count ? &slots_of(header)[index] : NULL;
}
#endif

size_t TC_FFI_CALL TC_FFI_x509_store_size(size_t slots, size_t bytes_per_slot)
{
#if TC_X509_NEEDS_STORE_SNAPSHOT
  return ffi_store_size(offsetof(store_layout, first), sizeof(store_slot), slots, bytes_per_slot);
#else
  (void)slots;
  (void)bytes_per_slot;
  return 0;
#endif
}

size_t TC_FFI_CALL TC_FFI_x509_store_alignment(void)
{
#if TC_X509_NEEDS_STORE_SNAPSHOT
  return offsetof(aligned_store, layout);
#else
  return 0;
#endif
}

int32_t TC_FFI_CALL TC_FFI_x509_store_init(const TC_FFI_workspace* store, size_t slots,
                                           size_t bytes_per_slot)
{
#if TC_X509_NEEDS_STORE_SNAPSHOT
  if (!slots || !bytes_per_slot || !ffi_workspace_valid(store, offsetof(aligned_store, layout)))
    return TC_FFI_ARGUMENT;
  const size_t required = TC_FFI_x509_store_size(slots, bytes_per_slot);
  if (!required || required > store->capacity)
    return TC_FFI_LIMIT;
  store_header* header = store->data;
  *header = (store_header){.count = slots, .capacity = bytes_per_slot, .address = store->data};
  memset(slots_of(header), 0, slots * sizeof(store_slot));
  return TC_FFI_OK;
#else
  (void)store;
  (void)slots;
  (void)bytes_per_slot;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_X509_NEEDS_STORE_SNAPSHOT
static int list_contains(const TC_FFI_bytes* list, size_t count, TC_bytes part)
{
  const uintptr_t offset = (uintptr_t)part.data - (uintptr_t)list;
  const size_t bytes = count * sizeof *list;
  return offset < bytes && offset % sizeof *list == 0 && part.length <= bytes - offset;
}

/* A reader pins both its descriptor lists and its occupied DER bytes.
 * Other workspace bytes, including unused capacity, stay private. */
static int readable_record(const TC_bytes writes[2], TC_bytes part, int descriptors)
{
  if (tc_internal_writes_disjoint(writes, 2, &part, 1))
    return 1;
  store_header* header = (store_header*)writes[0].data;
  const store_slot* table = slots_of(header);
  const uintptr_t base = descriptors ? (uintptr_t)table : (uintptr_t)(table + header->count);
  const size_t stride = descriptors ? sizeof *table : header->capacity;
  const uintptr_t address = (uintptr_t)part.data;
  if (address < base || (address - base) / stride >= header->count)
    return 0;
  const store_slot* source = &table[(address - base) / stride];
  if (!source->snapshot.readers)
    return 0;
  if (!descriptors) {
    const size_t offset = (address - base) % stride;
    return offset < source->used && part.length <= source->used - offset;
  }
  const TC_FFI_trust* r = &source->records;
  return list_contains(r->anchors, r->anchor_count, part) ||
         list_contains(r->candidates, r->candidate_count, part) ||
         list_contains(r->crls, r->crl_count, part);
}

static int32_t check_list(const TC_FFI_bytes* list, size_t count, const TC_bytes writes[2],
                          size_t* available)
{
  const TC_bytes descriptors = {(const uint8_t*)list, count * sizeof *list};
  if (!readable_record(writes, descriptors, 1))
    return TC_FFI_ARGUMENT;
  for (size_t i = 0; i < count; ++i) {
    const TC_bytes item = ffi_bytes(list[i]);
    if (!item.length || !readable_record(writes, item, 0))
      return TC_FFI_ARGUMENT;
    if (item.length > *available)
      return TC_FFI_LIMIT;
    *available -= item.length;
  }
  return TC_FFI_OK;
}

static int32_t check_records(const TC_FFI_trust* input, const TC_bytes writes[2], size_t available)
{
  if (input->anchor_count > TC_FFI_VALIDATION_MAX_ANCHORS ||
      input->candidate_count > TC_FFI_VALIDATION_MAX_CANDIDATES ||
      input->crl_count > TC_FFI_VALIDATION_MAX_CRLS)
    return TC_FFI_LIMIT;
  int32_t status = check_list(input->anchors, input->anchor_count, writes, &available);
  if (status == TC_FFI_OK)
    status = check_list(input->candidates, input->candidate_count, writes, &available);
  if (status == TC_FFI_OK)
    status = check_list(input->crls, input->crl_count, writes, &available);
  return status;
}

static const TC_FFI_bytes* copy_list(TC_FFI_bytes* destination, const TC_FFI_bytes* list,
                                     size_t count, uint8_t** cursor)
{
  for (size_t i = 0; i < count; ++i) {
    memcpy(*cursor, list[i].data, list[i].length);
    destination[i] = (TC_FFI_bytes){*cursor, list[i].length};
    *cursor += list[i].length;
  }
  return count ? destination : NULL;
}

static void copy_records(store_slot* slot, const TC_FFI_trust* input, uint8_t* cursor)
{
  uint8_t* const start = cursor;
  slot->used = 0;
  slot->records = (TC_FFI_trust){0};
  if (!input)
    return;
  slot->records.anchors = copy_list(slot->anchors, input->anchors, input->anchor_count, &cursor);
  slot->records.anchor_count = input->anchor_count;
  slot->records.candidates =
      copy_list(slot->candidates, input->candidates, input->candidate_count, &cursor);
  slot->records.candidate_count = input->candidate_count;
  slot->records.crls = copy_list(slot->crls, input->crls, input->crl_count, &cursor);
  slot->records.crl_count = input->crl_count;
  slot->used = (size_t)(cursor - start);
}
#endif

int32_t TC_FFI_CALL TC_FFI_x509_store_prepare(const TC_FFI_workspace* store,
                                              const TC_FFI_trust* records, size_t* slot)
{
#if TC_X509_NEEDS_STORE_SNAPSHOT
  store_header* header = checked_store(store);
  if (!header)
    return TC_FFI_ARGUMENT;
  const TC_bytes writes[] = {{store->data, store->capacity}, {(const uint8_t*)slot, sizeof *slot}};
  const TC_bytes inputs[] = {{(const uint8_t*)store, sizeof *store},
                             {(const uint8_t*)records, records ? sizeof *records : 0}};
  if (!tc_internal_writes_disjoint(writes, 2, inputs, 2))
    return TC_FFI_ARGUMENT;
  store_slot* table = slots_of(header);
  size_t index = 0;
  while (index < header->count && table[index].snapshot.state != TC_SNAPSHOT_FREE)
    ++index;
  if (index == header->count)
    return TC_FFI_LIMIT;
  if (records) {
    const int32_t status = check_records(records, writes, header->capacity);
    if (status != TC_FFI_OK)
      return status;
  }

  store_slot* selected = &table[index];
  uint8_t* arena = (uint8_t*)(table + header->count);
  copy_records(selected, records, arena + index * header->capacity);
  /* Publish raw DER through the source context. The validation adapter
   * converts the selected anchors under the reader's parsing limits. */
  const TC_X509_store_source source = {.context = &selected->records};
  const TC_TLV_result status = TC_X509_store_prepare(&selected->snapshot, &source);
  if (status == TC_TLV_OK)
    *slot = index;
  return ffi_result(status);
#else
  (void)store;
  (void)records;
  (void)slot;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_x509_store_discard(const TC_FFI_workspace* store, size_t slot)
{
#if TC_X509_NEEDS_STORE_SNAPSHOT
  store_slot* selected = slot_at(store, slot);
  return selected ? ffi_result(TC_X509_store_discard(&selected->snapshot)) : TC_FFI_ARGUMENT;
#else
  (void)store;
  (void)slot;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_x509_store_publish(const TC_FFI_workspace* store, size_t slot,
                                              size_t expected_revision)
{
#if TC_X509_NEEDS_STORE_SNAPSHOT
  store_slot* selected = slot_at(store, slot);
  if (!selected)
    return TC_FFI_ARGUMENT;
  store_header* header = store->data;
  const TC_TLV_result status =
      TC_X509_store_publish(&header->native, expected_revision, &selected->snapshot);
  return status == TC_TLV_INVALID ? TC_FFI_STALE : ffi_result(status);
#else
  (void)store;
  (void)slot;
  (void)expected_revision;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_x509_store_acquire(const TC_FFI_workspace* store, size_t* slot,
                                              size_t* revision, TC_FFI_trust* records)
{
#if TC_X509_NEEDS_STORE_SNAPSHOT
  store_header* header = checked_store(store);
  if (!header)
    return TC_FFI_ARGUMENT;
  const TC_bytes writes[] = {{store->data, store->capacity},
                             {(const uint8_t*)slot, sizeof *slot},
                             {(const uint8_t*)revision, sizeof *revision},
                             {(const uint8_t*)records, sizeof *records}};
  const TC_bytes descriptor = {(const uint8_t*)store, sizeof *store};
  if (!tc_internal_writes_disjoint(writes, 4, &descriptor, 1))
    return TC_FFI_ARGUMENT;
  TC_X509_store_snapshot* held;
  const TC_TLV_result status = TC_X509_store_acquire(&header->native, &held);
  if (status != TC_TLV_OK)
    return ffi_result(status);
  /* The snapshot is the first member of the slot it belongs to. */
  *slot = (size_t)((store_slot*)held - slots_of(header));
  *revision = header->native.revision;
  *records = *(const TC_FFI_trust*)held->source.context;
  return TC_FFI_OK;
#else
  (void)store;
  (void)slot;
  (void)revision;
  (void)records;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_x509_store_release(const TC_FFI_workspace* store, size_t slot)
{
#if TC_X509_NEEDS_STORE_SNAPSHOT
  store_slot* selected = slot_at(store, slot);
  return selected ? ffi_result(TC_X509_store_release(&selected->snapshot)) : TC_FFI_ARGUMENT;
#else
  (void)store;
  (void)slot;
  return TC_FFI_UNSUPPORTED;
#endif
}
