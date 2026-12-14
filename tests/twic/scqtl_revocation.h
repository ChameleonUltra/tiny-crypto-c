/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */

#define DATED_LISTS "revocation-2026-12-08"

enum { SNAPSHOT_ROWS = 213055, CIN_BYTES = 8 };

/* One positive control from the list and one query per numbered card.
 * Compare in one pass, without keeping the production lists in memory. */
typedef struct {
  uint8_t id[1 + sizeof cards / sizeof *cards][TC_TWIC_CCL_FASCN_BYTES];
  size_t count, rows, hits;
} list_probes;

static void check_row(list_probes* probes, const uint8_t* id, size_t width)
{
  for (size_t i = 0; i < probes->count; ++i) {
    if (memcmp(probes->id[i], id, width) != 0)
      continue;
    munit_assert_size(i, ==, 0);
    ++probes->hits;
  }
  ++probes->rows;
}

static TC_status visit_ccl(void* context, const TC_TWIC_CCL_record* record)
{
  check_row(context, record->fascn, sizeof record->fascn);
  return TC_OK;
}

static void scan_ccl(list_probes* probes)
{
  FILE* input = fopen(DATED_LISTS "/CCL.CSV", "rb");
  munit_assert_not_null(input);
  uint8_t chunk[4096];
  TC_TWIC_CCL_stream stream;
  munit_assert_int(TC_TWIC_CCL_stream_init(&stream, SNAPSHOT_ROWS * (TC_TWIC_CCL_RECORD_BYTES + 2),
                                           SNAPSHOT_ROWS, visit_ccl, probes),
                   ==, TC_TWIC_CCL_OK);
  size_t n = fread(chunk, 1, sizeof chunk, input);
  munit_assert_size(n, >=, TC_TWIC_CCL_RECORD_BYTES);
  TC_TWIC_CCL_record first;
  munit_assert_int(TC_TWIC_CCL_read((TC_bytes){chunk, TC_TWIC_CCL_RECORD_BYTES}, &first), ==,
                   TC_TWIC_CCL_OK);
  memcpy(probes->id[0], first.fascn, sizeof first.fascn);
  while (n != 0) {
    munit_assert_int(TC_TWIC_CCL_stream_update(&stream, (TC_bytes){chunk, n}), ==, TC_TWIC_CCL_OK);
    n = fread(chunk, 1, sizeof chunk, input);
  }
  munit_assert_int(ferror(input), ==, 0);
  munit_assert_int(fclose(input), ==, 0);
  munit_assert_int(TC_TWIC_CCL_stream_finish(&stream), ==, TC_TWIC_CCL_OK);
  munit_assert_size(probes->rows, ==, SNAPSHOT_ROWS);
  munit_assert_size(probes->hits, ==, 1);
}

/* This particular visual snapshot has one literal ="dddddddd" per line.
 * Never evaluate spreadsheet formulas or convert away leading zeroes. */
static void scan_vccl(list_probes* probes)
{
  FILE* input = fopen(DATED_LISTS "/VCCL.CSV", "rb");
  munit_assert_not_null(input);
  uint8_t row[2 + CIN_BYTES + 3];
  /* Take a positive control from the middle of the pinned snapshot. */
  munit_assert_int(fseek(input, (SNAPSHOT_ROWS / 2) * sizeof row + 2, SEEK_SET), ==, 0);
  munit_assert_size(fread(probes->id[0], 1, CIN_BYTES, input), ==, CIN_BYTES);
  munit_assert_int(fseek(input, 0, SEEK_SET), ==, 0);
  for (size_t i = 0; i < SNAPSHOT_ROWS; ++i) {
    munit_assert_size(fread(row, 1, sizeof row, input), ==, sizeof row);
    munit_assert_memory_equal(2, row, "=\"");
    munit_assert_memory_equal(3, row + 2 + CIN_BYTES, "\"\r\n");
    for (size_t j = 2; j < 2 + CIN_BYTES; ++j)
      munit_assert_true(row[j] >= '0' && row[j] <= '9');
    check_row(probes, row + 2, CIN_BYTES);
  }
  munit_assert_int(fgetc(input), ==, EOF);
  munit_assert_int(ferror(input), ==, 0);
  munit_assert_int(fclose(input), ==, 0);
  munit_assert_size(probes->hits, ==, 1);
}

/* TWIC Part 2 v11 section 4.7.2. These printed records omit 07 and 08.
 * Isolate tag 05 for a diagnostic comparison after strict rejection. */
static void printed_cin(const char* directory, uint8_t* out)
{
  uint8_t data[512];
  TC_bytes body;
  munit_assert_int(decrypt_fixture(directory, "printed.bin", (TC_buffer){data, sizeof data}, &body),
                   ==, TC_OK);
  TC_PIV_printed printed;
  munit_assert_int(
      TC_PIV_printed_read(body, TC_PIV_PRINTED_CONTENTS, TC_PIV_PRINTED_PROFILE_TWIC, &printed), ==,
      TC_TLV_INVALID);
  static const uint8_t tags[] = {1, 2, 4, 5, 6};
  TC_TLV_reader reader;
  TC_TLV_element field;
  munit_assert_int(TC_TLV_reader_init(&reader, body, TC_TLV_ISO7816, &limits), ==, TC_TLV_OK);
  for (size_t i = 0; i < sizeof tags; ++i) {
    munit_assert_int(TC_TLV_next(&reader, &field), ==, TC_TLV_OK);
    munit_assert_size(field.header.tag_length, ==, 1);
    munit_assert_uint8(field.header.tag[0], ==, tags[i]);
    if (tags[i] == 5) {
      munit_assert_size(field.value.length, ==, CIN_BYTES);
      for (size_t j = 0; j < CIN_BYTES; ++j)
        munit_assert_true(field.value.data[j] >= '0' && field.value.data[j] <= '9');
      memcpy(out, field.value.data, CIN_BYTES);
    }
  }
  munit_assert_int(TC_TLV_next(&reader, &field), ==, TC_TLV_END);
  TC_secure_zero(data, sizeof data);
}

TC_TEST(dated_lists)
{
  list_probes electronic = {.count = 1}, visual = {.count = 1};
  uint8_t data[8192];
  for (size_t i = 0; i < sizeof cards / sizeof *cards; ++i) {
    const capture* card = &cards[i];
    if (strcmp(card->directory, "PR-01-le-ff") == 0)
      continue;
    munit_logf(MUNIT_LOG_INFO, "%s cancellation identifiers", card->directory);
    const TC_bytes fascn = identifier(card->directory, data);
    memcpy(electronic.id[electronic.count++], fascn.data, fascn.length);
    if (!card->legacy)
      printed_cin(card->directory, visual.id[visual.count++]);
  }
  munit_assert_size(electronic.count, ==, 33);
  munit_assert_size(visual.count, ==, 32);
  scan_ccl(&electronic);
  scan_vccl(&visual);
  return MUNIT_OK;
}

/* Compare issuer and serial on original bytes for the TC-23 fixture.
 * The malformed CRL cannot supply a revocation verdict. */
static void check_recorded_serial(const TC_X509_crl* crl, const char* directory, int expected)
{
  TC_bytes entry = fixture_value(fixture_value(crl->revoked, 0x30), 0x30);
  TC_TLV_element serial;
  munit_assert_int(TC_TLV_read(entry, TC_TLV_DER, &limits, &serial), ==, TC_TLV_OK);
  munit_assert_uint8(serial.header.tag[0], ==, 2);
  uint8_t raw[4096], decoded[4096];
  for (int piv = 0; piv <= 1; ++piv) {
    const char* name = piv ? "piv-card-auth-cert.bin" : "card-auth-cert.bin";
    const TC_bytes encoded = read_fixture(directory, name, raw, sizeof raw);
    const TC_bytes der =
        decode_certificate(encoded, piv ? TC_PIV_CERTIFICATE_SLOT : TC_PIV_CERTIFICATE_TWIC,
                           (TC_buffer){decoded, sizeof decoded});
    const TC_X509_certificate cert = read_certificate(der);
    munit_assert_int(TC_ct_equal(cert.issuer, crl->issuer), ==, TC_OK);
    munit_assert_int(TC_ct_equal(cert.serial, serial.value), ==, expected ? TC_OK : TC_MISMATCH);
  }
}

TC_TEST(captured_crls)
{
  static const struct {
    const char* file;
    const char* signer;
  } lists[] = {{"SCQTL_CA_EC384.der", "ca3.der"},
               {"SCQTL_CA_RSA2048.der", "ca1.der"},
               {"SCQTL_Root_EC384.der", "root3.der"},
               {"SCQTL_Root_RSA2048.der", "root1.der"},
               {"SCQTL_Root_RSASHA1.der", "root2.der"}};
  const TC_X509_signature_provider provider = native_provider();
  TC_TLV_frame frames[32];
  TC_bytes oids[64];
  const TC_X509_workspace scratch = {{frames, 32}, oids, 64};
  uint8_t data[1024], issuer[2048];
  for (size_t i = 0; i < sizeof lists / sizeof *lists; ++i) {
    munit_logf(MUNIT_LOG_INFO, "%s", lists[i].file);
    const TC_bytes der = read_fixture(DATED_LISTS, lists[i].file, data, sizeof data);
    const TC_bytes cert = read_fixture("scqtl-trust-v3", lists[i].signer, issuer, sizeof issuer);
    const TC_X509_certificate signer = read_certificate(cert);
    size_t work = 1000000;
    TC_X509_crl crl;
    munit_assert_int(TC_X509_crl_read(der, &limits, scratch.frames, &work, &crl), ==, TC_TLV_OK);
    munit_assert_int(TC_ct_equal(crl.issuer, signer.subject), ==, TC_OK);
    munit_assert_int(TC_X509_signature_verify_message(&crl.tbs, 1, &crl.signature_algorithm,
                                                      crl.signature, &signer.public_key, &provider,
                                                      &work),
                     ==, TC_X509_SIGNATURE_VALID);
    int order;
    munit_assert_true(crl.has_next_update);
    munit_assert_int(TC_X509_time_compare(&crl.this_update, &replay_at, &order), ==, TC_TLV_OK);
    munit_assert_int(order, <=, 0);
    munit_assert_int(TC_X509_time_compare(&crl.next_update, &replay_at, &order), ==, TC_TLV_OK);
    munit_assert_int(order, >, 0);

    /* RFC 5280 sections 5.2.2 and 4.2.1.6 require nonempty GeneralNames.
     * The first extension is issuerAltName with an empty SEQUENCE. */
    const uint8_t empty_names[] = {0x30, 9, 6, 3, 0x55, 0x1d, 0x12, 4, 2, 0x30, 0};
    const TC_bytes extensions = fixture_value(crl.extensions, 0x30);
    munit_assert_size(extensions.length, >=, sizeof empty_names);
    munit_assert_memory_equal(sizeof empty_names, extensions.data, empty_names);
    TC_X509_crl_extensions fields;
    munit_assert_int(TC_X509_crl_extensions_read(crl.extensions, &limits, &scratch, &work, &fields),
                     ==, TC_TLV_INVALID);
    TC_X509_crl_record record;
    TC_X509_crl_index index = {0};
    munit_assert_int(TC_X509_crl_index_init(&der, 1, &limits, &scratch, &work, &record, 1, &index),
                     ==, TC_TLV_INVALID);
    munit_assert_size(index.count, ==, 0);
    munit_assert_null(index.records);
    if (strcmp(lists[i].signer, "ca3.der") == 0) {
      check_recorded_serial(&crl, "TC-23-all-9e-le-00", 1);
      check_recorded_serial(&crl, "TC-01-all-9e-le-00", 0);
    }
  }
  return MUNIT_OK;
}

#undef DATED_LISTS
