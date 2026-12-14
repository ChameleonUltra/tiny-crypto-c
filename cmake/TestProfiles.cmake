# SPDX-License-Identifier: GPL-2.0-or-later

# Full-API tests link a test library compiled once per ABI and shared by
# every executable. The shipped
# tiny-crypto-c target stays on the configured firmware profile and is
# exercised by test_default_profile.
set(tc_full_definitions
  TC_ENABLE_PBKDF2=1 TC_ENABLE_CHACHA20=1 TC_ENABLE_SALSA20=1 TC_ENABLE_BLAKE2=1
  TC_ENABLE_AES=1 TC_ENABLE_DES=1 TC_ENABLE_SHA1=1 TC_ENABLE_SHA224=1
  TC_ENABLE_SHA256=1 TC_ENABLE_SHA384=1 TC_ENABLE_SHA512=1
  TC_ENABLE_HMAC=1 TC_ENABLE_KDF=1 TC_ENABLE_HKDF=1 TC_ENABLE_KMAC256=1 TC_AVR_PROGMEM=1
  TC_ENABLE_CRC=1 TC_ENABLE_AN10922=1 TC_ENABLE_SCP=1 TC_ENABLE_OSDP_SC=1
  TC_SCP_ENABLE_01=1 TC_SCP_ENABLE_02=1 TC_SCP_ENABLE_03=1 TC_SCP_ENABLE_11=1 TC_ENABLE_TLV=1
  TC_ENABLE_EC=1 TC_EC_ENABLE_USE=1 TC_EC_ENABLE_KEYGEN=1
  TC_EC_ENABLE_P256=1 TC_EC_ENABLE_P384=1 TC_EC_ENABLE_P521=1
  TC_EC_ENABLE_BRAINPOOL_P256=1 TC_EC_ENABLE_BRAINPOOL_P384=1
  TC_EC_ENABLE_BRAINPOOL_P512=1
  TC_AES_ENABLE_DYNAMIC=1 TC_AES_DYNAMIC_WIDTHS=7 TC_AES_DYNAMIC_CMAC=1
  TC_AES_DYNAMIC_CMAC_WIDTHS=7 TC_AES_ENABLE_CBC=1 TC_AES_ENABLE_ECB=1 TC_AES_ENABLE_CTR=1
  TC_AES_ENABLE_OFB=1 TC_AES_ENABLE_GCM=1
  TC_AES_ENABLE_CCM=1 TC_AES_ENABLE_EAX=1
  TC_AES_ENABLE_SIV=1 TC_AES_ENABLE_CMAC=1 TC_AES_ENABLE_KW=1
  TC_AES_SBOX_MODE=1
  TC_AES_GCM_GHASH_MODE=0 TC_AES_WIDE_OPS=0 TC_AES_TINY=0
  TC_DES_ENABLE_ECB=1 TC_DES_ENABLE_CBC=1 TC_DES_ENABLE_CTR=1
  TC_DES_ENABLE_OFB=1 TC_DES_ENABLE_CFB1=1 TC_DES_ENABLE_CFB8=1
  TC_DES_ENABLE_CFB64=1 TC_DES_ENABLE_TDES=1 TC_DES_ENABLE_CMAC=1
  TC_DES_ENABLE_ISO9797=1 TC_DES_SBOX_MODE=TC_DES_SBOX_MODE_CONSTANT_TIME)
# TC_AES_CAVP adds single-block AES entry points to the library. The DES, hash
# and KDF switches are test-only and select the CAVP suites in tests/*/cavp.c.
if(TINY_CRYPTO_TEST_FULL)
  list(APPEND tc_full_definitions TC_HASH_CAVP=1 TC_AES_CAVP=1 TC_DES_CAVP=1
       TC_KDF_CAVP=1)
else()
  list(APPEND tc_full_definitions TC_HASH_CAVP=0 TC_AES_CAVP=0 TC_DES_CAVP=0
       TC_KDF_CAVP=0)
endif()

# MSan needs an instrumented C++ standard library. Skip the C++ suites.
if(TINY_CRYPTO_SANITIZE MATCHES "memory")
  set(tc_build_cpp_tests OFF)
else()
  set(tc_build_cpp_tests ON)
endif()

include(${CMAKE_CURRENT_LIST_DIR}/NullGuard.cmake)

function(tc_add_test_library name)
  add_library(${name} STATIC ${ARGN})
  target_include_directories(${name} PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
  tc_warnings(${name})
  if(tc_sanitize_flags)
    target_compile_options(${name} PRIVATE ${tc_sanitize_flags})
  endif()
endfunction()

function(tc_add_test_executable target)
  add_executable(${target} ${ARGN})
  if(MSVC)
    target_compile_definitions(${target} PRIVATE _CRT_SECURE_NO_WARNINGS)
  endif()
  tc_warnings(${target})
  tc_use_test_sanitizers(${target})
  tc_use_null_guard(${target})
endfunction()

function(tc_add_linked_test target library)
  tc_add_test_executable(${target} ${ARGN})
  target_link_libraries(${target} PRIVATE ${library})
  add_test(NAME ${target} COMMAND ${target})
endfunction()

# Builds a munit executable without registering a CTest entry. Callers that
# split one executable into several CTest shards register each shard.
function(tc_add_c_test_executable target library)
  tc_add_test_executable(${target} ${ARGN}
    tests/support/cavp.c tests/support/test_util.c tests/support/munit.c)
  target_link_libraries(${target} PRIVATE ${library})
  target_include_directories(${target} PRIVATE tests/support)
endfunction()

include("${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/munit_profiles.cmake")
add_test(NAME test_munit_accounting COMMAND ${CMAKE_COMMAND}
  -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/munit_test.cmake")

function(tc_add_c_test target library)
  tc_add_c_test_executable(${target} ${library} ${ARGN})
  tc_register_munit(${target} ${target})
endfunction()

set(tc_test_sources src/common.c src/ec.c ${tc_aes_sources} ${tc_des_sources} ${tc_hash_sources}
    src/pbkdf2.c src/stream.c src/blake2.c
    src/kdf.c src/hkdf.c src/kmac.c src/an10922.c src/scp.c src/scp_tdea.c src/scp01.c
    src/scp02.c src/scp03.c src/scp_aes_message.c src/scp11.c src/osdp_sc.c
    src/tlv.c src/tlv_walk.c src/tlv_write.c src/der.c src/hash_info.c)
tc_add_test_library(tiny-crypto-c-test ${tc_test_sources})
target_compile_definitions(tiny-crypto-c-test PUBLIC
  ${tc_full_definitions} TC_ENABLE_DER=1 TC_AES_KEY_BITS=128 TC_AES_ENABLE_EAX_PRIME=1
  TC_DES_REJECT_WEAK_KEYS=0)

tc_add_test_library(tiny-crypto-c-test-des-fast
  src/common.c ${tc_des_sources})
target_compile_definitions(tiny-crypto-c-test-des-fast PUBLIC
  TC_ENABLE_AES=0 TC_ENABLE_DES=1 TC_ENABLE_SHA1=0 TC_ENABLE_SHA224=0
  TC_ENABLE_SHA256=0 TC_ENABLE_SHA384=0 TC_ENABLE_SHA512=0
  TC_ENABLE_HMAC=0 TC_ENABLE_KDF=0 TC_AVR_PROGMEM=1
  TC_DES_SBOX_MODE=TC_DES_SBOX_MODE_FAST TC_DES_ENABLE_ECB=1
  TC_DES_ENABLE_CBC=1 TC_DES_ENABLE_CTR=1 TC_DES_ENABLE_OFB=1
  TC_DES_ENABLE_CFB1=1 TC_DES_ENABLE_CFB8=1 TC_DES_ENABLE_CFB64=1
  TC_DES_ENABLE_TDES=1 TC_DES_ENABLE_CMAC=1 TC_DES_ENABLE_ISO9797=1
  TC_DES_REJECT_WEAK_KEYS=0 TC_DES_CAVP=$<BOOL:${TINY_CRYPTO_TEST_FULL}>)

# AES-192/256 variants compile only AES and its CMAC-backed KDF, which keeps
# SHA, HMAC and DES cores out of the per-key-size libraries.
foreach(key_bits 192 256)
  # The AES-256 variant raises TC_MIN_TAG_LEN, so the tag policy tests and the
  # CAVP short-tag routing also run with a minimum above 8.
  set(tc_min_tag_definition)
  if(key_bits EQUAL 256)
    set(tc_min_tag_definition TC_MIN_TAG_LEN=12)
  endif()
  tc_add_test_library(tiny-crypto-c-test-aes${key_bits}
    src/common.c ${tc_aes_sources} src/kdf.c)
  target_compile_definitions(tiny-crypto-c-test-aes${key_bits} PUBLIC
    TC_ENABLE_AES=1 TC_ENABLE_DES=0 TC_ENABLE_SHA1=0 TC_ENABLE_SHA224=0
    TC_ENABLE_SHA256=0 TC_ENABLE_SHA384=0 TC_ENABLE_SHA512=0
    TC_ENABLE_HMAC=0 TC_ENABLE_KDF=1
    TC_AVR_PROGMEM=1 TC_AES_KEY_BITS=${key_bits}
    TC_AES_ENABLE_CBC=1 TC_AES_ENABLE_ECB=1 TC_AES_ENABLE_CTR=1
    TC_AES_ENABLE_OFB=1 TC_AES_ENABLE_GCM=1 TC_AES_ENABLE_CCM=1
    TC_AES_ENABLE_EAX=1 TC_AES_ENABLE_EAX_PRIME=0 TC_AES_ENABLE_SIV=1
    TC_AES_ENABLE_CMAC=1 TC_AES_ENABLE_KW=1 ${tc_min_tag_definition}
    TC_AES_SBOX_MODE=1 TC_AES_GCM_GHASH_MODE=0 TC_AES_WIDE_OPS=0
    TC_AES_TINY=0 TC_AES_CAVP=$<BOOL:${TINY_CRYPTO_TEST_FULL}>
    TC_KDF_CAVP=$<BOOL:${TINY_CRYPTO_TEST_FULL}>)
endforeach()

tc_add_test_library(tiny-crypto-c-test-des-reject-weak
  src/common.c ${tc_des_sources})
target_compile_definitions(tiny-crypto-c-test-des-reject-weak PUBLIC
  TC_ENABLE_AES=0 TC_ENABLE_DES=1 TC_ENABLE_SHA1=0 TC_ENABLE_SHA224=0
  TC_ENABLE_SHA256=0 TC_ENABLE_SHA384=0 TC_ENABLE_SHA512=0
  TC_ENABLE_HMAC=0 TC_ENABLE_KDF=0
  TC_AVR_PROGMEM=1 TC_DES_ENABLE_ECB=1 TC_DES_ENABLE_CBC=0
  TC_DES_ENABLE_CTR=0 TC_DES_ENABLE_OFB=0 TC_DES_ENABLE_CFB1=0
  TC_DES_ENABLE_CFB8=0 TC_DES_ENABLE_CFB64=0 TC_DES_ENABLE_TDES=1
  TC_DES_ENABLE_CMAC=1 TC_DES_ENABLE_ISO9797=1 TC_DES_REJECT_WEAK_KEYS=1)

# DES MACs and modes over a block cipher that fails on request
# (TC_TEST_DES_FAULT).
tc_add_test_library(tiny-crypto-c-test-des-fault
  src/common.c ${tc_des_sources})
target_compile_definitions(tiny-crypto-c-test-des-fault PUBLIC
  TC_ENABLE_AES=0 TC_ENABLE_DES=1 TC_ENABLE_SHA1=0 TC_ENABLE_SHA224=0
  TC_ENABLE_SHA256=0 TC_ENABLE_SHA384=0 TC_ENABLE_SHA512=0
  TC_ENABLE_HMAC=0 TC_ENABLE_KDF=0 TC_DES_ENABLE_TDES=1
  TC_DES_ENABLE_CBC=1 TC_DES_ENABLE_CTR=1 TC_DES_ENABLE_OFB=1
  TC_DES_ENABLE_CMAC=1 TC_DES_ENABLE_ISO9797=1 TC_DES_REJECT_WEAK_KEYS=0
  TC_TEST_DES_FAULT=1)
tc_add_c_test(test_des_mac_failure tiny-crypto-c-test-des-fault tests/des/mac_failure.c)
tc_add_c_test(test_des_mode_failure tiny-crypto-c-test-des-fault tests/des/mode_failure.c)
# The cipher fault counter is library state that repeated calls consume.
tc_skip_null_guard(test_des_mac_failure)
tc_skip_null_guard(test_des_mode_failure)

tc_add_test_library(tiny-crypto-c-test-aes-runtime-sbox
  src/common.c src/scp03.c src/scp_aes_message.c ${tc_aes_sources})
target_compile_definitions(tiny-crypto-c-test-aes-runtime-sbox PUBLIC
  TC_AES_KEY_BITS=128 TC_AES_SBOX_MODE=2 TC_AES_ENABLE_CMAC=1 TC_AES_ENABLE_KW=1
  TC_ENABLE_SCP=1 TC_SCP_ENABLE_01=0 TC_SCP_ENABLE_02=0 TC_SCP_ENABLE_03=1
  TC_SCP_ENABLE_11=0 TC_AES_ENABLE_DYNAMIC=1)
tc_add_linked_test(test_scp03_exchange_runtime_sbox tiny-crypto-c-test-aes-runtime-sbox
  examples/scp03_exchange.c)

# The opt-in S-box modes run the whole AES suite with the default key size.
foreach(sbox_mode packed runtime-words)
  string(TOUPPER ${sbox_mode} sbox_macro)
  string(REPLACE "-" "_" sbox_macro ${sbox_macro})
  tc_add_test_library(tiny-crypto-c-test-aes-${sbox_mode}
    src/common.c ${tc_aes_sources} src/kdf.c)
  target_compile_definitions(tiny-crypto-c-test-aes-${sbox_mode} PUBLIC
    TC_ENABLE_AES=1 TC_ENABLE_DES=0 TC_ENABLE_SHA1=0 TC_ENABLE_SHA224=0
    TC_ENABLE_SHA256=0 TC_ENABLE_SHA384=0 TC_ENABLE_SHA512=0
    TC_ENABLE_HMAC=0 TC_ENABLE_KDF=1
    TC_AVR_PROGMEM=1 TC_AES_KEY_BITS=128
    TC_AES_ENABLE_CBC=1 TC_AES_ENABLE_ECB=1 TC_AES_ENABLE_CTR=1
    TC_AES_ENABLE_OFB=1 TC_AES_ENABLE_GCM=1 TC_AES_ENABLE_CCM=1
    TC_AES_ENABLE_EAX=1 TC_AES_ENABLE_EAX_PRIME=0 TC_AES_ENABLE_SIV=1
    TC_AES_ENABLE_CMAC=1 TC_AES_ENABLE_KW=1
    TC_AES_SBOX_MODE=TC_AES_SBOX_MODE_${sbox_macro} TC_AES_GCM_GHASH_MODE=0
    TC_AES_WIDE_OPS=0 TC_AES_TINY=0 TC_AES_CAVP=$<BOOL:${TINY_CRYPTO_TEST_FULL}>
    TC_KDF_CAVP=$<BOOL:${TINY_CRYPTO_TEST_FULL}>)
endforeach()

# Compile-only profile matrix for legal feature-gate combinations.
function(tc_add_compile_profile name)
  tc_add_test_library(${name} src/common.c ${ARGN})
  if(MSVC)
    target_compile_options(${name} PRIVATE /WX)
  else()
    target_compile_options(${name} PRIVATE -Werror)
  endif()
endfunction()

tc_add_compile_profile(tiny-crypto-c-profile-des-ecb ${tc_des_sources})
target_compile_definitions(tiny-crypto-c-profile-des-ecb PRIVATE
  TC_ENABLE_AES=0 TC_ENABLE_DES=1 TC_ENABLE_SHA256=0
  TC_DES_ENABLE_ECB=1 TC_DES_ENABLE_CBC=0 TC_DES_ENABLE_CTR=0
  TC_DES_ENABLE_OFB=0 TC_DES_ENABLE_CFB1=0 TC_DES_ENABLE_CFB8=0
  TC_DES_ENABLE_CFB64=0 TC_DES_ENABLE_TDES=0 TC_DES_ENABLE_CMAC=0)

tc_add_compile_profile(tiny-crypto-c-profile-des-cmac ${tc_des_sources})
target_compile_definitions(tiny-crypto-c-profile-des-cmac PRIVATE
  TC_ENABLE_AES=0 TC_ENABLE_DES=1 TC_ENABLE_SHA256=0
  TC_DES_ENABLE_ECB=0 TC_DES_ENABLE_CBC=0 TC_DES_ENABLE_CTR=0
  TC_DES_ENABLE_OFB=0 TC_DES_ENABLE_CFB1=0 TC_DES_ENABLE_CFB8=0
  TC_DES_ENABLE_CFB64=0 TC_DES_ENABLE_TDES=1 TC_DES_ENABLE_CMAC=1)

tc_add_compile_profile(tiny-crypto-c-profile-des-all-no-cmac ${tc_des_sources})
target_compile_definitions(tiny-crypto-c-profile-des-all-no-cmac PRIVATE
  TC_ENABLE_AES=0 TC_ENABLE_DES=1 TC_ENABLE_SHA256=0
  TC_DES_ENABLE_ECB=1 TC_DES_ENABLE_CBC=1 TC_DES_ENABLE_CTR=1
  TC_DES_ENABLE_OFB=1 TC_DES_ENABLE_CFB1=1 TC_DES_ENABLE_CFB8=1
  TC_DES_ENABLE_CFB64=1 TC_DES_ENABLE_TDES=1 TC_DES_ENABLE_CMAC=0)

tc_add_compile_profile(tiny-crypto-c-profile-aes-siv ${tc_aes_sources})
target_compile_definitions(tiny-crypto-c-profile-aes-siv PRIVATE
  TC_ENABLE_AES=1 TC_ENABLE_DES=0 TC_ENABLE_SHA256=0
  TC_AES_ENABLE_CBC=0 TC_AES_ENABLE_ECB=0 TC_AES_ENABLE_CTR=0
  TC_AES_ENABLE_OFB=0 TC_AES_ENABLE_GCM=0 TC_AES_ENABLE_CCM=0
  TC_AES_ENABLE_EAX=0 TC_AES_ENABLE_EAX_PRIME=0 TC_AES_ENABLE_SIV=1
  TC_AES_ENABLE_CMAC=0)

tc_add_compile_profile(tiny-crypto-c-profile-aes-cmac-minimal ${tc_aes_sources})
target_compile_definitions(tiny-crypto-c-profile-aes-cmac-minimal PRIVATE
  TC_ENABLE_AES=1 TC_ENABLE_DES=0 TC_ENABLE_SHA256=0
  TC_AES_ENABLE_CBC=0 TC_AES_ENABLE_ECB=0 TC_AES_ENABLE_CTR=0
  TC_AES_ENABLE_OFB=0 TC_AES_ENABLE_GCM=0 TC_AES_ENABLE_CCM=0
  TC_AES_ENABLE_EAX=0 TC_AES_ENABLE_EAX_PRIME=0 TC_AES_ENABLE_SIV=0
  TC_AES_ENABLE_CMAC=1)

# AN10922 over one cipher family at a time. The family lists leave out a
# top-level feature's own file, so src/an10922.c is named here.
tc_add_compile_profile(tiny-crypto-c-profile-an10922-aes ${tc_aes_sources} src/an10922.c)
target_compile_definitions(tiny-crypto-c-profile-an10922-aes PRIVATE
  TC_ENABLE_AES=1 TC_ENABLE_DES=0 TC_ENABLE_SHA256=0 TC_AES_KEY_BITS=128
  TC_AES_ENABLE_CBC=0 TC_AES_ENABLE_ECB=0 TC_AES_ENABLE_CTR=0
  TC_AES_ENABLE_OFB=0 TC_AES_ENABLE_GCM=0 TC_AES_ENABLE_CCM=0
  TC_AES_ENABLE_EAX=0 TC_AES_ENABLE_EAX_PRIME=0 TC_AES_ENABLE_SIV=0
  TC_AES_ENABLE_CMAC=1 TC_ENABLE_AN10922=1)

tc_add_compile_profile(tiny-crypto-c-profile-an10922-tdea ${tc_des_sources} src/an10922.c)
target_compile_definitions(tiny-crypto-c-profile-an10922-tdea PRIVATE
  TC_ENABLE_AES=0 TC_ENABLE_DES=1 TC_ENABLE_SHA256=0
  TC_DES_ENABLE_ECB=0 TC_DES_ENABLE_CBC=0 TC_DES_ENABLE_CTR=0
  TC_DES_ENABLE_OFB=0 TC_DES_ENABLE_CFB1=0 TC_DES_ENABLE_CFB8=0
  TC_DES_ENABLE_CFB64=0 TC_DES_ENABLE_TDES=1 TC_DES_ENABLE_CMAC=1
  TC_ENABLE_AN10922=1)

# Key wrap alone pulls in the forward and inverse ciphers.
tc_add_compile_profile(tiny-crypto-c-profile-aes-kw-minimal ${tc_aes_sources})
target_compile_definitions(tiny-crypto-c-profile-aes-kw-minimal PRIVATE
  TC_ENABLE_AES=1 TC_ENABLE_DES=0 TC_ENABLE_SHA256=0
  TC_AES_ENABLE_CBC=0 TC_AES_ENABLE_ECB=0 TC_AES_ENABLE_CTR=0
  TC_AES_ENABLE_OFB=0 TC_AES_ENABLE_GCM=0 TC_AES_ENABLE_CCM=0
  TC_AES_ENABLE_EAX=0 TC_AES_ENABLE_EAX_PRIME=0 TC_AES_ENABLE_SIV=0
  TC_AES_ENABLE_CMAC=0 TC_AES_ENABLE_KW=1 TC_AES_ENABLE_DYNAMIC=0)

# HKDF remains available without KBKDF, AES or DES, with only one HMAC hash.
tc_add_compile_profile(tiny-crypto-c-profile-hkdf-sha256
  src/hash.c src/hash_core.c src/hkdf.c)
target_compile_definitions(tiny-crypto-c-profile-hkdf-sha256 PRIVATE
  TC_ENABLE_AES=0 TC_ENABLE_DES=0 TC_ENABLE_SHA1=0 TC_ENABLE_SHA224=0
  TC_ENABLE_SHA256=1 TC_ENABLE_SHA384=0 TC_ENABLE_SHA512=0
  TC_ENABLE_HMAC=1 TC_ENABLE_KDF=0 TC_ENABLE_HKDF=1)
tc_add_compile_profile(tiny-crypto-c-profile-hkdf-sha384
  src/sha512.c src/hash_core.c src/hkdf.c)
target_compile_definitions(tiny-crypto-c-profile-hkdf-sha384 PRIVATE
  TC_ENABLE_AES=0 TC_ENABLE_DES=0 TC_ENABLE_SHA1=0 TC_ENABLE_SHA224=0
  TC_ENABLE_SHA256=0 TC_ENABLE_SHA384=1 TC_ENABLE_SHA512=0
  TC_ENABLE_HMAC=1 TC_ENABLE_KDF=0 TC_ENABLE_HKDF=1)

foreach(ghash_mode 1 2 3 4)
  tc_add_test_library(tiny-crypto-c-test-gcm-${ghash_mode}
    src/common.c ${tc_aes_sources})
  target_compile_definitions(tiny-crypto-c-test-gcm-${ghash_mode} PUBLIC
    TC_AES_KEY_BITS=128 TC_AES_ENABLE_GCM=1
    TC_AES_GCM_GHASH_MODE=${ghash_mode})
endforeach()

# Each DRBG mechanism alone, with only the primitives it needs.
tc_add_compile_profile(tiny-crypto-c-profile-drbg-hash ${tc_hash_sources} ${tc_drbg_sources})
target_compile_definitions(tiny-crypto-c-profile-drbg-hash PRIVATE
  TC_ENABLE_AES=0 TC_ENABLE_DES=0 TC_ENABLE_SHA1=1 TC_ENABLE_SHA256=0
  TC_ENABLE_DRBG=1 TC_DRBG_ENABLE_HASH=1 TC_DRBG_ENABLE_HMAC=0 TC_DRBG_ENABLE_CTR=0)
tc_add_compile_profile(tiny-crypto-c-profile-drbg-hmac ${tc_hash_sources} ${tc_drbg_sources})
target_compile_definitions(tiny-crypto-c-profile-drbg-hmac PRIVATE
  TC_ENABLE_AES=0 TC_ENABLE_DES=0 TC_ENABLE_SHA256=1 TC_ENABLE_HMAC=1
  TC_ENABLE_DRBG=1 TC_DRBG_ENABLE_HASH=0 TC_DRBG_ENABLE_HMAC=1 TC_DRBG_ENABLE_CTR=0)
tc_add_compile_profile(tiny-crypto-c-profile-drbg-ctr ${tc_aes_sources} ${tc_drbg_sources})
target_compile_definitions(tiny-crypto-c-profile-drbg-ctr PRIVATE
  TC_ENABLE_AES=1 TC_AES_ENABLE_DYNAMIC=1 TC_ENABLE_DES=0 TC_ENABLE_SHA256=0
  TC_ENABLE_DRBG=1 TC_DRBG_ENABLE_HASH=0 TC_DRBG_ENABLE_HMAC=0 TC_DRBG_ENABLE_CTR=1)
