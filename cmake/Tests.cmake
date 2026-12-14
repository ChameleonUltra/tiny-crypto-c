# SPDX-License-Identifier: GPL-2.0-or-later

if(TINY_CRYPTO_BUILD_TESTS)
  enable_language(CXX)
  set(CMAKE_CXX_STANDARD 11)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  set(CMAKE_CXX_EXTENSIONS OFF)
  enable_testing()
  if(CMAKE_NM AND NOT MSVC)
    add_test(NAME test_heap_free COMMAND ${CMAKE_COMMAND}
      -DNM=${CMAKE_NM} -DARCHIVE=$<TARGET_FILE:tiny-crypto-c>
      -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/heap_free.cmake)
    get_property(tc_feature_options GLOBAL PROPERTY TC_FEATURE_OPTIONS)
    string(REPLACE ";" "," tc_feature_option_list "${tc_feature_options}")
    add_test(NAME test_heap_free_all_features COMMAND ${CMAKE_COMMAND}
      -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR} -DOPTIONS=${tc_feature_option_list}
      -DBINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}/heap-free-all
      -DC_COMPILER=${CMAKE_C_COMPILER} -DNM=${CMAKE_NM} -DAR=${CMAKE_AR}
      -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/heap_free_all.cmake)
    set_tests_properties(test_heap_free_all_features PROPERTIES LABELS extended)
    add_test(NAME test_minimal_core COMMAND ${CMAKE_COMMAND}
      -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR} -DOPTIONS=${tc_feature_option_list}
      -DBINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}/minimal-core
      -DC_COMPILER=${CMAKE_C_COMPILER} -DAR=${CMAKE_AR}
      -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/minimal_core.cmake)
    add_test(NAME test_option_names COMMAND ${CMAKE_COMMAND}
      -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
      -DBINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}/option-names
      -DC_COMPILER=${CMAKE_C_COMPILER}
      -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/option_names.cmake)
  endif()
  # Direct-source consumers compile disabled translation units too.
  file(GLOB tc_direct_sources CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/*.c")
  foreach(feature AES TLV EC RSA)
    add_library(test_direct_${feature} OBJECT ${tc_direct_sources})
    target_include_directories(test_direct_${feature} PUBLIC src)
    target_compile_definitions(test_direct_${feature} PUBLIC
      TC_ENABLE_SHA256=0 TC_ENABLE_AES=$<STREQUAL:${feature},AES>
      TC_AES_ENABLE_CTR=$<STREQUAL:${feature},AES>
      TC_ENABLE_TLV=$<STREQUAL:${feature},TLV> TC_ENABLE_EC=$<STREQUAL:${feature},EC>
      TC_ENABLE_RSA=$<STREQUAL:${feature},RSA>)
    tc_warnings(test_direct_${feature})
    tc_use_test_sanitizers(test_direct_${feature})
  endforeach()
  add_test(NAME test_application_targets COMMAND ${CMAKE_COMMAND}
    -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR} -DBINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}/application-targets
    -DC_COMPILER=${CMAKE_C_COMPILER} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/application_targets.cmake)
  add_test(NAME test_resource_profiles COMMAND ${CMAKE_COMMAND}
    -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR} -DBINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}/resource-profiles
    -DC_COMPILER=${CMAKE_C_COMPILER} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/resource_profiles.cmake)
  add_test(NAME test_source_archive COMMAND ${CMAKE_COMMAND}
    -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR} -DBINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}/source-archive
    -DC_COMPILER=${CMAKE_C_COMPILER} -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/source_archive.cmake)
  if(NOT MSVC)
    add_test(NAME test_trust_anchor_options COMMAND ${CMAKE_COMMAND}
      -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
      -DBINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}/trust-anchor-options
      -DC_COMPILER=${CMAKE_C_COMPILER}
      -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/trust_anchor_options.cmake)
  endif()
  if(TINY_CRYPTO_TEST_FULL)
    find_package(Python3 3.9 REQUIRED COMPONENTS Interpreter)
  else()
    find_package(Python3 COMPONENTS Interpreter QUIET)
  endif()
  if(Python3_Interpreter_FOUND)
    add_test(NAME test_benchmark_report
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_benchmark_report.py)
    add_test(NAME test_unicode_tables
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_unicode_tables.py)
    add_test(NAME test_package_boundaries
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_package_boundaries.py)
    add_test(NAME test_twic_scqtl_integrity
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_twic_scqtl.py --check)
    if(UNIX AND NOT CMAKE_CROSSCOMPILING)
      add_test(NAME test_twic_scqtl_replay
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_twic_scqtl.py
          --build --cc "${CMAKE_C_COMPILER}" --pmo)
      set_tests_properties(test_twic_scqtl_replay PROPERTIES LABELS extended PROCESSORS 4)
    endif()
    add_test(NAME test_vector_manifests
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_vector_manifests.py)
    add_test(NAME test_cavp_rsp
      COMMAND ${Python3_EXECUTABLE} -m unittest tests.test_cavp_rsp)
    set_tests_properties(test_cavp_rsp PROPERTIES WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    add_test(NAME test_c_emitter
      COMMAND ${Python3_EXECUTABLE} -m unittest tests.test_c_emitter)
    set_tests_properties(test_c_emitter PROPERTIES WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    add_test(NAME test_argument_order
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_argument_order.py)
    add_test(NAME test_no_wall_clock
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_no_wall_clock.py)
    add_test(NAME test_feature_registry
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_feature_registry.py)
    if(CMAKE_NM AND NOT MSVC)
      # Each top-level feature alone, with the dependencies config.h requires.
      set(tc_feature_build_cxx)
      if(CMAKE_CXX_COMPILER)
        set(tc_feature_build_cxx --cxx ${CMAKE_CXX_COMPILER})
      endif()
      if(APPLE)
        find_program(tc_feature_size NAMES llvm-size gsize NO_CACHE)
      else()
        find_program(tc_feature_size NAMES llvm-size size NO_CACHE)
      endif()
      set(tc_feature_build_size)
      if(tc_feature_size)
        set(tc_feature_build_size --size ${tc_feature_size})
      endif()
      set(tc_feature_shards 8)
      math(EXPR tc_feature_last_shard "${tc_feature_shards} - 1")
      foreach(shard RANGE ${tc_feature_last_shard})
        set(test_name test_single_features_${shard})
        add_test(NAME ${test_name}
          COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/feature_builds.py
            --cc ${CMAKE_C_COMPILER} --nm ${CMAKE_NM} ${tc_feature_build_cxx} ${tc_feature_build_size}
            --shard ${shard} ${tc_feature_shards}
            --binary-dir ${CMAKE_CURRENT_BINARY_DIR}/single-features/${shard})
        set_tests_properties(${test_name} PROPERTIES LABELS extended TIMEOUT 600 PROCESSORS 4)
      endforeach()
    endif()
    add_test(NAME test_doc_sync
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_doc_sync.py)
    # Self-contained documentation code blocks compile with GCC-compatible
    # drivers. MSVC and clang-cl run the text checks only.
    if(NOT MSVC AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND
       CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
      set_tests_properties(test_doc_sync PROPERTIES ENVIRONMENT
        "TC_DOC_SYNC_CC=${CMAKE_C_COMPILER};TC_DOC_SYNC_CXX=${CMAKE_CXX_COMPILER}")
    endif()
  endif()

  if(NOT MSVC AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND
     CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    add_test(NAME test_enum_width COMMAND ${CMAKE_COMMAND}
      -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
      -DBINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}/enum-width
      -DC_COMPILER=${CMAKE_C_COMPILER}
      -DCXX_COMPILER=${CMAKE_CXX_COMPILER}
      -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/enum_width.cmake)
  endif()
  add_test(NAME test_installed_consumer
    COMMAND ${CMAKE_COMMAND}
      -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
      -DBINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}/installed-consumer
      -DC_COMPILER=${CMAKE_C_COMPILER}
      -DCXX_COMPILER=${CMAKE_CXX_COMPILER}
      -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/installed_consumer.cmake)
  # Recursive make exports Debug during sanitizer runs. The package test must
  # still configure, build, and install the same configuration.
  add_test(NAME test_installed_consumer_debug_environment
    COMMAND ${CMAKE_COMMAND} -E env CMAKE_BUILD_TYPE=Debug
      ${CMAKE_COMMAND}
      -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
      -DBINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}/installed-consumer-debug-environment
      -DC_COMPILER=${CMAKE_C_COMPILER}
      -DCXX_COMPILER=${CMAKE_CXX_COMPILER}
      -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/installed_consumer.cmake)
  foreach(sbox runtime fast)
    if(sbox STREQUAL "runtime")
      set(value 2)
    else()
      set(value 3)
    endif()
    add_test(NAME test_benchmark_${sbox}
      COMMAND ${CMAKE_COMMAND}
        -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
        -DBINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}/benchmark-${sbox}
        -DC_COMPILER=${CMAKE_C_COMPILER} -DSBOX=${sbox} -DSBOX_VALUE=${value}
        -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/benchmark_profile.cmake)
  endforeach()
  add_test(NAME test_benchmark_piv_sm
    COMMAND ${CMAKE_COMMAND}
      -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
      -DBINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}/benchmark-piv-sm
      -DC_COMPILER=${CMAKE_C_COMPILER} -DPIV_SM=ON
      -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/benchmark_profile.cmake)

  add_test(NAME test_reject_des_without_consumer
    COMMAND ${CMAKE_COMMAND}
      -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
      -DBINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}/invalid-des-profile
      -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/reject_des_without_consumer.cmake)
  add_test(NAME test_reject_ocsp_without_sha1
    COMMAND ${CMAKE_COMMAND}
      -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
      -DBINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}/invalid-ocsp-profile
      -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/reject_ocsp_without_sha1.cmake)
  if(NOT MSVC)
    add_test(NAME test_reject_tag_length_config
      COMMAND ${CMAKE_COMMAND}
        -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
        -DBINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}/tag-length-config
        -DC_COMPILER=${CMAKE_C_COMPILER}
        -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/reject_tag_length_config.cmake)
    add_test(NAME test_reject_removed_switches
      COMMAND ${CMAKE_COMMAND}
        -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
        -DBINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}/removed-switches
        -DC_COMPILER=${CMAKE_C_COMPILER}
        -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/reject_removed_switches.cmake)
    if(CMAKE_NM AND CMAKE_CXX_COMPILER AND UNIX)
      add_test(NAME test_cipher_directions
        COMMAND ${CMAKE_COMMAND}
          -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
          -DBINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}/cipher-directions
          -DC_COMPILER=${CMAKE_C_COMPILER} -DCXX_COMPILER=${CMAKE_CXX_COMPILER} -DNM=${CMAKE_NM}
          -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/cipher_directions.cmake)
    endif()
    add_test(NAME test_config_rules
      COMMAND ${CMAKE_COMMAND}
        -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
        -DBINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}/config-rules
        -DC_COMPILER=${CMAKE_C_COMPILER}
        -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/config_rules.cmake)
    add_test(NAME test_esp_idf_platform
      COMMAND ${CMAKE_COMMAND}
        -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
        -DBINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}/esp-idf-platform
        -DC_COMPILER=${CMAKE_C_COMPILER}
        -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/esp_idf_platform.cmake)
    add_test(NAME test_header_config_rules
      COMMAND ${CMAKE_COMMAND}
        -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
        -DBINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}/header-config-rules
        -DC_COMPILER=${CMAKE_C_COMPILER}
        -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/header_config_rules.cmake)
  endif()

  # µunit uses C11 atomics when Clang exposes them in C99 mode. Keep the
  # extension warning suppression local to the vendored test runner.
  if(CMAKE_C_COMPILER_ID MATCHES "Clang")
    set_source_files_properties(tests/support/munit.c PROPERTIES
      COMPILE_OPTIONS -Wno-c11-extensions)
  endif()

  include(${CMAKE_CURRENT_LIST_DIR}/TestProfiles.cmake)
  if(TINY_CRYPTO_SANITIZE MATCHES "memory")
    set(tc_secret_hash_definitions
      TC_ENABLE_AES=0 TC_ENABLE_DES=0
      TC_ENABLE_SHA1=0 TC_ENABLE_SHA224=0 TC_ENABLE_SHA256=1
      TC_ENABLE_SHA384=1 TC_ENABLE_SHA512=1 TC_ENABLE_HMAC=1
      TC_ENABLE_KDF=0 TC_ENABLE_HKDF=0 TC_ENABLE_KMAC256=0)
    foreach(optimization O1 O2 O3 Os)
      string(TOLOWER ${optimization} optimization_name)
      set(ec_library tiny-crypto-c-test-secret-ec-${optimization_name})
      set(ec_test test_ct_ec_secret_${optimization_name})
      tc_add_test_library(${ec_library} src/common.c ${tc_hash_sources} src/ec.c)
      target_compile_definitions(${ec_library} PUBLIC
        TC_TEST_MSAN_SECRET=1 ${tc_secret_hash_definitions}
        TC_ENABLE_RSA=0 TC_EC_ENABLE_POINT_OPS=1
        TC_ENABLE_EC=1 TC_EC_ENABLE_KEYGEN=1 TC_EC_ENABLE_USE=1
        TC_EC_ENABLE_P192=0 TC_EC_ENABLE_P256=1 TC_EC_ENABLE_P384=1 TC_EC_ENABLE_P521=1
        TC_EC_ENABLE_BRAINPOOL_P256=1 TC_EC_ENABLE_BRAINPOOL_P384=1
        TC_EC_ENABLE_BRAINPOOL_P512=1
        TC_ECDSA_SIGN_VERIFY=1)
      # Sanitizers.cmake supplies -O1 first. This final flag selects the
      # optimization level whose generated secret flow MSan checks.
      # Carry scalar poison through calls to check branches and addresses
      # inside the operation.
      target_compile_options(${ec_library} PRIVATE -${optimization} -fno-sanitize-memory-param-retval)
      tc_add_c_test(${ec_test} ${ec_library} tests/ct/ec_secret.c)
      target_compile_options(${ec_test} PRIVATE -${optimization} -fno-sanitize-memory-param-retval)
    endforeach()
    foreach(optimization O1 O2 O3 Os)
      string(TOLOWER ${optimization} optimization_name)
      foreach(power_mode BINARY WINDOW)
        string(TOLOWER ${power_mode} power_name)
        set(rsa_library tiny-crypto-c-test-secret-rsa-${optimization_name}-${power_name})
        set(rsa_test test_ct_rsa_secret_${optimization_name}_${power_name})
        tc_add_test_library(${rsa_library} src/common.c ${tc_hash_sources} ${tc_rsa_sources})
        target_compile_definitions(${rsa_library} PUBLIC
          TC_TEST_MSAN_SECRET=1 ${tc_secret_hash_definitions}
          TC_ENABLE_EC=0
          TC_ENABLE_RSA=1 TC_RSA_ENABLE_KEYGEN=1 TC_RSA_ENABLE_USE=1
          TC_RSA_ENABLE_1024=0 TC_RSA_ENABLE_2048=1
          TC_RSA_ENABLE_3072=0 TC_RSA_ENABLE_4096=0 TC_RSA_GENERATE_BITS=2
          TC_RSA_POWER_MODE=TC_RSA_POWER_MODE_${power_mode})
        target_compile_options(${rsa_library} PRIVATE -${optimization} -fno-sanitize-memory-param-retval)
        tc_add_c_test(${rsa_test} ${rsa_library} tests/ct/rsa_secret.c)
        target_compile_options(${rsa_test} PRIVATE -${optimization} -fno-sanitize-memory-param-retval)
      endforeach()
    endforeach()
  endif()
  tc_add_c_test(test_support_hex tiny-crypto-c-test tests/support/hex_test.c)
  set(tc_ffi_identity_sources ffi/identity.c src/aamva.c src/credential_text_internal.c
    src/fascn.c src/twic_uuid.c)
  set(tc_ffi_identity_definitions TC_FFI_BUILD TC_ENABLE_AAMVA=1 TC_ENABLE_FASCN=1 TC_ENABLE_TWIC_UUID=1)
  tc_add_c_test(test_ffi_results tiny-crypto-c-test tests/ffi/results.c
    ffi/apdu.c src/apdu_encode.c src/apdu_response.c src/apdu_channel.c
    ffi/hash.c ffi/mac.c ffi/cipher.c ffi/stream.c ffi/osdp_sc.c ffi/an10922.c
    ${tc_ffi_identity_sources} src/twic_cipher.c src/twic_tpk.c src/tlv.c src/tlv_walk.c)
  # Compile the adapter with independent one-shot and streaming selections.
  target_compile_definitions(test_ffi_results PRIVATE ${tc_ffi_identity_definitions}
    TC_ENABLE_APDU=1
    TC_ENABLE_TLV=1 TC_ENABLE_TWIC_TPK=1 TC_ENABLE_TWIC_OBJECT_CRYPTO=1
    TC_SHA256_PUBLIC_ONESHOT=0 TC_SHA384_PUBLIC_STREAM=0
    TC_HMAC_SHA256_GENERATE_ONESHOT=0 TC_HMAC_SHA384_GENERATE_STREAM=0
    TC_KMAC256_GENERATE_ONESHOT=0 TC_DES_ISO9797_ALG3_TDEA2_GENERATE_PADDINGS=0
    TC_DES_ISO9797_ALG3_TDEA2_GENERATE_ONESHOT_PADDINGS=7
    TC_DES_ISO9797_ALG3_TDEA2_GENERATE_STREAM_PADDINGS=4)
  target_include_directories(test_ffi_results PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/ffi)
  # Keep UUID comparison independent of public UUID reading and exercise
  # its disabled path when only the FASC-N decoder is missing.
  set(tc_identity_read 17)   # AAMVA subfile + UUID read
  set(tc_identity_write 98)  # AAMVA field + UUID write + match
  set(tc_identity_match 68)  # FASC-N read + UUID match
  foreach(profile IN ITEMS read write match)
    set(target test_ffi_identity_${profile})
    tc_add_c_test(${target} tiny-crypto-c-test tests/ffi/identity_profiles.c ${tc_ffi_identity_sources})
    target_compile_definitions(${target} PRIVATE ${tc_ffi_identity_definitions}
      TC_CREDENTIAL_FORMAT_OPERATIONS=${tc_identity_${profile}})
    target_include_directories(${target} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/ffi)
  endforeach()
  tc_add_c_test(test_support_record tiny-crypto-c-test tests/support/record_test.c)
  target_compile_definitions(test_support_record PRIVATE
    TC_TEST_RECORD_DIR="${CMAKE_CURRENT_BINARY_DIR}")
  tc_add_c_test(test_hash_dispatch tiny-crypto-c-test tests/hash/dispatch.c)
  tc_add_c_test(test_rsa_mgf tiny-crypto-c-test tests/rsa/mgf.c src/rsa_mgf1.c)
  target_compile_definitions(test_rsa_mgf PRIVATE TC_ENABLE_RSA=1)
  tc_add_c_test(test_rsa_pss tiny-crypto-c-test tests/rsa/pss.c
    src/rsa_pss.c src/rsa_mgf1.c src/rsa_workspace.c src/pki_storage.c)
  target_compile_definitions(test_rsa_pss PRIVATE TC_ENABLE_RSA=1)
  tc_add_c_test(test_rsa_oaep tiny-crypto-c-test tests/rsa/oaep.c
    src/rsa_oaep_padding.c src/rsa_mgf1.c)
  target_compile_definitions(test_rsa_oaep PRIVATE TC_ENABLE_RSA=1)
  tc_add_c_test(test_rsa_oaep_arguments tiny-crypto-c-test tests/rsa/oaep_arguments.c ${tc_rsa_sources})
  target_compile_definitions(test_rsa_oaep_arguments PRIVATE TC_ENABLE_RSA=1 TC_RSA_ENABLE_1024=1)
  function(tc_add_rsa_work_test target)
    tc_add_c_test_executable(${target} tiny-crypto-c-test tests/rsa/work.c ${tc_rsa_sources})
    target_compile_definitions(${target} PRIVATE TC_ENABLE_RSA=1 TC_RSA_ENABLE_1024=1 ${ARGN})
    # Share one deterministic key per suite. Match the platforms where munit disables fork.
    if(WIN32 OR EMSCRIPTEN)
      tc_register_munit(${target} ${target})
    else()
      tc_register_munit(${target} ${target} --no-fork)
    endif()
  endfunction()
  tc_add_rsa_work_test(test_rsa_work)
  tc_add_rsa_work_test(test_rsa_work_small TC_RSA_SMALL=1)
  foreach(feature AES TLV EC)
    tc_add_c_test(test_direct_${feature}_consumer test_direct_${feature} tests/default_profile.c)
  endforeach()
  # PIV card commands: the APDU channel, the TLV readers and the command sources.
  set(tc_piv_command_sources
    src/apdu_encode.c src/apdu_response.c src/apdu_channel.c
    src/tlv.c src/tlv_walk.c src/tlv_write.c src/piv_container_internal.c src/piv_aid.c
    src/piv_link.c src/piv_select.c src/piv_get_data.c src/piv_verify.c src/piv_status.c
    src/piv_template_internal.c src/twic_aid.c src/twic_command.c)
  # Secure messaging on the card link: the session, CVC reader and commands.
  set(tc_piv_sm_link_sources src/common.c ${tc_aes_sources}
    ${tc_hash_sources} src/sskdf.c src/ec.c src/der.c src/piv_cvc.c
    src/piv_sm.c src/piv_sm_message.c ${tc_piv_command_sources}
    src/piv_sm_apdu.c src/piv_sm_key_request.c)
  foreach(sm_profile dual cs2 cs7 micro mini)
    if(sm_profile STREQUAL "dual")
      set(sm_suffix "")
    else()
      set(sm_suffix "-${sm_profile}")
    endif()
  tc_add_test_library(tiny-crypto-c-test-piv-sm${sm_suffix} ${tc_piv_sm_link_sources})
  target_compile_definitions(tiny-crypto-c-test-piv-sm${sm_suffix} PUBLIC
    TC_RESOURCE_PROFILE=$<IF:$<STREQUAL:${sm_profile},micro>,1,$<IF:$<STREQUAL:${sm_profile},mini>,2,0>>
    TC_ENABLE_PIV_SM=1 TC_AES_ENABLE_DYNAMIC=1 TC_ENABLE_EC=1 TC_ENABLE_SSKDF=1
    TC_ENABLE_SHA384=$<NOT:$<STREQUAL:${sm_profile},cs2>>
    TC_PIV_SM_ENABLE_CS2=$<NOT:$<STREQUAL:${sm_profile},cs7>>
    TC_PIV_SM_ENABLE_CS7=$<NOT:$<STREQUAL:${sm_profile},cs2>>
    TC_EC_ENABLE_P256=$<NOT:$<STREQUAL:${sm_profile},cs7>>
    TC_EC_ENABLE_P384=$<NOT:$<STREQUAL:${sm_profile},cs2>>
    TC_ENABLE_TLV=1 TC_ENABLE_DER=1 TC_ENABLE_PIV_CVC=1
    TC_ENABLE_APDU=1 TC_ENABLE_PIV_COMMAND=1 TC_ENABLE_TWIC=1 TC_ENABLE_PIV_SM_APDU=1)
  if(sm_profile MATCHES "^(dual|cs2|cs7)$")
    tc_add_c_test(test_ffi_piv_sm${sm_suffix} tiny-crypto-c-test-piv-sm${sm_suffix}
      tests/ffi/piv_sm.c ffi/piv_sm.c)
    target_compile_definitions(test_ffi_piv_sm${sm_suffix} PRIVATE TC_FFI_BUILD
      TC_TEST_PIV_SM_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/piv/synthetic/sm")
    target_include_directories(test_ffi_piv_sm${sm_suffix} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/ffi)
  endif()
  tc_add_c_test(test_piv_sm${sm_suffix} tiny-crypto-c-test-piv-sm${sm_suffix} tests/piv/sm.c)
  tc_add_c_test(test_piv_sm_apdu${sm_suffix} tiny-crypto-c-test-piv-sm${sm_suffix}
    tests/piv/sm_apdu.c tests/support/sm_card.c tests/support/sm_card_session.c)
  tc_sm_fixture_header(test_piv_sm_apdu${sm_suffix})
  # Driven by tests/piv/synthetic_sm.py and tests/piv/sm_corpus.py.
  tc_add_c_test_executable(test_piv_sm_apdu_replay${sm_suffix}
    tiny-crypto-c-test-piv-sm${sm_suffix} tests/piv/sm_apdu_replay.c)
    if(Python3_Interpreter_FOUND)
      set(sm_fixture_args)
      if(NOT sm_profile STREQUAL "cs7")
        list(APPEND sm_fixture_args --bits 256)
      endif()
      if(NOT sm_profile STREQUAL "cs2")
        list(APPEND sm_fixture_args --bits 384)
      endif()
      add_test(NAME test_piv_sm_synthetic${sm_suffix}
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/piv/synthetic_sm.py
          --reader $<TARGET_FILE:test_piv_sm_apdu_replay${sm_suffix}> ${sm_fixture_args})
    endif()
  endforeach()
  # The virtual contact interface adds the Discovery Object reader. The
  # object-reader switches satisfy config.h, and only piv_discovery.c of that
  # module is linked.
  tc_add_test_library(tiny-crypto-c-test-piv-vci ${tc_piv_sm_link_sources}
    src/piv_discovery.c src/piv_discovery_get.c src/piv_vci.c src/twic_discovery.c)
  target_compile_definitions(tiny-crypto-c-test-piv-vci PUBLIC
    TC_ENABLE_PIV_SM=1 TC_AES_ENABLE_DYNAMIC=1 TC_ENABLE_EC=1 TC_ENABLE_SSKDF=1
    TC_ENABLE_SHA384=1 TC_PIV_SM_ENABLE_CS2=1 TC_PIV_SM_ENABLE_CS7=1
    TC_EC_ENABLE_P256=1 TC_EC_ENABLE_P384=1
    TC_ENABLE_TLV=1 TC_ENABLE_DER=1 TC_ENABLE_PIV_CVC=1
    TC_ENABLE_APDU=1 TC_ENABLE_PIV_COMMAND=1 TC_ENABLE_TWIC=1 TC_ENABLE_PIV_SM_APDU=1
    TC_TLV_ENABLE_BER=1 TC_ENABLE_X509=1 TC_ENABLE_PIV_OIDS=1 TC_ENABLE_CMS=1
    TC_ENABLE_FASCN=1 TC_ENABLE_TWIC_UUID=1 TC_ENABLE_PIV_OBJECTS=1 TC_ENABLE_TWIC=1 TC_ENABLE_PIV_VCI=1)
  tc_add_c_test(test_piv_vci tiny-crypto-c-test-piv-vci tests/piv/vci.c
    tests/support/sm_card.c tests/support/sm_card_session.c
    tests/support/scripted_transport.c)
  tc_sm_fixture_header(test_piv_vci)
  # The PIV card simulator on the SD 33 fixtures written by
  # tests/piv/capture_fixture.py.
  set(tc_card_simulator_sources tests/support/card_simulator.c tests/support/card_fixture.c
    tests/support/sm_card_session.c)
  tc_add_c_test(test_piv_card_simulator tiny-crypto-c-test-piv-vci tests/piv/card_simulator.c
    ${tc_card_simulator_sources})
  target_compile_definitions(test_piv_card_simulator PRIVATE
    TC_CARD_FIXTURE_DIR="${PROJECT_SOURCE_DIR}/tests/vectors/piv/sm_captures/fixtures")
  # The catalog and inventory over the simulator, plain and secured.
  tc_add_test_library(tiny-crypto-c-test-piv-catalog ${tc_piv_sm_link_sources}
    src/piv_discovery.c src/piv_discovery_get.c src/piv_vci.c src/piv_catalog.c src/twic_catalog.c
    src/piv_inventory.c src/twic_discovery.c)
  target_compile_definitions(tiny-crypto-c-test-piv-catalog PUBLIC
    TC_ENABLE_PIV_SM=1 TC_AES_ENABLE_DYNAMIC=1 TC_ENABLE_EC=1 TC_ENABLE_SSKDF=1
    TC_ENABLE_SHA384=1 TC_PIV_SM_ENABLE_CS2=1 TC_PIV_SM_ENABLE_CS7=1
    TC_EC_ENABLE_P256=1 TC_EC_ENABLE_P384=1
    TC_ENABLE_TLV=1 TC_ENABLE_DER=1 TC_ENABLE_PIV_CVC=1
    TC_ENABLE_APDU=1 TC_ENABLE_PIV_COMMAND=1 TC_ENABLE_TWIC=1 TC_ENABLE_PIV_SM_APDU=1
    TC_TLV_ENABLE_BER=1 TC_ENABLE_X509=1 TC_ENABLE_PIV_OIDS=1 TC_ENABLE_CMS=1
    TC_ENABLE_FASCN=1 TC_ENABLE_TWIC_UUID=1 TC_ENABLE_PIV_OBJECTS=1 TC_ENABLE_TWIC=1 TC_ENABLE_PIV_VCI=1
    TC_ENABLE_PIV_CATALOG=1)
  tc_add_c_test(test_piv_inventory tiny-crypto-c-test-piv-catalog tests/piv/inventory.c
    ${tc_card_simulator_sources} tests/support/scripted_transport.c)
  target_compile_definitions(test_piv_inventory PRIVATE
    TC_CARD_FIXTURE_DIR="${PROJECT_SOURCE_DIR}/tests/vectors/piv/sm_captures/fixtures")
  if(Python3_Interpreter_FOUND)
    add_test(NAME test_piv_capture_fixtures COMMAND ${Python3_EXECUTABLE}
      ${PROJECT_SOURCE_DIR}/tests/piv/capture_fixture.py --check)
  endif()
  foreach(small 0 1)
    tc_add_test_library(tiny-crypto-c-test-ec-${small} src/common.c src/ec.c ${tc_rsa_sources} src/tlv.c src/tlv_walk.c src/der.c src/x509_key.c src/pki_key.c src/pki_tree.c src/hash_info.c)
    target_compile_definitions(tiny-crypto-c-test-ec-${small} PUBLIC
      TC_ENABLE_EC=1 TC_EC_ENABLE_P192=1 TC_EC_ENABLE_P521=1 TC_EC_SMALL=${small}
      TC_ENABLE_AES=0 TC_ENABLE_SHA256=0
      TC_ENABLE_RSA=1 TC_RSA_ENABLE_1024=1 TC_RSA_SMALL=${small}
      TC_ENABLE_TLV=1 TC_ENABLE_DER=1 TC_ENABLE_X509=1)
    tc_add_c_test(test_ec_${small} tiny-crypto-c-test-ec-${small} tests/ec/test.c)
    tc_add_c_test_executable(test_ecdsa_reader_${small} tiny-crypto-c-test-ec-${small} tests/ec/signature_reader.c)
    tc_add_c_test_executable(test_nist_dss_ec_reader_${small} tiny-crypto-c-test-ec-${small} tests/ec/nist_dss_reader.c)
    tc_add_c_test(test_arithmetic_${small} tiny-crypto-c-test-ec-${small} tests/ec/arithmetic.c)
    # Sign-then-verify with a fault seam, with the check enabled and disabled.
    foreach(check 0 1)
      tc_add_test_library(tiny-crypto-c-test-ec-fault-${small}-${check} src/common.c src/ec.c)
      target_compile_definitions(tiny-crypto-c-test-ec-fault-${small}-${check} PUBLIC
        TC_ENABLE_EC=1 TC_EC_SMALL=${small} TC_ENABLE_AES=0 TC_ENABLE_SHA256=0
        TC_TEST_ECDSA_FAULT=1 TC_ECDSA_SIGN_VERIFY=${check})
      tc_add_c_test(test_ecdsa_sign_verify_${small}_${check}
        tiny-crypto-c-test-ec-fault-${small}-${check} tests/ec/sign_verify.c)
    endforeach()
  endforeach()
  foreach(small 0 1)
    tc_add_test_library(tiny-crypto-c-test-rsa-${small} src/common.c ${tc_rsa_sources})
    target_compile_definitions(tiny-crypto-c-test-rsa-${small} PUBLIC
      TC_ENABLE_RSA=1 TC_RSA_ENABLE_1024=1 TC_RSA_SMALL=${small} TC_ENABLE_AES=0 TC_ENABLE_SHA256=0)
    tc_add_c_test(test_rsa_public_${small} tiny-crypto-c-test-rsa-${small} tests/rsa/public.c)
    tc_add_c_test(test_rsa_validation_${small} tiny-crypto-c-test-rsa-${small} tests/rsa/validation.c)
    tc_add_c_test(test_rsa_inverse_${small} tiny-crypto-c-test-rsa-${small} tests/rsa/inverse.c)
    tc_add_c_test(test_rsa_prime_${small} tiny-crypto-c-test-rsa-${small} tests/rsa/prime.c)
    tc_add_c_test(test_hash_dispatch_disabled_${small} tiny-crypto-c-test-rsa-${small} tests/hash/dispatch.c)
  endforeach()
  tc_add_c_test(test_rsa_oaep_disabled tiny-crypto-c-test-rsa-0 tests/rsa/oaep_arguments.c)
  # The opt-in arithmetic modes rerun the EC and RSA suites and feed the
  # Wycheproof runners. Wide limbs need unsigned __int128.
  include(CheckCSourceCompiles)
  check_c_source_compiles("__extension__ typedef unsigned __int128 wide;
    int main(void) { wide w = 1; return (int)(w >> 64); }" TC_HAVE_INT128)
  set(tc_mp_modes integrated window shamir)
  set(tc_mp_mode_integrated TC_MP_MONTGOMERY_MODE=TC_MP_MONTGOMERY_MODE_INTEGRATED)
  set(tc_mp_mode_window TC_RSA_POWER_MODE=TC_RSA_POWER_MODE_WINDOW)
  set(tc_mp_mode_shamir TC_EC_VERIFY_MODE=TC_EC_VERIFY_MODE_SHAMIR)
  if(TC_HAVE_INT128)
    list(APPEND tc_mp_modes wide)
    set(tc_mp_mode_wide TC_EC_WORD_MODE=TC_EC_WORD_MODE_WIDE TC_RSA_WORD_MODE=TC_RSA_WORD_MODE_WIDE)
  endif()
  set(tc_ec_readers --ec-reader $<TARGET_FILE:test_ec_0> --ec-reader $<TARGET_FILE:test_ec_1>)
  set(tc_rsa_signature_readers
    --rsa-signature-reader $<TARGET_FILE:test_rsa_signature_reader>
    --rsa-signature-reader $<TARGET_FILE:test_rsa_signature_reader_small>)
  set(tc_ecdsa_readers
    --ecdsa-reader $<TARGET_FILE:test_ecdsa_reader_0> --ecdsa-reader $<TARGET_FILE:test_ecdsa_reader_1>)
  foreach(mode IN LISTS tc_mp_modes)
    tc_add_test_library(tiny-crypto-c-test-mp-${mode} src/common.c src/ec.c ${tc_rsa_sources} src/tlv.c src/tlv_walk.c src/der.c src/x509_key.c src/pki_key.c src/pki_tree.c src/hash_info.c)
    target_compile_definitions(tiny-crypto-c-test-mp-${mode} PUBLIC
      TC_ENABLE_EC=1 TC_EC_ENABLE_P192=1 TC_ENABLE_AES=0 TC_ENABLE_SHA256=0
      TC_ENABLE_RSA=1 TC_RSA_ENABLE_1024=1
      TC_ENABLE_TLV=1 TC_ENABLE_DER=1 TC_ENABLE_X509=1 ${tc_mp_mode_${mode}})
    tc_add_c_test(test_ec_${mode} tiny-crypto-c-test-mp-${mode} tests/ec/test.c)
    tc_add_c_test(test_arithmetic_${mode} tiny-crypto-c-test-mp-${mode} tests/ec/arithmetic.c)
    tc_add_c_test_executable(test_ecdsa_reader_${mode} tiny-crypto-c-test-mp-${mode} tests/ec/signature_reader.c)
    tc_add_c_test(test_rsa_public_${mode} tiny-crypto-c-test-mp-${mode} tests/rsa/public.c)
    tc_add_c_test(test_rsa_validation_${mode} tiny-crypto-c-test-mp-${mode} tests/rsa/validation.c)
    tc_add_c_test(test_rsa_inverse_${mode} tiny-crypto-c-test-mp-${mode} tests/rsa/inverse.c)
    tc_add_c_test(test_rsa_prime_${mode} tiny-crypto-c-test-mp-${mode} tests/rsa/prime.c)
    tc_add_rsa_work_test(test_rsa_work_${mode} ${tc_mp_mode_${mode}})
    tc_add_c_test_executable(test_rsa_signature_reader_${mode} tiny-crypto-c-test tests/rsa/signature_reader.c ${tc_rsa_sources})
    target_compile_definitions(test_rsa_signature_reader_${mode} PRIVATE
      TC_ENABLE_RSA=1 TC_RSA_ENABLE_1024=1 ${tc_mp_mode_${mode}})
    list(APPEND tc_ec_readers --ec-reader $<TARGET_FILE:test_ec_${mode}>)
    list(APPEND tc_ecdsa_readers --ecdsa-reader $<TARGET_FILE:test_ecdsa_reader_${mode}>)
    list(APPEND tc_rsa_signature_readers
      --rsa-signature-reader $<TARGET_FILE:test_rsa_signature_reader_${mode}>)
  endforeach()
  foreach(small 0 1)
    tc_add_c_test_executable(test_rsa_oaep_reader_${small} tiny-crypto-c-test tests/rsa/oaep_reader.c ${tc_rsa_sources})
    target_compile_definitions(test_rsa_oaep_reader_${small} PRIVATE TC_ENABLE_RSA=1 TC_RSA_ENABLE_1024=1 TC_RSA_SMALL=${small})
    tc_register_munit(test_rsa_oaep_encrypt_${small} test_rsa_oaep_reader_${small})
  endforeach()
  foreach(curve 256 384)
    tc_add_test_library(tiny-crypto-c-test-ec-p${curve} src/common.c src/ec.c)
    target_compile_definitions(tiny-crypto-c-test-ec-p${curve} PUBLIC
      TC_ENABLE_EC=1 TC_ENABLE_AES=0 TC_ENABLE_SHA256=0
      TC_EC_ENABLE_P256=$<STREQUAL:${curve},256> TC_EC_ENABLE_P384=$<STREQUAL:${curve},384>)
    tc_add_c_test(test_ec_p${curve} tiny-crypto-c-test-ec-p${curve} tests/ec/test.c)
  endforeach()
  tc_add_c_test(test_ffi_hkdf tiny-crypto-c-test tests/ffi/hkdf.c ffi/hkdf.c src/sskdf.c)
  target_compile_definitions(test_ffi_hkdf PRIVATE TC_FFI_BUILD TC_ENABLE_SSKDF=1)
  target_include_directories(test_ffi_hkdf PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/ffi)
  tc_add_c_test(test_ffi_x509_store tiny-crypto-c-test tests/ffi/x509_store.c
    ffi/x509_store.c src/x509_store.c src/snapshot.c)
  target_compile_definitions(test_ffi_x509_store PRIVATE TC_FFI_BUILD TC_ENABLE_X509_STORE_SNAPSHOT=1)
  target_include_directories(test_ffi_x509_store PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/ffi)
  tc_add_c_test(test_ffi_ec tiny-crypto-c-test-ec-p256 tests/ffi/ec.c ffi/ec.c)
  target_include_directories(test_ffi_ec PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/ffi)
  target_compile_definitions(test_ffi_ec PRIVATE TC_FFI_BUILD)
  tc_add_test_library(tiny-crypto-c-test-ec-extended src/common.c src/ec.c)
  target_compile_definitions(tiny-crypto-c-test-ec-extended PUBLIC
    TC_ENABLE_EC=1 TC_ENABLE_AES=0 TC_ENABLE_SHA256=0
    TC_EC_ENABLE_P192=0 TC_EC_ENABLE_P256=1 TC_EC_ENABLE_P384=1
    TC_EC_ENABLE_P521=1 TC_EC_ENABLE_BRAINPOOL_P256=1
    TC_EC_ENABLE_BRAINPOOL_P384=1 TC_EC_ENABLE_BRAINPOOL_P512=1)
  tc_add_c_test(test_ec_extended tiny-crypto-c-test-ec-extended tests/ec/test.c
    src/tlv.c src/tlv_walk.c src/der.c src/x509_key.c src/pki_key.c src/pki_tree.c src/hash_info.c)
  target_compile_definitions(test_ec_extended PRIVATE TC_ENABLE_TLV=1 TC_ENABLE_DER=1
    TC_ENABLE_X509_PUBLIC_KEY=1 TC_X509_PUBLIC_KEY_TYPES=TC_X509_KEY_TYPE_EC)
  tc_add_c_test_executable(test_ecdsa_reader_extended tiny-crypto-c-test-ec-extended
    tests/ec/signature_reader.c src/der.c src/tlv.c src/tlv_walk.c)
  target_compile_definitions(test_ecdsa_reader_extended PRIVATE TC_ENABLE_DER=1 TC_ENABLE_TLV=1)
  tc_add_test_library(tiny-crypto-c-test-ec-points src/common.c src/ec.c)
  target_compile_definitions(tiny-crypto-c-test-ec-points PUBLIC
    TC_ENABLE_EC=1 TC_EC_ENABLE_POINT_OPS=1 TC_EC_ENABLE_KEYGEN=0 TC_EC_ENABLE_USE=0
    TC_ENABLE_AES=0 TC_ENABLE_SHA256=0 TC_EC_ENABLE_P256=0 TC_EC_ENABLE_P384=0
    TC_EC_ENABLE_BRAINPOOL_P256=1)
  tc_add_c_test(test_ec_points tiny-crypto-c-test-ec-points tests/ec/points.c)
  if(tc_build_cpp_tests)
    tc_add_linked_test(test_cpp_ec_points tiny-crypto-c-test-ec-points
      tests/cpp/ec_points.cpp tests/cpp/main.cpp)
    target_include_directories(test_cpp_ec_points PRIVATE tests/support)
  endif()
  tc_add_test_library(tiny-crypto-c-test-ec-rfc6979
    src/common.c src/hash_core.c src/hash.c src/sha512.c src/ec.c)
  target_compile_definitions(tiny-crypto-c-test-ec-rfc6979 PUBLIC
    TC_ENABLE_EC=1 TC_EC_ENABLE_P192=1 TC_EC_ENABLE_P256=1 TC_EC_ENABLE_P384=1 TC_EC_ENABLE_P521=1
    TC_ENABLE_SHA1=1 TC_ENABLE_SHA224=1 TC_ENABLE_SHA256=1 TC_ENABLE_SHA384=1 TC_ENABLE_SHA512=1)
  tc_add_c_test(test_ec_rfc6979 tiny-crypto-c-test-ec-rfc6979 tests/ec/rfc6979.c)
  tc_add_linked_test(test_signed_image_example tiny-crypto-c-test-ec-rfc6979 examples/signed_image.c)
  if(Python3_Interpreter_FOUND)
    add_test(NAME test_ec_rfc6979_corpus
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/ec/rfc6979_corpus.py
        --rfc6979 ${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/ec/rfc6979/rfc6979.txt
        --reader $<TARGET_FILE:test_ec_rfc6979>)
  endif()
  tc_add_test_library(tiny-crypto-c-test-sskdf src/common.c ${tc_hash_sources} src/sskdf.c)
  option(TINY_CRYPTO_TEST_EC_ORACLE "Compare EC with Python cryptography" OFF)
  set(TINY_CRYPTO_TEST_WYCHEPROOF_DIR
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/wycheproof"
    CACHE PATH "Pinned C2SP Wycheproof vectors (contains testvectors_v1)")
  set(tc_wycheproof_vectors "${TINY_CRYPTO_TEST_WYCHEPROOF_DIR}/testvectors_v1")
  if(Python3_Interpreter_FOUND)
    add_test(NAME test_wycheproof_runner
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/wycheproof_test.py)
  endif()
  if(TINY_CRYPTO_TEST_WYCHEPROOF_DIR)
    if(NOT Python3_Interpreter_FOUND)
      message(FATAL_ERROR "Wycheproof tests require Python 3")
    endif()
    add_test(NAME test_wycheproof_ec
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/wycheproof.py
        --vectors ${TINY_CRYPTO_TEST_WYCHEPROOF_DIR}
        ${tc_ec_readers})
    add_test(NAME test_wycheproof_ec_extended
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/wycheproof.py
        --vectors ${TINY_CRYPTO_TEST_WYCHEPROOF_DIR}
        --ec-extended-reader $<TARGET_FILE:test_ec_extended>)
    add_test(NAME test_wycheproof_rsa_signatures
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/wycheproof.py
        --vectors ${TINY_CRYPTO_TEST_WYCHEPROOF_DIR}
        ${tc_rsa_signature_readers})
    add_test(NAME test_wycheproof_rsa_generation
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/wycheproof.py
        --vectors ${TINY_CRYPTO_TEST_WYCHEPROOF_DIR}
        --rsa-generation-reader $<TARGET_FILE:test_rsa_generation_reader>)
    add_test(NAME test_wycheproof_rsa_pss_spki
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/wycheproof.py
        --vectors ${TINY_CRYPTO_TEST_WYCHEPROOF_DIR}
        --rsa-pss-spki-reader $<TARGET_FILE:test_piv_object_reader>)
    set(tc_primality_readers
      --primality-reader $<TARGET_FILE:test_rsa_prime_0>
      --primality-reader $<TARGET_FILE:test_rsa_prime_integrated>
      --primality-reader $<TARGET_FILE:test_rsa_prime_window>)
    if(TARGET test_rsa_prime_wide)
      list(APPEND tc_primality_readers --primality-reader $<TARGET_FILE:test_rsa_prime_wide>)
    endif()
    add_test(NAME test_wycheproof_primality
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/wycheproof.py
        --vectors ${TINY_CRYPTO_TEST_WYCHEPROOF_DIR}
        ${tc_primality_readers})
    # Interleave the expensive byte-limb cases so a worker can finish a
    # bounded group without dropping the largest moduli.
    function(tc_wycheproof_parts name parts timeout)
      math(EXPR last "${parts} - 1")
      foreach(i RANGE ${last})
        add_test(NAME ${name}_${i}
          COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/wycheproof.py
            --vectors ${TINY_CRYPTO_TEST_WYCHEPROOF_DIR} --shard ${i} ${parts} ${ARGN})
        set_tests_properties(${name}_${i} PROPERTIES LABELS extended TIMEOUT ${timeout} COST 20)
      endforeach()
    endfunction()
    tc_wycheproof_parts(test_wycheproof_primality_small 16 2400
      --primality-reader $<TARGET_FILE:test_rsa_prime_1>)
    # Case 261 is a single 2,878-bit prime. Start its batch before shorter replays.
    set_tests_properties(test_wycheproof_primality_small_4 PROPERTIES COST 200)
    if(TINY_CRYPTO_SANITIZE STREQUAL "memory")
      set_tests_properties(test_wycheproof_primality_small_4 PROPERTIES TIMEOUT 5400)
    endif()
    foreach(small 0 1)
      foreach(shard "1024;2048" "3072" "4096")
        string(REPLACE ";" "_" shard_name "${shard}")
        set(name test_wycheproof_rsa_oaep_${small}_${shard_name})
        set(shard_arguments --rsa-oaep-reader $<TARGET_FILE:test_rsa_oaep_reader_${small}>)
        foreach(bits IN LISTS shard)
          list(APPEND shard_arguments --rsa-oaep-key-size ${bits})
        endforeach()
        if(small AND shard_name STREQUAL "4096")
          tc_wycheproof_parts(${name} 32 1200 ${shard_arguments})
        elseif(small AND shard_name STREQUAL "3072")
          tc_wycheproof_parts(${name} 24 1200 ${shard_arguments})
        elseif(small)
          tc_wycheproof_parts(${name} 8 1200 ${shard_arguments})
        else()
          add_test(NAME ${name}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/wycheproof.py
              --vectors ${TINY_CRYPTO_TEST_WYCHEPROOF_DIR} ${shard_arguments})
          set_tests_properties(${name} PROPERTIES LABELS extended)
        endif()
      endforeach()
    endforeach()
    add_test(NAME test_wycheproof_ecdsa
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/wycheproof.py
        --vectors ${TINY_CRYPTO_TEST_WYCHEPROOF_DIR}
        ${tc_ecdsa_readers})
    add_test(NAME test_wycheproof_ecdsa_extended
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/wycheproof.py
        --vectors ${TINY_CRYPTO_TEST_WYCHEPROOF_DIR}
        --ecdsa-extended-reader $<TARGET_FILE:test_ecdsa_reader_extended>)
  endif()
  set(TINY_CRYPTO_TEST_EC_CAVP_DIR
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/nist_ecccdh"
    CACHE PATH "NIST ECCCDH component test vectors")
  set(TINY_CRYPTO_TEST_ECDSA_DSS_DIR
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/nist_dss/186-4ecdsa"
    CACHE PATH "Pinned NIST FIPS 186-4 ECDSA test vectors")
  set(TINY_CRYPTO_TEST_RSA_DSS_DIR
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/nist_dss/186-3rsa"
    CACHE PATH "Pinned NIST FIPS 186-3 RSA test vectors")
  if(TINY_CRYPTO_TEST_ECDSA_DSS_DIR OR TINY_CRYPTO_TEST_RSA_DSS_DIR)
    if(NOT Python3_Interpreter_FOUND)
      message(FATAL_ERROR "NIST DSS tests require Python 3")
    endif()
    if(TINY_CRYPTO_TEST_ECDSA_DSS_DIR)
      foreach(small 0 1)
        add_test(NAME test_nist_dss_ec_${small}
          COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/nist_dss.py
            --ecdsa-dir ${TINY_CRYPTO_TEST_ECDSA_DSS_DIR}
            --ecdsa-reader $<TARGET_FILE:test_nist_dss_ec_reader_${small}>)
        add_test(NAME test_nist_dss_ecdsa_signatures_${small}
          COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/nist_dss.py
            --ecdsa-dir ${TINY_CRYPTO_TEST_ECDSA_DSS_DIR}
            --ecdsa-signature-reader $<TARGET_FILE:test_ecdsa_reader_${small}>)
      endforeach()
    endif()
    if(TINY_CRYPTO_TEST_RSA_DSS_DIR)
      add_test(NAME test_nist_dss_rsa_generation
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/nist_dss.py
          --rsa-dir ${TINY_CRYPTO_TEST_RSA_DSS_DIR}
          --rsa-generation-reader $<TARGET_FILE:test_rsa_generation_reader>)
      add_test(NAME test_nist_dss_rsa_signatures
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/nist_dss.py
          --rsa-dir ${TINY_CRYPTO_TEST_RSA_DSS_DIR}
          --rsa-signature-reader $<TARGET_FILE:test_rsa_signature_reader>)
      set(tc_keygen_command ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/nist_dss.py
        --rsa-dir ${TINY_CRYPTO_TEST_RSA_DSS_DIR}
        --rsa-keygen-reader $<TARGET_FILE:test_rsa_keygen_reader>)
      if(TINY_CRYPTO_TEST_FULL)
        add_test(NAME test_nist_dss_rsa_candidates
          COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/nist_dss.py
            --rsa-dir ${TINY_CRYPTO_TEST_RSA_DSS_DIR}
            --rsa-candidate-reader $<TARGET_FILE:test_rsa_prime_0>)
        set_tests_properties(test_nist_dss_rsa_candidates PROPERTIES LABELS extended)
        set(tc_keygen_shards 128)
        math(EXPR tc_keygen_last "${tc_keygen_shards} - 1")
        foreach(shard RANGE ${tc_keygen_last})
          set(test_name test_nist_dss_rsa_keygen_validation_${shard})
          add_test(NAME ${test_name} COMMAND ${tc_keygen_command}
            --rsa-keygen-shard ${shard} ${tc_keygen_shards})
          set_tests_properties(${test_name} PROPERTIES LABELS extended COST 25)
        endforeach()
      else()
        add_test(NAME test_nist_dss_rsa_keygen_validation COMMAND ${tc_keygen_command})
      endif()
    endif()
  endif()
  if(TINY_CRYPTO_TEST_EC_CAVP_DIR)
    if(NOT Python3_Interpreter_FOUND)
      message(FATAL_ERROR "ECCCDH corpus tests require Python 3")
    endif()
    add_test(NAME test_ec_cavp
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/ec/oracle.py
        --reader $<TARGET_FILE:test_ec_0> --reader $<TARGET_FILE:test_ec_1>
        --cavp-dir ${TINY_CRYPTO_TEST_EC_CAVP_DIR})
  endif()
  if(TINY_CRYPTO_TEST_EC_ORACLE)
    if(NOT Python3_Interpreter_FOUND)
      message(FATAL_ERROR "EC oracle tests require Python 3 and cryptography")
    endif()
    add_test(NAME test_ec_oracle
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/ec/oracle.py
        --reader $<TARGET_FILE:test_ec_0> --reader $<TARGET_FILE:test_ec_1>)
  endif()
  target_compile_definitions(tiny-crypto-c-test-sskdf PUBLIC
    TC_ENABLE_AES=0 TC_ENABLE_SSKDF=1 TC_ENABLE_SHA1=1 TC_ENABLE_SHA224=1
    TC_ENABLE_SHA256=1 TC_ENABLE_SHA384=1 TC_ENABLE_SHA512=1)
  tc_add_c_test(test_sskdf tiny-crypto-c-test-sskdf tests/kdf/sskdf_test.c)
  # SP 800-90A DRBGs with every mechanism, hash and AES key size available.
  tc_add_test_library(tiny-crypto-c-test-drbg
    src/common.c ${tc_aes_sources} ${tc_hash_sources} ${tc_drbg_sources})
  target_compile_definitions(tiny-crypto-c-test-drbg PUBLIC
    TC_ENABLE_DRBG=1 TC_DRBG_ENABLE_HASH=1 TC_DRBG_ENABLE_HMAC=1 TC_DRBG_ENABLE_CTR=1
    TC_ENABLE_AES=1 TC_AES_ENABLE_DYNAMIC=1 TC_ENABLE_DES=0 TC_ENABLE_HMAC=1
    TC_ENABLE_SHA1=1 TC_ENABLE_SHA224=1 TC_ENABLE_SHA256=1 TC_ENABLE_SHA384=1
    TC_ENABLE_SHA512=1)
  tc_add_c_test(test_internal tiny-crypto-c-test tests/support/internal_test.c)
  tc_add_c_test(test_drbg tiny-crypto-c-test-drbg tests/drbg/test.c)
  tc_add_c_test(test_drbg_cavp tiny-crypto-c-test-drbg tests/drbg/cavp.c)
  tc_add_c_test(test_drbg_example tiny-crypto-c-test-drbg
    tests/drbg/example_test.c examples/drbg.c)
  target_include_directories(test_drbg_example PRIVATE examples)
  # The PlatformIO examples also build and run on the host through main().
  if(tc_build_cpp_tests)
    foreach(example aes_ctr sha256 des_ctr kbkdf)
      tc_add_linked_test(test_example_${example} tiny-crypto-c-test examples/${example}.cpp)
      target_include_directories(test_example_${example} PRIVATE examples)
    endforeach()
    # Run setup in a fresh process so no earlier AES operation can prepare the tables.
    foreach(profile runtime-sbox runtime-words)
      string(REPLACE "-" "_" suffix "${profile}")
      tc_add_linked_test(test_example_aes_ctr_${suffix} tiny-crypto-c-test-aes-${profile}
        examples/aes_ctr.cpp)
      tc_add_linked_test(test_example_aes_ctr_sketch_${suffix} tiny-crypto-c-test-aes-${profile}
        tests/cpp/aes_ctr_sketch.cpp tests/cpp/main.cpp)
      target_include_directories(test_example_aes_ctr_sketch_${suffix} PRIVATE examples tests/support)
    endforeach()
  endif()
  target_compile_definitions(test_drbg_cavp PRIVATE
    DRBG_CAVP_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/drbg/cavp")
  set(TINY_CRYPTO_TEST_SM_CAPTURE_DIR "" CACHE PATH "PIV secure messaging capture directory")
  if(Python3_Interpreter_FOUND)
    add_test(NAME test_sm_capture_adapter
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/piv/sm_corpus_test.py)
    # The vendored SD 33 captures replay wire exchanges through the library
    # link. TINY_CRYPTO_TEST_SM_CAPTURE_DIR adds an external capture set.
    set(tc_sm_corpus_dirs ${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/piv/sm_captures)
    if(TINY_CRYPTO_TEST_SM_CAPTURE_DIR)
      list(APPEND tc_sm_corpus_dirs ${TINY_CRYPTO_TEST_SM_CAPTURE_DIR})
    endif()
    set(tc_sm_corpus_suffix "")
    foreach(corpus IN LISTS tc_sm_corpus_dirs)
      add_test(NAME test_sm_primitives_corpus${tc_sm_corpus_suffix}
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/piv/sm_corpus.py
          --reader $<TARGET_FILE:test_sskdf> --corpus ${corpus}
          --ec-reader $<TARGET_FILE:test_ec_0> --ec-reader $<TARGET_FILE:test_ec_1>
          --sm-reader $<TARGET_FILE:test_piv_sm_apdu_replay>)
      set(tc_sm_corpus_suffix "_external")
    endforeach()
  elseif(TINY_CRYPTO_TEST_SM_CAPTURE_DIR)
    message(FATAL_ERROR "PIV capture tests require Python 3")
  endif()
  tc_add_test_library(tiny-crypto-c-test-aes-dynamic src/common.c ${tc_aes_sources})
  target_compile_definitions(tiny-crypto-c-test-aes-dynamic PUBLIC
    TC_AES_ENABLE_DYNAMIC=1 TC_AES_ENABLE_CTR=0 TC_AES_ENABLE_KW=1
    TC_AES_DYNAMIC_CMAC_VERIFY_WIDTHS=8 TC_ENABLE_SHA256=0)
  tc_add_c_test(test_aes_dynamic tiny-crypto-c-test-aes-dynamic tests/aes/dynamic_test.c
    tests/aes/kw_test.c)
  tc_add_c_test(test_idf_bootloader_hash tiny-crypto-c-test
    tests/esp_idf/bootloader_hash.c ports/esp-idf/bootloader_hash.c)
  # The vendored ESP-IDF source tests sdkconfig macros it may leave undefined.
  if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    set_source_files_properties(
      ports/esp-idf/vendor/bootloader_support/src/secure_boot_v2/secure_boot_signatures_app.c
      PROPERTIES COMPILE_OPTIONS -Wno-undef)
  endif()
  foreach(scheme rsa ecdsa)
    foreach(mode efuse single)
      set(policy_target test_idf_signature_policy_${scheme}_${mode})
      tc_add_c_test(${policy_target} tiny-crypto-c-test
        tests/esp_idf/policy.c ports/esp-idf/bootloader_hash.c
        ports/esp-idf/vendor/bootloader_support/src/secure_boot_v2/secure_boot_signatures_app.c)
      target_include_directories(${policy_target} PRIVATE tests/esp_idf/policy_include
        tests/esp_idf/include ports/esp-idf/vendor/bootloader_support/private_include
        ports/esp-idf/vendor/bootloader_support/src/secure_boot_v2)
      set_property(TARGET ${policy_target} PROPERTY C_STANDARD 11)
      if(scheme STREQUAL "ecdsa")
        target_compile_definitions(${policy_target} PRIVATE TC_TEST_IDF_ECDSA=1)
      endif()
      if(mode STREQUAL "single")
        target_compile_definitions(${policy_target} PRIVATE CONFIG_SECURE_SIGNED_ON_UPDATE_NO_SECURE_BOOT=1)
      endif()
    endforeach()
  endforeach()
  target_include_directories(test_idf_bootloader_hash PRIVATE
    tests/esp_idf/include ports/esp-idf/vendor/bootloader_support/private_include)
  tc_add_c_test_executable(test_idf_signed_rsa tiny-crypto-c-test
    tests/esp_idf/signed_image.c ports/esp-idf/signed_update_rsa.c ${tc_rsa_sources})
  tc_add_c_test(test_ffi_rsa tiny-crypto-c-test tests/ffi/rsa.c ffi/rsa.c ffi/rsa_operations.c ffi/rsa_keygen.c ${tc_rsa_sources})
  target_compile_definitions(test_ffi_rsa PRIVATE TC_FFI_BUILD TC_ENABLE_RSA=1)
  target_include_directories(test_ffi_rsa PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/ffi)
  tc_add_c_test_executable(test_rsa_signature_reader tiny-crypto-c-test tests/rsa/signature_reader.c ${tc_rsa_sources})
  target_compile_definitions(test_rsa_signature_reader PRIVATE TC_ENABLE_RSA=1 TC_RSA_ENABLE_1024=1)
  tc_add_c_test_executable(test_rsa_signature_reader_small tiny-crypto-c-test tests/rsa/signature_reader.c ${tc_rsa_sources})
  target_compile_definitions(test_rsa_signature_reader_small PRIVATE TC_ENABLE_RSA=1 TC_RSA_ENABLE_1024=1 TC_RSA_SMALL=1)
  tc_add_c_test_executable(test_rsa_generation_reader tiny-crypto-c-test tests/rsa/generation_reader.c ${tc_rsa_sources})
  target_compile_definitions(test_rsa_generation_reader PRIVATE TC_ENABLE_RSA=1 TC_RSA_ENABLE_1024=1)
  tc_add_c_test_executable(test_rsa_keygen_reader tiny-crypto-c-test tests/rsa/keygen_reader.c ${tc_rsa_sources})
  target_compile_definitions(test_rsa_keygen_reader PRIVATE TC_ENABLE_RSA=1 TC_RSA_ENABLE_1024=1)
  target_compile_definitions(test_idf_signed_rsa PRIVATE TC_ENABLE_RSA=1 TC_RSA_ENABLE_1024=1)
  target_include_directories(test_idf_signed_rsa PRIVATE tests/esp_idf/include
    ports/esp-idf/vendor/bootloader_support/src/secure_boot_v2)
  tc_add_test_library(tiny-crypto-c-test-idf-ec src/common.c ${tc_hash_sources} src/ec.c)
  target_compile_definitions(tiny-crypto-c-test-idf-ec PUBLIC
    TC_ENABLE_EC=1 TC_EC_ENABLE_P192=1 TC_ENABLE_SHA256=1 TC_ENABLE_AES=0)
  tc_add_c_test_executable(test_idf_ecdsa_image tiny-crypto-c-test-idf-ec
    tests/esp_idf/signed_image.c ports/esp-idf/signed_update_ecdsa.c)
  target_compile_definitions(test_idf_ecdsa_image PRIVATE TC_TEST_IDF_ECDSA=1 ESP_SECURE_BOOT_DIGEST_LEN=32)
  target_include_directories(test_idf_ecdsa_image PRIVATE tests/esp_idf/include
    ports/esp-idf/vendor/bootloader_support/src/secure_boot_v2)
  set(TINY_CRYPTO_TEST_ESP_SIGNED_IMAGE "" CACHE FILEPATH "Espressif RSA-3072 signed application fixture")
  foreach(scheme rsa ecdsa)
    set(policy_target test_idf_image_policy_${scheme})
    tc_add_c_test_executable(${policy_target} tiny-crypto-c-test
      tests/esp_idf/policy.c ports/esp-idf/bootloader_hash.c
      ports/esp-idf/signed_update_${scheme}.c
      ports/esp-idf/vendor/bootloader_support/src/secure_boot_v2/secure_boot_signatures_app.c)
    target_compile_definitions(${policy_target} PRIVATE TC_TEST_IDF_REAL_CRYPTO=1)
    if(scheme STREQUAL "ecdsa")
      target_sources(${policy_target} PRIVATE src/ec.c)
      target_compile_definitions(${policy_target} PRIVATE TC_TEST_IDF_ECDSA=1 TC_ENABLE_EC=1 TC_EC_ENABLE_P192=1)
    else()
      target_sources(${policy_target} PRIVATE ${tc_rsa_sources})
      target_compile_definitions(${policy_target} PRIVATE TC_ENABLE_RSA=1 TC_RSA_ENABLE_1024=1)
    endif()
    target_include_directories(${policy_target} PRIVATE tests/esp_idf/policy_include
      tests/esp_idf/include ports/esp-idf/vendor/bootloader_support/private_include
      ports/esp-idf/vendor/bootloader_support/src/secure_boot_v2)
    set_property(TARGET ${policy_target} PROPERTY C_STANDARD 11)
  endforeach()
  set(TINY_CRYPTO_TEST_ESP_ECDSA192_IMAGE "" CACHE FILEPATH "Espressif P-192 signed application fixture")
  set(TINY_CRYPTO_TEST_ESP_ECDSA256_IMAGE "" CACHE FILEPATH "Espressif P-256 signed application fixture")
  foreach(curve 192 256)
    if(TINY_CRYPTO_TEST_ESP_ECDSA${curve}_IMAGE)
      if(NOT EXISTS "${TINY_CRYPTO_TEST_ESP_ECDSA${curve}_IMAGE}")
        message(FATAL_ERROR "Signed ECDSA application fixture does not exist: ${TINY_CRYPTO_TEST_ESP_ECDSA${curve}_IMAGE}")
      endif()
      tc_register_munit(test_idf_ecdsa${curve}_image test_idf_ecdsa_image
        --image "${TINY_CRYPTO_TEST_ESP_ECDSA${curve}_IMAGE}")
      tc_register_munit(test_idf_ecdsa${curve}_image_policy test_idf_image_policy_ecdsa
        --image "${TINY_CRYPTO_TEST_ESP_ECDSA${curve}_IMAGE}")
    endif()
  endforeach()
  if(TINY_CRYPTO_TEST_ESP_SIGNED_IMAGE)
    if(NOT EXISTS "${TINY_CRYPTO_TEST_ESP_SIGNED_IMAGE}")
      message(FATAL_ERROR "Signed application fixture does not exist: ${TINY_CRYPTO_TEST_ESP_SIGNED_IMAGE}")
    endif()
    tc_register_munit(test_idf_signed_rsa_image test_idf_signed_rsa
      --image "${TINY_CRYPTO_TEST_ESP_SIGNED_IMAGE}")
    tc_register_munit(test_idf_rsa_image_policy test_idf_image_policy_rsa
      --image "${TINY_CRYPTO_TEST_ESP_SIGNED_IMAGE}")
  endif()
  # The mode sources are compiled into the test with the block cipher
  # renamed, so the test's wrappers can fail chosen blocks. The library
  # supplies the real cipher under the same mode configuration.
  tc_add_test_library(tiny-crypto-c-test-aes-modes src/common.c ${tc_aes_sources})
  target_compile_definitions(tiny-crypto-c-test-aes-modes PUBLIC
    TC_ENABLE_DES=0 TC_ENABLE_SHA256=0 TC_AES_ENABLE_DYNAMIC=1 TC_AES_ENABLE_ECB=1
    TC_AES_ENABLE_CBC=1 TC_AES_ENABLE_CTR=1 TC_AES_ENABLE_OFB=1)
  tc_add_c_test(test_aes_mode_failure tiny-crypto-c-test-aes-modes tests/aes/mode_failure.c
    src/aes_modes.c src/block_modes.c)
  target_compile_definitions(test_aes_mode_failure PRIVATE
    tc_aes_cipher_rounds=tc_test_cipher_rounds tc_aes_inverse_rounds=tc_test_inverse_rounds
    tc_aes_cipher=tc_test_cipher)
  tc_add_c_test(test_aes_backend_failure tiny-crypto-c-test-aes-dynamic
    tests/aes/backend_failure.c src/mac_core.c src/aes_mac.c src/aes_cmac.c src/aes_eax.c
    src/aes_siv.c src/aes_ccm.c src/aes_ghash.c src/aes_gcm.c src/aes_kw.c)
  target_compile_definitions(test_aes_backend_failure PRIVATE
    TC_AES_ENABLE_CMAC=1 TC_AES_ENABLE_SIV=1 TC_AES_ENABLE_EAX=1 TC_AES_ENABLE_EAX_PRIME=1
    TC_AES_ENABLE_CCM=1 TC_AES_ENABLE_GCM=1 TC_AES_ENABLE_KW=1
    tc_aes_cipher_rounds=tc_test_cipher_rounds tc_aes_inverse_rounds=tc_test_inverse_rounds
    tc_aes_cipher=tc_test_cipher)
  foreach(bits 128 192 256)
    if(bits EQUAL 128)
      set(aead_library tiny-crypto-c-test)
    else()
      set(aead_library tiny-crypto-c-test-aes${bits})
    endif()
    tc_add_c_test_executable(test_wycheproof_aead_${bits} ${aead_library} tests/aes/wycheproof.c)
    tc_add_c_test_executable(test_wycheproof_keywrap_${bits} ${aead_library} tests/aes/kw_wycheproof.c)
    tc_add_test_executable(test_aes_acvp_ctr_${bits} tests/aes/acvp_ctr_reader.c
      tests/support/munit.c tests/support/cavp.c tests/support/test_util.c)
    target_include_directories(test_aes_acvp_ctr_${bits} PRIVATE tests/support)
    target_link_libraries(test_aes_acvp_ctr_${bits} PRIVATE ${aead_library})
    set_target_properties(test_aes_acvp_ctr_${bits} PROPERTIES C_STANDARD 99 C_STANDARD_REQUIRED ON)
  endforeach()
  if(Python3_Interpreter_FOUND)
    add_test(NAME test_aes_acvp_ctr
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/aes/acvp_ctr.py
        --vectors ${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/aes/acvp_ctr
        --reader 128:$<TARGET_FILE:test_aes_acvp_ctr_128>
        --reader 192:$<TARGET_FILE:test_aes_acvp_ctr_192>
        --reader 256:$<TARGET_FILE:test_aes_acvp_ctr_256>)
  endif()
  tc_add_c_test_executable(test_wycheproof_keywrap_dynamic tiny-crypto-c-test-aes-dynamic
    tests/aes/kw_wycheproof.c)
  if(TINY_CRYPTO_TEST_WYCHEPROOF_DIR)
    add_test(NAME test_wycheproof_aead
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/wycheproof.py
        --vectors ${TINY_CRYPTO_TEST_WYCHEPROOF_DIR}
        --aead-reader 128:$<TARGET_FILE:test_wycheproof_aead_128>
        --aead-reader 192:$<TARGET_FILE:test_wycheproof_aead_192>
        --aead-reader 256:$<TARGET_FILE:test_wycheproof_aead_256>)
    add_test(NAME test_wycheproof_keywrap
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/wycheproof.py
        --vectors ${TINY_CRYPTO_TEST_WYCHEPROOF_DIR}
        --keywrap-reader 128:$<TARGET_FILE:test_wycheproof_keywrap_128>
        --keywrap-reader 192:$<TARGET_FILE:test_wycheproof_keywrap_192>
        --keywrap-reader 256:$<TARGET_FILE:test_wycheproof_keywrap_256>
        --keywrap-dynamic-reader $<TARGET_FILE:test_wycheproof_keywrap_dynamic>)
  endif()

  foreach(profile full core)
    tc_add_test_library(tiny-crypto-c-test-tlv-${profile}
      src/common.c src/tlv.c src/tlv_walk.c src/tlv_write.c src/der.c src/aamva.c
      src/credential_text_internal.c)
    target_compile_definitions(tiny-crypto-c-test-tlv-${profile} PUBLIC
      TC_ENABLE_TLV=1 TC_TLV_ENCODE_PROFILES=3 TC_ENABLE_AAMVA=1 TC_ENABLE_AES=0 TC_ENABLE_SHA256=0)
    if(profile STREQUAL "core")
      target_compile_definitions(tiny-crypto-c-test-tlv-${profile} PUBLIC
        TC_ENABLE_DER=0 TC_TLV_ENABLE_BER=0 TC_TLV_ENABLE_STREAM=0)
    else()
      target_sources(tiny-crypto-c-test-tlv-${profile} PRIVATE src/twic_tpk.c)
      target_compile_definitions(tiny-crypto-c-test-tlv-${profile} PUBLIC
        TC_ENABLE_DER=1 TC_TLV_ENABLE_BER=1 TC_TLV_ENABLE_STREAM=1 TC_ENABLE_TWIC_TPK=1)
    endif()
    tc_add_c_test(test_tlv_${profile} tiny-crypto-c-test-tlv-${profile} tests/tlv/test.c)
    tc_add_c_test(test_tlv_write_${profile} tiny-crypto-c-test-tlv-${profile} tests/tlv/write.c)
  endforeach()
  tc_add_c_test(test_ffi_tlv tiny-crypto-c-test-tlv-full tests/ffi/tlv.c ffi/tlv.c)
  target_compile_definitions(test_ffi_tlv PRIVATE TC_FFI_BUILD)
  target_include_directories(test_ffi_tlv PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/ffi)
  add_executable(test_tlv_corpus_reader tests/tlv/corpus.c)
  target_link_libraries(test_tlv_corpus_reader PRIVATE tiny-crypto-c-test-tlv-full)
  target_include_directories(test_tlv_corpus_reader PRIVATE tests/support)
  tc_warnings(test_tlv_corpus_reader)
  tc_use_test_sanitizers(test_tlv_corpus_reader)
  # Parser corpus tests default to the checked-in capture root. Set the option
  # to another root for an external corpus, or to an empty string to skip them.
  set(tc_default_tlv_corpus "")
  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/x509")
    set(tc_default_tlv_corpus "${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors")
  endif()
  set(TINY_CRYPTO_TEST_TLV_CORPUS "${tc_default_tlv_corpus}" CACHE PATH
    "PIV/X.509 parser corpus root (empty skips the corpus tests)")
  tc_add_test_library(tiny-crypto-c-test-key-import
    src/common.c src/tlv.c src/tlv_walk.c src/der.c src/pki_key.c src/pki_tree.c src/hash_info.c)
  target_compile_definitions(tiny-crypto-c-test-key-import PUBLIC
    TC_ENABLE_AES=0 TC_ENABLE_SHA256=0 TC_ENABLE_X509=0
    TC_ENABLE_TLV=1 TC_ENABLE_DER=1 TC_TLV_ENABLE_BER=0)
  tc_add_c_test(test_rsa_import tiny-crypto-c-test-key-import tests/rsa/import.c)

  # The APDU codec depends on no other module (ISO/IEC 7816-4 5.2 to 5.6).
  tc_add_test_library(tiny-crypto-c-test-apdu
    src/common.c src/apdu_encode.c src/apdu_response.c src/apdu_channel.c)
  target_compile_definitions(tiny-crypto-c-test-apdu PUBLIC
    TC_ENABLE_APDU=1 TC_ENABLE_AES=0 TC_ENABLE_SHA256=0)
  tc_add_c_test(test_apdu_encode tiny-crypto-c-test-apdu tests/apdu/encode.c)
  tc_add_c_test(test_apdu_response tiny-crypto-c-test-apdu tests/apdu/response.c)
  tc_add_c_test(test_apdu_channel tiny-crypto-c-test-apdu tests/apdu/channel.c
    tests/support/scripted_transport.c)

  # PIV card commands need the APDU channel and the TLV readers. The catalog
  # needs nothing more, so the plain inventory builds here too.
  tc_add_test_library(tiny-crypto-c-test-piv-command src/common.c ${tc_piv_command_sources}
    src/piv_catalog.c src/twic_catalog.c src/piv_inventory.c)
  target_compile_definitions(tiny-crypto-c-test-piv-command PUBLIC
    TC_ENABLE_APDU=1 TC_ENABLE_TLV=1 TC_ENABLE_PIV_COMMAND=1 TC_ENABLE_TWIC=1 TC_ENABLE_PIV_CATALOG=1
    TC_ENABLE_AES=0 TC_ENABLE_SHA256=0)
  tc_add_c_test(test_piv_command tiny-crypto-c-test-piv-command tests/piv/command.c
    tests/support/scripted_transport.c)

  tc_add_c_test(test_aamva tiny-crypto-c-test-tlv-full tests/twic/aamva.c)
  tc_add_test_library(tiny-crypto-c-test-credential-text src/credential_text_internal.c)
  target_compile_definitions(tiny-crypto-c-test-credential-text PUBLIC
    TC_ENABLE_TLV=1 TC_ENABLE_PIV_CHUID=1 TC_PIV_ENABLE_TWIC_PRINTED=1)
  tc_add_c_test(test_credential_text tiny-crypto-c-test-credential-text tests/piv/credential_text.c)
  tc_add_test_library(tiny-crypto-c-test-twic-cipher src/common.c ${tc_aes_sources} src/twic_cipher.c)
  target_compile_definitions(tiny-crypto-c-test-twic-cipher PUBLIC
    TC_ENABLE_AES=1 TC_AES_ENABLE_ECB=1 TC_ENABLE_TWIC_OBJECT_CRYPTO=1
    TC_ENABLE_SHA256=0)
  tc_add_c_test(test_twic_cipher tiny-crypto-c-test-twic-cipher tests/twic/cipher.c)

  if(Python3_Interpreter_FOUND)
    add_test(NAME test_twic_apdu_corpus COMMAND ${Python3_EXECUTABLE}
      ${PROJECT_SOURCE_DIR}/tests/twic/apdu_replay.py --check)
  endif()
  if(APPLE)
    tc_add_c_test(test_twic_pcsc tiny-crypto-c-test-twic-cipher
      tests/twic/pcsc.c examples/credential_pcsc.c)
    add_library(test_credential_command_entry OBJECT examples/credential_check.c)
    target_link_libraries(test_credential_command_entry PRIVATE tiny-crypto-c-test-pki-native)
    target_compile_definitions(test_credential_command_entry PRIVATE
      main=example_credential_main setrlimit=example_test_setrlimit
      mlock=example_test_mlock munlock=example_test_munlock)
    tc_warnings(test_credential_command_entry)
    tc_use_test_sanitizers(test_credential_command_entry)
    tc_add_c_test(test_twic_command tiny-crypto-c-test-pki-native
      tests/twic/command.c $<TARGET_OBJECTS:test_credential_command_entry>)
    # The piv_inspect command builds here for its warnings. The installed
    # consumer links and runs it.
    add_library(test_piv_inspect_main OBJECT examples/piv_inspect_main.c)
    target_link_libraries(test_piv_inspect_main PRIVATE tiny-crypto-c-test-pki-native)
    tc_warnings(test_piv_inspect_main)
  endif()
  foreach(profile IN ITEMS runtime runtime_words packed fast)
    tc_add_test_library(tiny-crypto-c-test-twic-cipher-${profile}
      src/common.c ${tc_aes_sources} src/twic_cipher.c)
    string(TOUPPER "${profile}" sbox_profile)
    target_compile_definitions(tiny-crypto-c-test-twic-cipher-${profile} PUBLIC
      TC_ENABLE_AES=1 TC_AES_ENABLE_ECB=1 TC_ENABLE_TWIC_OBJECT_CRYPTO=1 TC_ENABLE_SHA256=0
      TC_AES_SBOX_MODE=TC_AES_SBOX_MODE_${sbox_profile})
    tc_add_c_test(test_twic_cipher_${profile}
      tiny-crypto-c-test-twic-cipher-${profile} tests/twic/cipher.c)
  endforeach()
  set(tc_pki_sources src/common.c src/tlv.c src/tlv_walk.c src/der.c src/x509_crl.c src/x509_crl_extensions.c src/x509_crl_selected.c src/x509_crl_evidence.c src/x509_crl_entries.c src/pki_storage.c src/piv_oid.c src/twic_oid.c src/piv_container_internal.c src/credential_text_internal.c src/piv_cms.c src/piv_cbeff.c src/piv_biometric.c src/piv_certificate.c src/twic_object_rules.c src/piv_card.c src/twic_card_identifiers.c src/piv_printed.c src/twic_printed.c src/key_challenge.c src/lds.c src/piv_security.c src/fascn.c src/twic_uuid.c
    src/piv_cvc.c src/piv_cvc_verify.c src/piv_chuid.c src/credential.c src/twic_chuid.c src/credential_policy.c src/credential_session.c src/credential_security.c src/credential_signer.c src/validation.c src/x509.c src/x509_signature.c src/x509_crypto.c src/x509_time.c src/x509_key.c src/pki_key.c src/pki_tree.c src/hash_info.c src/pki_signature_oid.c src/x509_ext.c src/x509_name.c src/pki_octets.c src/pki_spans.c src/x509_name_constraints.c src/x509_path.c src/x509_path_extensions.c src/x509_path_workspace.c src/x509_search.c src/x509_store.c src/pki_source.c src/x509_store_anchor.c src/snapshot.c src/cms.c src/cms_collections.c src/cms_path.c src/x509_revocation.c src/x509_crl_scope.c src/x509_crl_scope_storage.c src/x509_crl_delta.c src/x509_policy.c src/asn1_string.c src/unicode.c src/eac_cvc.c)
  list(APPEND tc_pki_sources src/source.c src/source_der.c src/x509_crl_source.c src/x509_crl_prepare.c
    src/x509_crl_signature.c)
  tc_add_test_library(tiny-crypto-c-test-pki ${tc_pki_sources})
  target_compile_definitions(tiny-crypto-c-test-pki PUBLIC
    TC_ENABLE_TLV=1 TC_ENABLE_DER=1 TC_TLV_ENABLE_BER=1
    TC_ENABLE_PIV_CVC=1 TC_ENABLE_PIV_CHUID=1 TC_ENABLE_X509=1
    TC_ENABLE_KEY_CHALLENGE=1 TC_ENABLE_FASCN=1 TC_ENABLE_TWIC_UUID=1 TC_ENABLE_PIV_OIDS=1
    TC_ENABLE_X509_PATH=1 TC_ENABLE_X509_REVOCATION=1 TC_ENABLE_CMS=1
    TC_ENABLE_CMS_VALIDATION=1 TC_ENABLE_PIV_OBJECTS=1 TC_ENABLE_TWIC=1 TC_ENABLE_CREDENTIAL=1
    TC_ENABLE_AES=0 TC_ENABLE_SHA256=0 TC_ENABLE_EAC_CVC=1)
  tc_add_null_guard_probe(tiny-crypto-c-test-pki)
  tc_add_c_test(test_cms_external_collections tiny-crypto-c-test-pki
    tests/cms/external.c tests/support/cms_crl_harness.c tests/support/x509_crl_harness.c)
  tc_add_test_executable(test_eac_reader tests/eac/reader.c)
  tc_add_c_test(test_ffi_eac_cvc tiny-crypto-c-test-pki tests/ffi/eac_cvc.c ffi/eac_cvc.c)
  target_compile_definitions(test_ffi_eac_cvc PRIVATE TC_FFI_BUILD)
  target_include_directories(test_ffi_eac_cvc PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/ffi)
  tc_add_c_test(test_eac_cvc tiny-crypto-c-test-pki tests/eac/test.c)
  # Build eac_cvc.c with the POSIX file and process headers visible so a
  # static helper that reuses a POSIX name such as open() fails the build.
  include(CheckIncludeFile)
  check_include_file(fcntl.h TC_TEST_HAVE_FCNTL_H)
  check_include_file(unistd.h TC_TEST_HAVE_UNISTD_H)
  if(NOT MSVC AND TC_TEST_HAVE_FCNTL_H AND TC_TEST_HAVE_UNISTD_H)
    add_library(tiny-crypto-c-test-eac-posix-names OBJECT src/eac_cvc.c)
    target_link_libraries(tiny-crypto-c-test-eac-posix-names PRIVATE tiny-crypto-c-test-pki)
    target_compile_options(tiny-crypto-c-test-eac-posix-names PRIVATE
      "SHELL:-include fcntl.h" "SHELL:-include unistd.h")
    tc_warnings(tiny-crypto-c-test-eac-posix-names)
  endif()
  target_link_libraries(test_eac_reader PRIVATE tiny-crypto-c-test-pki)
  if(Python3_Interpreter_FOUND)
    add_test(NAME test_eac_schema COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/eac/test.py --reader $<TARGET_FILE:test_eac_reader>)
  endif()
  tc_add_c_test(test_piv_cvc tiny-crypto-c-test-pki tests/piv/cvc.c)
  tc_add_c_test(test_piv_chuid tiny-crypto-c-test-pki tests/piv/chuid.c)
  tc_add_c_test(test_piv_oid tiny-crypto-c-test-pki tests/piv/oid.c)
  # Only piv_oid.c owns the federal policy namespace. Link its test variant
  # directly so the archive supplies the remaining objects once.
  tc_add_c_test(test_piv_oid_cite tiny-crypto-c-test-pki tests/piv/oid.c src/piv_oid.c)
  target_compile_definitions(test_piv_oid_cite PRIVATE TC_PIV_CITE_TEST_OIDS=1)
  tc_add_c_test(test_piv_certificate tiny-crypto-c-test-pki tests/piv/certificate.c)
  add_executable(test_piv_certificate_corpus_reader tests/piv/certificate_corpus.c tests/support/munit.c)
  target_include_directories(test_piv_certificate_corpus_reader PRIVATE tests/support)
  target_link_libraries(test_piv_certificate_corpus_reader PRIVATE tiny-crypto-c-test-pki)
  set_target_properties(test_piv_certificate_corpus_reader PROPERTIES C_STANDARD 99 C_STANDARD_REQUIRED ON)
  tc_warnings(test_piv_certificate_corpus_reader)
  tc_use_test_sanitizers(test_piv_certificate_corpus_reader)
  # The GZIP sources from features.json plus the CRC-32 it shares with
  # TC_ENABLE_CRC, built with the public CRC API off.
  tc_add_test_library(tiny-crypto-c-test-gzip src/common.c src/inflate_tree.c
    src/inflate_bits.c src/inflate_tables.c src/inflate.c src/gzip.c src/gzip_api.c src/crc.c)
  target_compile_definitions(tiny-crypto-c-test-gzip PUBLIC
    TC_ENABLE_GZIP=1 TC_ENABLE_CRC=0 TC_ENABLE_AES=0 TC_ENABLE_SHA256=0)
  tc_add_c_test(test_inflate tiny-crypto-c-test-gzip tests/gzip/inflate.c)
  tc_add_c_test(test_gzip_decode tiny-crypto-c-test-gzip tests/gzip/decode.c)
  tc_add_test_library(tiny-crypto-c-test-crc src/common.c src/crc.c)
  target_compile_definitions(tiny-crypto-c-test-crc PUBLIC
    TC_ENABLE_CRC=1 TC_ENABLE_GZIP=0 TC_ENABLE_AES=0 TC_ENABLE_SHA256=0)
  tc_add_c_test(test_crc tiny-crypto-c-test-crc tests/crc/test.c)
  if(tc_build_cpp_tests)
    tc_add_linked_test(test_cpp_gzip tiny-crypto-c-test-gzip tests/cpp/gzip.cpp tests/cpp/main.cpp)
    target_include_directories(test_cpp_gzip PRIVATE tests/support)
  endif()
  add_executable(test_gzip_reader tests/gzip/reader.c tests/support/munit.c)
  target_include_directories(test_gzip_reader PRIVATE tests/support)
  target_link_libraries(test_gzip_reader PRIVATE tiny-crypto-c-test-gzip)
  tc_warnings(test_gzip_reader)
  tc_use_test_sanitizers(test_gzip_reader)
  if(Python3_Interpreter_FOUND)
    add_test(NAME test_gzip_differential COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/gzip/differential.py $<TARGET_FILE:test_gzip_reader>)
  endif()
  # The card object readers need only the TLV readers, the shared AID table
  # and GZIP for compressed certificates.
  tc_add_test_library(tiny-crypto-c-test-piv-objects
    src/common.c src/tlv.c src/tlv_walk.c src/piv_container_internal.c src/piv_aid.c
    src/twic_aid.c src/twic_discovery.c src/piv_discovery.c src/piv_ccc.c src/piv_key_history.c src/piv_bit_group.c
    src/piv_pairing_code.c src/piv_certificate.c src/twic_object_rules.c src/piv_certificate_decode.c
    src/piv_card_objects_internal.c src/credential_text_internal.c)
  target_compile_definitions(tiny-crypto-c-test-piv-objects PUBLIC
    TC_ENABLE_TLV=1 TC_ENABLE_DER=1 TC_TLV_ENABLE_BER=1 TC_ENABLE_X509=1 TC_ENABLE_PIV_OIDS=1
    TC_ENABLE_CMS=1 TC_ENABLE_FASCN=1 TC_ENABLE_TWIC_UUID=1 TC_ENABLE_PIV_OBJECTS=1 TC_ENABLE_TWIC=1
    TC_ENABLE_GZIP=1
    TC_ENABLE_AES=0 TC_ENABLE_SHA256=0)
  target_link_libraries(tiny-crypto-c-test-piv-objects PUBLIC tiny-crypto-c-test-gzip)
  tc_add_c_test(test_ffi_piv_objects tiny-crypto-c-test-piv-objects tests/ffi/piv_objects.c
    ffi/piv_objects.c src/piv_catalog.c src/twic_catalog.c src/piv_oid.c src/twic_oid.c
    src/piv_printed.c src/twic_printed.c src/x509_time.c)
  target_compile_definitions(test_ffi_piv_objects PRIVATE TC_FFI_BUILD TC_PIV_ENABLE_CATALOG_TABLE=1
    TC_PIV_ENABLE_TWIC_LEGACY_CATALOG=1 TC_PIV_ENABLE_TWIC_NEXGEN_CATALOG=1)
  target_include_directories(test_ffi_piv_objects PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/ffi)
  tc_add_c_test(test_piv_card_objects tiny-crypto-c-test-piv-objects tests/piv/card_objects.c)
  target_compile_definitions(test_piv_card_objects PRIVATE
    TC_PIV_VECTOR_DIR="${PROJECT_SOURCE_DIR}/tests/vectors/piv")
  tc_add_c_test(test_piv_cms_identifiers tiny-crypto-c-test-pki tests/piv/cms_identifiers.c)
  tc_add_c_test(test_lds tiny-crypto-c-test-pki tests/cms/lds.c)
  tc_add_c_test(test_piv_security tiny-crypto-c-test-pki tests/piv/security.c)
  tc_add_c_test(test_piv_biometric tiny-crypto-c-test-pki tests/piv/biometric.c)
  tc_add_c_test(test_piv_printed tiny-crypto-c-test-pki tests/piv/printed.c)
  tc_add_c_test(test_fascn tiny-crypto-c-test-pki tests/piv/fascn.c)
  tc_add_c_test(test_twic_uuid tiny-crypto-c-test-pki tests/twic/uuid.c)
  tc_add_c_test(test_piv_card_identifiers tiny-crypto-c-test-pki tests/piv/card.c)
  tc_add_c_test(test_validation_workspace tiny-crypto-c-test-pki
    tests/validation/workspace.c)
  # The workflow applies the key policy of the key proofs.
  add_library(test_credential_workflow_entry OBJECT examples/credential_workflow.c)
  target_link_libraries(test_credential_workflow_entry PRIVATE tiny-crypto-c-test-pki-native)
  # The workflow checks the TWIC canceled card list, which tiny-crypto-c-test-ccl links.
  target_compile_definitions(test_credential_workflow_entry PRIVATE TC_ENABLE_TWIC_CCL=1)
  tc_warnings(test_credential_workflow_entry)
  tc_use_test_sanitizers(test_credential_workflow_entry)
  tc_add_test_library(tiny-crypto-c-test-ccl src/twic_ccl.c src/snapshot.c src/credential_text_internal.c)
  target_compile_definitions(tiny-crypto-c-test-ccl PUBLIC
    TC_ENABLE_TWIC_CCL=1 TC_ENABLE_AES=0 TC_ENABLE_SHA256=0)
  tc_add_c_test(test_ffi_twic_ccl tiny-crypto-c-test-ccl tests/ffi/twic_ccl.c
    ffi/twic_ccl.c ffi/twic_ccl_index.c ffi/twic_ccl_store.c src/common.c)
  target_compile_definitions(test_ffi_twic_ccl PRIVATE TC_FFI_BUILD)
  target_include_directories(test_ffi_twic_ccl PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/ffi)
  tc_add_c_test(test_twic_ccl tiny-crypto-c-test-ccl tests/twic/ccl.c)
  target_compile_definitions(test_twic_ccl PRIVATE
    TC_DEFAULT_TWIC_CCL="${PROJECT_SOURCE_DIR}/tests/vectors/twic/scqtl/captures/revocation-2026-12-08/CCL.CSV")
  target_sources(test_twic_ccl PRIVATE examples/twic_ccl_storage.c examples/twic_ccl_import.c)
  tc_add_test_library(tiny-crypto-c-test-md5 src/common.c src/md5.c src/hash_core.c)
  target_compile_definitions(tiny-crypto-c-test-md5 PUBLIC
    TC_ENABLE_MD5=1 TC_ENABLE_AES=0 TC_ENABLE_SHA256=0)
  tc_add_c_test(test_md5 tiny-crypto-c-test-md5 tests/hash/md5.c)
  if(tc_build_cpp_tests)
    tc_add_linked_test(test_cpp_twic_ccl tiny-crypto-c-test-ccl tests/cpp/twic_ccl.cpp tests/cpp/main.cpp)
    target_include_directories(test_cpp_twic_ccl PRIVATE tests/support)
    tc_add_linked_test(test_cpp_md5 tiny-crypto-c-test-md5 tests/cpp/md5.cpp tests/cpp/main.cpp)
    target_include_directories(test_cpp_md5 PRIVATE tests/support)
  endif()
  target_link_libraries(test_twic_ccl PRIVATE tiny-crypto-c-test-md5)
  tc_add_c_test(test_x509_key tiny-crypto-c-test-pki tests/x509/key.c)
  tc_add_c_test(test_ffi_piv_biometric tiny-crypto-c-test-pki tests/ffi/piv_biometric.c
    ffi/piv_biometric.c)
  target_compile_definitions(test_ffi_piv_biometric PRIVATE TC_FFI_BUILD)
  target_include_directories(test_ffi_piv_biometric PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/ffi)
  foreach(reader IN ITEMS x509_trust_anchor x509_ocsp x509_crl_prepare x509_path key_challenge)
    tc_add_c_test(test_ffi_${reader} tiny-crypto-c-test-pki-native
      tests/ffi/${reader}.c ffi/${reader}.c)
    target_compile_definitions(test_ffi_${reader} PRIVATE TC_FFI_BUILD)
    target_include_directories(test_ffi_${reader} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/ffi)
  endforeach()
  tc_add_c_test(test_ffi_x509_crl tiny-crypto-c-test-pki tests/ffi/x509_crl.c ffi/x509_crl.c)
  target_compile_definitions(test_ffi_x509_crl PRIVATE TC_FFI_BUILD)
  target_include_directories(test_ffi_x509_crl PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/ffi)
  tc_add_c_test(test_ffi_x509_checks tiny-crypto-c-test-pki tests/ffi/x509_checks.c
    ffi/x509_checks.c)
  target_compile_definitions(test_ffi_x509_checks PRIVATE TC_FFI_BUILD
    TC_NAME_CHECK_CERT="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/twic/synthetic/nexgen/card.der")
  target_include_directories(test_ffi_x509_checks PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/ffi)
  tc_add_c_test(test_ffi_x509_extensions tiny-crypto-c-test-pki tests/ffi/x509_extensions.c
    ffi/x509_extensions.c ffi/x509_lists.c)
  target_compile_definitions(test_ffi_x509_extensions PRIVATE TC_FFI_BUILD)
  target_include_directories(test_ffi_x509_extensions PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/ffi)
  tc_add_c_test(test_x509_extensions tiny-crypto-c-test-pki tests/x509/extensions.c)
  target_compile_definitions(test_x509_extensions PRIVATE
    TC_FPKI_CERTIFICATE="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/x509/fpki/fcpcag2.crt")
  tc_add_c_test(test_x509_name tiny-crypto-c-test-pki tests/x509/name.c)
  tc_add_c_test(test_x509_name_ascii tiny-crypto-c-test-pki tests/x509/name.c src/unicode.c)
  target_compile_definitions(test_x509_name_ascii PRIVATE TC_X509_NAME_UNICODE=0)
  tc_add_c_test(test_x509_signature tiny-crypto-c-test-pki tests/x509/signature.c)
  tc_add_c_test(test_x509_time tiny-crypto-c-test-pki tests/x509/time.c)
  if(UNIX)
    tc_add_c_test(test_credential_system tiny-crypto-c-test-pki
      tests/twic/system.c examples/credential_system.c)
  endif()
  tc_add_c_test(test_pki_input tiny-crypto-c-test-pki tests/x509/input.c examples/pki_input.c src/twic_ccl.c)
  target_compile_definitions(test_pki_input PRIVATE
    TC_ENABLE_TWIC_CCL=1
    TC_INPUT_FILE="${CMAKE_CURRENT_BINARY_DIR}/pki-input.txt")
  file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/pki-input.txt" CONTENT "sample input\n")
  tc_add_c_test(test_x509_crl tiny-crypto-c-test-pki tests/x509/crl.c tests/support/cms_crl_harness.c tests/support/x509_crl_harness.c)
  tc_add_c_test(test_source tiny-crypto-c-test-pki tests/x509/source.c)
  tc_add_c_test(test_x509_path tiny-crypto-c-test-pki tests/x509/path.c)
  target_compile_definitions(test_x509_path PRIVATE
    TC_PKITS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/x509/nist/pkits/certs")
  tc_add_c_test(test_x509_anchor_constraints tiny-crypto-c-test-pki-native
    tests/x509/anchor_constraints.c)
  target_compile_definitions(test_x509_anchor_constraints PRIVATE
    TC_TWIC_SYNTHETIC_ROOT="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/twic/synthetic")
  tc_add_c_test(test_x509_anchor_controls tiny-crypto-c-test-pki-native
    tests/x509/anchor_controls.c)
  target_compile_definitions(test_x509_anchor_controls PRIVATE
    TC_PKITS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/x509/nist/pkits/certs")
  tc_add_c_test(test_x509_store tiny-crypto-c-test-pki tests/x509/store.c)
  tc_add_c_test(test_x509_candidate tiny-crypto-c-test-pki tests/x509/candidate.c)
  target_compile_definitions(test_x509_candidate PRIVATE
    TC_CANDIDATE_FILE="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/x509/eid_testbeds/csca/CERT_ECARD_CSCA_1.DER")
  tc_add_c_test(test_x509_revocation tiny-crypto-c-test-pki tests/x509/revocation.c
    tests/support/x509_crl_harness.c)
  tc_add_test_executable(test_x509_path_corpus_reader tests/x509/path_corpus.c tests/support/munit.c)
  target_include_directories(test_x509_path_corpus_reader PRIVATE tests/support)
  target_link_libraries(test_x509_path_corpus_reader PRIVATE tiny-crypto-c-test-pki-native)
  set_target_properties(test_x509_path_corpus_reader PROPERTIES C_STANDARD 99 C_STANDARD_REQUIRED ON)
  tc_add_c_test(test_rsa_encoding tiny-crypto-c-test-pki tests/rsa/encoding.c)
  tc_add_c_test(test_cms_attributes tiny-crypto-c-test-pki tests/cms/attributes.c)
  tc_add_c_test(test_cms_algorithm tiny-crypto-c-test-pki tests/cms/algorithm.c)
  tc_add_c_test(test_cms_children tiny-crypto-c-test-pki tests/cms/children.c
    tests/support/cms_crl_harness.c tests/support/x509_crl_harness.c)
  tc_add_c_test(test_cms_reader tiny-crypto-c-test-pki tests/cms/reader.c examples/cms_reader.c)
  get_target_property(tc_native_pki_sources tiny-crypto-c-test-pki SOURCES)
  # The native PKI library also carries the PIV card stack up to key proofs,
  # so card tests can verify with the native signature provider.
  set(tc_native_card_sources ${tc_piv_command_sources} src/piv_sm_apdu.c
    src/piv_sm_key_request.c src/piv_discovery.c src/piv_discovery_get.c src/piv_vci.c
    src/twic_discovery.c src/piv_catalog.c src/twic_catalog.c src/piv_inventory.c src/piv_key_policy.c src/twic_key_policy.c src/piv_key_proof.c
    src/piv_card_check.c src/twic_card_check.c src/piv_card_check_certificates.c src/piv_card_check_signed.c
    src/piv_certificate_identity.c
    src/piv_card_check_keys.c src/piv_card_check_report.c src/piv_card_crl_targets.c src/inflate_tree.c src/inflate_bits.c src/inflate_tables.c src/inflate.c src/gzip.c
    src/gzip_api.c src/crc.c src/piv_certificate_decode.c src/piv_bit_group.c src/piv_ccc.c
    src/piv_key_history.c src/piv_pairing_code.c src/piv_card_objects_internal.c)
  list(REMOVE_ITEM tc_native_card_sources ${tc_native_pki_sources})
  tc_add_test_library(tiny-crypto-c-test-pki-native ${tc_native_pki_sources}
    src/x509_trust_anchor.c src/x509_ocsp.c src/scp11.c
    ${tc_hash_sources} src/ec.c ${tc_rsa_sources} ${tc_aes_sources} src/sskdf.c
    src/piv_sm.c src/piv_sm_message.c src/piv_sm_authenticate.c
    src/twic_cipher.c src/twic_tpk.c ${tc_native_card_sources})
  target_compile_definitions(tiny-crypto-c-test-pki-native PUBLIC
    TC_ENABLE_SCP=1 TC_SCP_ENABLE_01=0 TC_SCP_ENABLE_02=0 TC_SCP_ENABLE_11=1
    TC_ENABLE_AES=1 TC_AES_ENABLE_ECB=1 TC_ENABLE_TLV=1 TC_TLV_ENABLE_BER=1 TC_ENABLE_DER=1 TC_ENABLE_X509=1
    TC_ENABLE_KEY_CHALLENGE=1
    TC_ENABLE_PIV_CHUID=1 TC_ENABLE_PIV_CVC=1
    TC_ENABLE_FASCN=1 TC_ENABLE_TWIC_UUID=1 TC_ENABLE_TWIC_TPK=1 TC_ENABLE_PIV_OIDS=1
    TC_ENABLE_TWIC_OBJECT_CRYPTO=1 TC_ENABLE_X509_PATH=1
    TC_ENABLE_TRUST_ANCHOR_FORMAT=1
    TC_ENABLE_X509_REVOCATION=1 TC_ENABLE_X509_CRL_PREPARE_MEMORY=1 TC_ENABLE_X509_CRL_VERIFY_PREPARED=1
    TC_ENABLE_X509_OCSP=1 TC_ENABLE_CMS=1 TC_ENABLE_PIV_CERTIFICATE_IDENTITY=1
    TC_ENABLE_CMS_VALIDATION=1 TC_ENABLE_PIV_OBJECTS=1 TC_ENABLE_TWIC=1
    TC_ENABLE_CREDENTIAL=1 TC_ENABLE_APDU=1 TC_ENABLE_PIV_COMMAND=1 TC_ENABLE_TWIC=1 TC_ENABLE_PIV_SM_APDU=1
    TC_ENABLE_PIV_VCI=1 TC_ENABLE_PIV_CATALOG=1 TC_ENABLE_PIV_KEY_PROOF=1 TC_ENABLE_GZIP=1
    TC_ENABLE_TWIC_NEXGEN_KEY_PROOF=1 TC_TWIC_NEXGEN_KEY_PROOF_ECDSA_P384=1
    TC_ENABLE_PIV_CARD_CHECK=1 TC_AES_ENABLE_DYNAMIC=1 TC_ENABLE_SSKDF=1 TC_ENABLE_PIV_SM=1
    TC_PIV_SM_ENABLE_CS2=1 TC_PIV_SM_ENABLE_CS7=1 TC_EC_ENABLE_P192=1 TC_EC_ENABLE_P256=1 TC_EC_ENABLE_P384=1
    TC_ENABLE_EC=1 TC_ENABLE_RSA=1 TC_RSA_ENABLE_1024=1 TC_ENABLE_SHA1=1 TC_ENABLE_SHA224=1
    TC_ENABLE_SHA256=1 TC_ENABLE_SHA384=1 TC_ENABLE_SHA512=1)
  tc_add_c_test(test_x509_scp11_critical tiny-crypto-c-test-pki-native tests/scp/x509_critical.c)
  tc_add_c_test(test_key_challenge_rsa tiny-crypto-c-test-pki-native
    tests/x509/key_challenge_rsa.c)
  # The TWIC replays verify the card authentication proof.
  tc_add_c_test(test_twic_apdu_replay tiny-crypto-c-test-pki-native tests/twic/apdu_replay.c)
  target_compile_definitions(test_twic_apdu_replay PRIVATE
    TC_TWIC_VECTOR_DIR="${PROJECT_SOURCE_DIR}/tests/vectors/twic/synthetic")
  # Key proofs over the SD 33 simulators with the native provider.
  tc_add_c_test(test_piv_key_proof tiny-crypto-c-test-pki-native tests/piv/key_proof.c
    ${tc_card_simulator_sources} tests/support/scripted_transport.c)
  target_compile_definitions(test_piv_key_proof PRIVATE
    TC_CARD_FIXTURE_DIR="${PROJECT_SOURCE_DIR}/tests/vectors/piv/sm_captures/fixtures")
  # The Rust Federal PIV test drives the same simulator through a process transport.
  tc_add_c_test_executable(piv_card_transport tiny-crypto-c-test-pki-native
    tests/support/piv_card_transport.c ${tc_card_simulator_sources})
  set_target_properties(piv_card_transport PROPERTIES EXCLUDE_FROM_ALL TRUE)
  # The composed card check over the SD 33 simulators, CRLs and OCSP.
  tc_add_c_test(test_piv_card_check tiny-crypto-c-test-pki-native tests/piv/card_check.c
    ${tc_card_simulator_sources})
  target_compile_definitions(test_piv_card_check PRIVATE
    TC_CARD_FIXTURE_DIR="${PROJECT_SOURCE_DIR}/tests/vectors/piv/sm_captures/fixtures"
    TC_VECTOR_DIR="${PROJECT_SOURCE_DIR}/tests/vectors")
  # examples/piv_inspect over the SD 33 simulators, compared with the golden
  # outputs in tests/vectors/piv/inspect. The PIN and pairing codes are the
  # published SD 33 test values.
  set(tc_piv_inspect_sources examples/piv_inspect.c examples/piv_inspect_trust.c examples/piv_inspect_crl.c
    examples/piv_inspect_print_objects.c examples/piv_inspect_print_certificates.c
    examples/piv_inspect_print_report.c)
  tc_add_c_test_executable(test_piv_inspect_replay tiny-crypto-c-test-pki-native
    tests/piv/inspect_replay.c ${tc_piv_inspect_sources} ${tc_card_simulator_sources}
    tests/piv/hardware/guard.c)
  target_compile_definitions(test_piv_inspect_replay PRIVATE
    TC_CARD_FIXTURE_DIR="${PROJECT_SOURCE_DIR}/tests/vectors/piv/sm_captures/fixtures"
    TC_VECTOR_DIR="${PROJECT_SOURCE_DIR}/tests/vectors")
  tc_register_munit(test_example_piv_inspect test_piv_inspect_replay
    /piv/inspect/card2-without-pin /piv/inspect/card2-tampered
    /piv/inspect/card2-unrequired-failure /piv/inspect/card2-key-establishment-refused
    /piv/inspect/arguments /piv/inspect/status-labels)
  foreach(case IN ITEMS card2_contactless card2_contact card4_contactless card2_wrong_pin
      card2_guarded card2_guard_identity)
    string(REPLACE "_" "-" case_name "${case}")
    set(case_pairing 00000002)
    if(case MATCHES "^card4")
      set(case_pairing 00000004)
    endif()
    tc_register_munit(test_example_piv_inspect_${case} test_piv_inspect_replay /piv/inspect/${case_name})
    set_tests_properties(test_example_piv_inspect_${case} PROPERTIES
      ENVIRONMENT "TC_PIV_PIN=123456;TC_PIV_PAIRING_CODE=${case_pairing}")
  endforeach()
  # The PIV card hardware scenarios over the SD 33 simulators, with the
  # transmit guard in front of the card. The PIN and pairing codes are the
  # published SD 33 test values.
  set(tc_piv_card_sources tests/piv/hardware/piv_card.c tests/piv/hardware/guard.c
    tests/piv/hardware/card_config.c examples/piv_inspect_trust.c examples/pki_input.c)
  if(NOT WIN32)
    tc_add_c_test_executable(test_piv_card_simulated tiny-crypto-c-test-pki-native
      ${tc_piv_card_sources} tests/piv/hardware/backend_simulated.c ${tc_card_simulator_sources})
    target_compile_definitions(test_piv_card_simulated PRIVATE
      TC_CARD_FIXTURE_DIR="${PROJECT_SOURCE_DIR}/tests/vectors/piv/sm_captures/fixtures"
      TC_VECTOR_DIR="${PROJECT_SOURCE_DIR}/tests/vectors")
    foreach(case IN ITEMS card2_contactless card2_contact card4_contactless)
      string(REGEX MATCH "^card[0-9]" case_card "${case}")
      string(REGEX REPLACE "^card[0-9]_" "" case_interface "${case}")
      string(REPLACE "card" "" case_number "${case_card}")
      set(case_environment "TC_PIV_PIN=123456;TC_PIV_PAIRING_CODE=0000000${case_number}"
        "TC_PIV_CARD_EXPECT=sd33-${case_card};TC_PIV_CARD_INTERFACE=${case_interface}")
      if(case STREQUAL "card2_contact")
        list(APPEND case_environment TC_PIV_CARD_EXTENDED=1 TC_PIV_CARD_REVOCATION=required)
      endif()
      tc_register_munit(test_piv_card_simulated_${case} test_piv_card_simulated)
      set_tests_properties(test_piv_card_simulated_${case} PROPERTIES
        ENVIRONMENT "${case_environment}")
    endforeach()
  endif()
  # The same scenarios and examples/piv_inspect against a card on a PC/SC
  # reader. Nothing sets this option in CI. The tests skip unless
  # TC_PIV_CARD_READER names a reader (docs/testing.md).
  if(TINY_CRYPTO_TEST_PIV_CARD AND NOT WIN32)
    if(APPLE)
      find_library(TC_PCSC_LIBRARY PCSC REQUIRED)
      set(tc_pcsc_link ${TC_PCSC_LIBRARY})
    else()
      find_package(PkgConfig REQUIRED)
      pkg_check_modules(TC_PCSC REQUIRED IMPORTED_TARGET libpcsclite)
      set(tc_pcsc_link PkgConfig::TC_PCSC)
    endif()
    set(tc_piv_card_host_sources examples/credential_pcsc.c examples/credential_system.c
      tests/support/card_fixture.c)
    tc_add_c_test_executable(test_piv_card_hardware tiny-crypto-c-test-pki-native
      ${tc_piv_card_sources} tests/piv/hardware/backend_pcsc.c ${tc_piv_card_host_sources})
    target_compile_definitions(test_piv_card_hardware PRIVATE
      TC_CARD_FIXTURE_DIR="${PROJECT_SOURCE_DIR}/tests/vectors/piv/sm_captures/fixtures"
      TC_VECTOR_DIR="${PROJECT_SOURCE_DIR}/tests/vectors")
    target_link_libraries(test_piv_card_hardware PRIVATE ${tc_pcsc_link})
    add_library(test_piv_inspect_live_main OBJECT examples/piv_inspect_main.c)
    target_link_libraries(test_piv_inspect_live_main PRIVATE tiny-crypto-c-test-pki-native)
    target_compile_definitions(test_piv_inspect_live_main PRIVATE
      main=example_piv_inspect_main EXAMPLE_PIV_INSPECT_GUARD=1)
    tc_warnings(test_piv_inspect_live_main)
    tc_add_c_test_executable(test_piv_inspect_live tiny-crypto-c-test-pki-native
      tests/piv/hardware/inspect_live.c tests/piv/hardware/guard.c
      tests/piv/hardware/card_config.c examples/pki_input.c ${tc_piv_inspect_sources}
      ${tc_piv_card_host_sources} $<TARGET_OBJECTS:test_piv_inspect_live_main>)
    target_compile_definitions(test_piv_inspect_live PRIVATE
      TC_CARD_FIXTURE_DIR="${PROJECT_SOURCE_DIR}/tests/vectors/piv/sm_captures/fixtures"
      TC_VECTOR_DIR="${PROJECT_SOURCE_DIR}/tests/vectors")
    target_link_libraries(test_piv_inspect_live PRIVATE ${tc_pcsc_link})
    add_test(NAME test_piv_card_hardware COMMAND test_piv_card_hardware)
    add_test(NAME test_piv_inspect_live COMMAND test_piv_inspect_live)
    set_tests_properties(test_piv_card_hardware test_piv_inspect_live PROPERTIES
      LABELS hardware RUN_SERIAL TRUE SKIP_RETURN_CODE 77)
    set_tests_properties(test_piv_inspect_live PROPERTIES
      DEPENDS test_piv_card_hardware FAIL_REGULAR_EXPRESSION "  FAILED  ")
  endif()
  # The evaluation time the PIV hardware environment selects.
  if(NOT WIN32)
    tc_add_c_test(test_piv_hardware_config tiny-crypto-c-test-pki-native tests/piv/hardware_config.c
      tests/piv/hardware/card_config.c examples/pki_input.c)
    target_compile_definitions(test_piv_hardware_config PRIVATE
      TC_VECTOR_DIR="${PROJECT_SOURCE_DIR}/tests/vectors")
  endif()
  # Rules of the PIV hardware transmit guard. The guard needs no reader.
  tc_add_c_test(test_piv_hardware_guard tiny-crypto-c-test-piv-command tests/piv/hardware_guard.c
    tests/piv/hardware/guard.c)
  # Revocation evidence policy and Security Object digests over vendored PKIs.
  # Check the adapter against each provider surface using the same PKI library.
  foreach(provider MESSAGE DIGEST ALL)
    string(TOLOWER "test_ffi_validation_${provider}" check)
    tc_add_c_test(${check} tiny-crypto-c-test-pki-native tests/ffi/validation.c
      ffi/validation.c ffi/x509_trust_anchor.c)
    target_compile_definitions(${check} PRIVATE TC_FFI_BUILD
      TC_X509_NATIVE_OPERATIONS=TC_X509_NATIVE_OP_${provider})
    target_include_directories(${check} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/ffi)
  endforeach()
  tc_add_c_test(test_credential_revocation_policy tiny-crypto-c-test-pki-native
    tests/credential/revocation_policy.c)
  target_compile_definitions(test_credential_revocation_policy PRIVATE
    TC_PKITS_DIR="${PROJECT_SOURCE_DIR}/tests/vectors/x509/nist/pkits")
  tc_add_c_test(test_credential_security_digest tiny-crypto-c-test-pki-native
    tests/credential/security_digest.c tests/support/card_fixture.c)
  target_compile_definitions(test_credential_security_digest PRIVATE
    TC_CARD_FIXTURE_DIR="${PROJECT_SOURCE_DIR}/tests/vectors/piv/sm_captures/fixtures"
    TC_VECTOR_DIR="${PROJECT_SOURCE_DIR}/tests/vectors")
  tc_add_c_test(test_x509_native_sizes tiny-crypto-c-test-pki-native tests/x509/native_sizes.c)
  tc_add_c_test(test_x509_ocsp_sd33 tiny-crypto-c-test-pki-native tests/x509/ocsp_sd33.c
    examples/x509_ocsp.c)
  target_compile_definitions(test_x509_ocsp_sd33 PRIVATE
    TC_SD33_OCSP_ROOT="${PROJECT_SOURCE_DIR}/tests/vectors/x509/ocsp/sd33"
    TC_SD33_CERT_ROOT="${PROJECT_SOURCE_DIR}/tests/vectors/x509/piv/sd33")
  tc_add_c_test(test_x509_ocsp_icam tiny-crypto-c-test-pki-native tests/x509/ocsp_icam.c)
  target_compile_definitions(test_x509_ocsp_icam PRIVATE
    TC_ICAM_OCSP_ROOT="${PROJECT_SOURCE_DIR}/tests/vectors/x509/ocsp/icam")
  if(tc_build_cpp_tests)
    tc_add_linked_test(test_cpp_x509_readers tiny-crypto-c-test-pki
      tests/cpp/x509_readers.cpp tests/cpp/der.cpp tests/cpp/main.cpp)
    target_include_directories(test_cpp_x509_readers PRIVATE tests/support)
    target_compile_definitions(test_cpp_x509_readers PRIVATE
      TC_PKITS_ROOT="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/x509/nist/pkits")
    tc_add_linked_test(test_cpp_credential tiny-crypto-c-test-pki-native
      tests/cpp/credential.cpp tests/cpp/main.cpp)
    target_include_directories(test_cpp_credential PRIVATE tests/support)
    tc_add_linked_test(test_cpp_trust_anchor tiny-crypto-c-test-pki-native
      tests/cpp/trust_anchor.cpp tests/cpp/main.cpp)
    target_include_directories(test_cpp_trust_anchor PRIVATE tests/support)
    target_compile_definitions(test_cpp_trust_anchor PRIVATE
      TC_TWIC_SYNTHETIC_ROOT="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/twic/synthetic")
  endif()
  tc_add_c_test(test_source_hash tiny-crypto-c-test-pki-native tests/x509/source_hash.c
    tests/support/x509_crl_harness.c)
  target_compile_definitions(test_source_hash PRIVATE
    TC_DEFAULT_CRL_FILE="${PROJECT_SOURCE_DIR}/tests/vectors/x509/nist/pkits/crls/GoodCACRL.crl"
    TC_DEFAULT_CRL_ISSUER="${PROJECT_SOURCE_DIR}/tests/vectors/x509/nist/pkits/certs/GoodCACert.crt")
  tc_add_c_test(test_twic_synthetic_fixture tiny-crypto-c-test-pki-native
    tests/twic/synthetic_fixture.c)
  target_compile_definitions(test_twic_synthetic_fixture PRIVATE
    TC_TWIC_SYNTHETIC_ROOT="${PROJECT_SOURCE_DIR}/tests/vectors/twic/synthetic")
  tc_add_c_test(test_twic_synthetic_validation tiny-crypto-c-test-pki-native
    tests/twic/synthetic_validation.c)
  target_compile_definitions(test_twic_synthetic_validation PRIVATE
    TC_TWIC_SYNTHETIC_ROOT="${PROJECT_SOURCE_DIR}/tests/vectors/twic/synthetic")
  tc_add_c_test(test_x509_trust_anchor tiny-crypto-c-test-pki-native
    tests/x509/trust_anchor.c)
  target_compile_definitions(test_x509_trust_anchor PRIVATE
    TC_TWIC_SYNTHETIC_ROOT="${PROJECT_SOURCE_DIR}/tests/vectors/twic/synthetic")
  tc_add_c_test(test_piv_sm_authenticate tiny-crypto-c-test-pki-native tests/piv/sm_authenticate.c)
  tc_sm_fixture_header(test_piv_sm_authenticate)
  add_executable(test_piv_cvc_corpus_reader tests/piv/cvc_corpus.c tests/support/munit.c)
  target_include_directories(test_piv_cvc_corpus_reader PRIVATE tests/support)
  target_link_libraries(test_piv_cvc_corpus_reader PRIVATE tiny-crypto-c-test-pki-native)
  set_target_properties(test_piv_cvc_corpus_reader PROPERTIES C_STANDARD 99 C_STANDARD_REQUIRED ON)
  tc_warnings(test_piv_cvc_corpus_reader)
  tc_use_test_sanitizers(test_piv_cvc_corpus_reader)
  tc_add_c_test_executable(test_cms_corpus_reader tiny-crypto-c-test-pki-native tests/cms/corpus_reader.c
    tests/support/cms_crl_harness.c tests/support/x509_crl_harness.c)
  tc_add_c_test(test_cms_octets tiny-crypto-c-test-pki tests/cms/octets.c)
  tc_add_c_test(test_cms_verify tiny-crypto-c-test-pki tests/cms/verify.c)
  tc_add_c_test(test_hash_algorithm tiny-crypto-c-test-pki tests/hash/algorithm.c)
  get_target_property(tc_cms_pki_sources tiny-crypto-c-test-pki SOURCES)
  tc_add_test_library(tiny-crypto-c-test-cms-crypto
    ${tc_cms_pki_sources} ${tc_hash_sources})
  target_compile_definitions(tiny-crypto-c-test-cms-crypto PUBLIC
    TC_ENABLE_AES=0 TC_ENABLE_TLV=1 TC_TLV_ENABLE_BER=1 TC_ENABLE_DER=1 TC_ENABLE_X509=1
    TC_ENABLE_KEY_CHALLENGE=1
    TC_ENABLE_FASCN=1 TC_ENABLE_TWIC_UUID=1 TC_ENABLE_PIV_OIDS=1 TC_ENABLE_X509_PATH=1
    TC_ENABLE_X509_REVOCATION=1 TC_ENABLE_CMS=1
    TC_ENABLE_CMS_VALIDATION=1 TC_ENABLE_PIV_OBJECTS=1 TC_ENABLE_TWIC=1
    TC_ENABLE_CREDENTIAL=1 TC_ENABLE_PIV_CHUID=1
    TC_ENABLE_SHA1=1 TC_ENABLE_SHA224=1 TC_ENABLE_SHA256=1 TC_ENABLE_SHA384=1 TC_ENABLE_SHA512=1)
  tc_add_c_test(test_cms_content tiny-crypto-c-test-cms-crypto tests/cms/content.c)
  tc_add_c_test(test_cms_verify_content tiny-crypto-c-test-cms-crypto tests/cms/verify.c)
  tc_add_c_test(test_cms_signer_info tiny-crypto-c-test-pki tests/cms/signer.c examples/cms_reader.c
    tests/support/cms_crl_harness.c tests/support/x509_crl_harness.c)
  option(TINY_CRYPTO_TEST_OPENSSL "Check PKI and multiprecision arithmetic against OpenSSL 3" OFF)
  if(TINY_CRYPTO_TEST_OPENSSL)
    find_package(OpenSSL 3 REQUIRED COMPONENTS Crypto)
    tc_add_c_test(test_idf_signed_ecdsa tiny-crypto-c-test-ec-0
      tests/esp_idf/signed_ecdsa.c ports/esp-idf/signed_update_ecdsa.c)
    target_compile_definitions(test_idf_signed_ecdsa PRIVATE TC_TEST_IDF_ECDSA=1 ESP_SECURE_BOOT_DIGEST_LEN=32)
    target_include_directories(test_idf_signed_ecdsa PRIVATE tests/esp_idf/include
      ports/esp-idf/vendor/bootloader_support/src/secure_boot_v2)
    target_link_libraries(test_idf_signed_ecdsa PRIVATE OpenSSL::Crypto)
    set_property(TARGET test_idf_signed_ecdsa PROPERTY NO_SYSTEM_FROM_IMPORTED TRUE)
    tc_add_c_test(test_x509_native tiny-crypto-c-test-pki-native tests/x509/native.c examples/x509_client.c)
    tc_add_c_test(test_piv_cvc_verify tiny-crypto-c-test-pki-native tests/piv/cvc_verify.c
      examples/credential_object.c examples/cms_reader.c examples/cms_validate.c examples/pki_input.c)
    target_link_libraries(test_piv_cvc_verify PRIVATE OpenSSL::Crypto)
    set_property(TARGET test_piv_cvc_verify PROPERTY NO_SYSTEM_FROM_IMPORTED TRUE)
    tc_add_c_test(test_card_authentication tiny-crypto-c-test-pki-native
      tests/twic/authentication.c examples/credential_validate.c
      examples/pki_input.c src/twic_ccl.c)
    target_compile_definitions(test_card_authentication PRIVATE TC_ENABLE_TWIC_CCL=1)
    target_link_libraries(test_card_authentication PRIVATE OpenSSL::Crypto)
    set_property(TARGET test_card_authentication PROPERTY NO_SYSTEM_FROM_IMPORTED TRUE)
    if(APPLE)
      find_package(ZLIB REQUIRED)
      add_library(twic_authenticate_command OBJECT examples/twic_authenticate.c)
      target_link_libraries(twic_authenticate_command PRIVATE tiny-crypto-c-test-pki-native)
      target_compile_definitions(twic_authenticate_command PRIVATE TC_ENABLE_TWIC_CCL=1
        main=example_twic_command_main setrlimit=example_twic_setrlimit
        mlock=example_twic_mlock munlock=example_twic_munlock example_read_file=example_twic_read_file
        example_twic_cancellation_check=example_twic_command_cancellation_check
        fopen=example_twic_fopen)
      tc_warnings(twic_authenticate_command)
      tc_use_test_sanitizers(twic_authenticate_command)
      tc_add_c_test(test_twic_authenticate_command tiny-crypto-c-test-pki-native
        tests/twic/authenticate_command.c $<TARGET_OBJECTS:twic_authenticate_command>
        examples/credential_validate.c examples/credential_object.c examples/cms_reader.c examples/cms_validate.c examples/pki_input.c
        examples/x509_revocation.c
        src/twic_ccl.c)
      target_compile_definitions(test_twic_authenticate_command PRIVATE TC_ENABLE_TWIC_CCL=1)
      target_link_libraries(test_twic_authenticate_command PRIVATE OpenSSL::Crypto ${ZLIB_LIBRARIES})
      target_include_directories(test_twic_authenticate_command SYSTEM PRIVATE ${ZLIB_INCLUDE_DIRS})
      set_property(TARGET test_twic_authenticate_command PROPERTY NO_SYSTEM_FROM_IMPORTED TRUE)
    endif()
    target_link_libraries(test_x509_native PRIVATE OpenSSL::Crypto)
    # The TWIC synthetic fixture builder must keep reproducing the checked-in
    # vectors byte for byte. The fixtures carry no CMS signingTime, and only
    # OpenSSL 3.2 and later can sign without one (CMS_NO_SIGNING_TIME).
    include(CheckSymbolExists)
    set(CMAKE_REQUIRED_INCLUDES ${OPENSSL_INCLUDE_DIR})
    check_symbol_exists(CMS_NO_SIGNING_TIME "openssl/cms.h" TC_OPENSSL_CMS_NO_SIGNING_TIME)
    unset(CMAKE_REQUIRED_INCLUDES)
    if(TC_OPENSSL_CMS_NO_SIGNING_TIME)
      tc_add_test_executable(twic_synthetic_fixture_builder
        tests/twic/generate_synthetic_fixture.c tests/support/munit.c)
      target_include_directories(twic_synthetic_fixture_builder PRIVATE tests/support src)
      target_link_libraries(twic_synthetic_fixture_builder PRIVATE OpenSSL::Crypto)
      set_property(TARGET twic_synthetic_fixture_builder PROPERTY NO_SYSTEM_FROM_IMPORTED TRUE)
      add_test(NAME test_twic_synthetic_fixture_builder COMMAND ${CMAKE_COMMAND}
        -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
        -DBUILDER=$<TARGET_FILE:twic_synthetic_fixture_builder>
        -DWORK_DIR=${CMAKE_CURRENT_BINARY_DIR}/twic-synthetic-fixture
        -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/twic_fixture_builder.cmake)
    else()
      message(STATUS "OpenSSL before 3.2 cannot sign CMS without signingTime; "
                     "test_twic_synthetic_fixture_builder is not built")
    endif()
    set_property(TARGET test_x509_native PROPERTY NO_SYSTEM_FROM_IMPORTED TRUE)
    tc_add_c_test(test_lds_native tiny-crypto-c-test-pki-native tests/cms/lds.c)
    # native.c covers SignedData, CHUID and security objects, path.c the
    # signer path builder and credential validation, revocation.c signed CRLs.
    foreach(cms_suite native path revocation)
      tc_add_c_test(test_cms_${cms_suite} tiny-crypto-c-test-pki-native tests/cms/${cms_suite}.c
        tests/support/cms_crl_harness.c tests/support/x509_crl_harness.c
        examples/cms_reader.c examples/cms_validate.c examples/credential_object.c
        examples/x509_revocation.c examples/credential_workflow.c
        src/twic_ccl.c)
      target_compile_definitions(test_cms_${cms_suite} PRIVATE TC_ENABLE_TWIC_CCL=1)
      target_link_libraries(test_cms_${cms_suite} PRIVATE OpenSSL::Crypto)
      set_property(TARGET test_cms_${cms_suite} PROPERTY NO_SYSTEM_FROM_IMPORTED TRUE)
    endforeach()
    add_executable(cms_check examples/cms_check.c examples/cms_reader.c
      examples/cms_validate.c examples/pki_input.c)
    target_link_libraries(cms_check PRIVATE tiny-crypto-c-test-pki-native)
    tc_warnings(cms_check)
    tc_use_test_sanitizers(cms_check)
    if(TINY_CRYPTO_TEST_EC_ORACLE)
      add_test(NAME test_cms_command COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/cms/command.py $<TARGET_FILE:cms_check>)
    endif()
    tc_add_c_test(test_cms_pss tiny-crypto-c-test-pki-native tests/cms/pss.c)
    tc_add_c_test(test_rsa_key_openssl tiny-crypto-c-test-pki-native tests/rsa/key_openssl.c
      examples/rsa_read.c examples/rsa_validate.c examples/rsa_sign.c)
    target_link_libraries(test_rsa_key_openssl PRIVATE OpenSSL::Crypto)
    set_property(TARGET test_rsa_key_openssl PROPERTY NO_SYSTEM_FROM_IMPORTED TRUE)
    target_link_libraries(test_cms_pss PRIVATE OpenSSL::Crypto)
    set_property(TARGET test_cms_pss PROPERTY NO_SYSTEM_FROM_IMPORTED TRUE)
    foreach(rsa_scheme oaep pss)
      foreach(rsa_profile native small)
        set(rsa_test test_rsa_${rsa_scheme}_openssl)
        if(rsa_profile STREQUAL "small")
          string(APPEND rsa_test "_small")
        endif()
        tc_add_c_test(${rsa_test} tiny-crypto-c-test tests/rsa/${rsa_scheme}_openssl.c ${tc_rsa_sources})
        if(rsa_scheme STREQUAL "oaep")
          target_sources(${rsa_test} PRIVATE examples/rsa_encrypt.c)
        endif()
        target_compile_definitions(${rsa_test} PRIVATE TC_ENABLE_RSA=1 TC_RSA_ENABLE_1024=1
          TC_RSA_SMALL=$<STREQUAL:${rsa_profile},small>)
        target_link_libraries(${rsa_test} PRIVATE OpenSSL::Crypto)
        set_property(TARGET ${rsa_test} PROPERTY NO_SYSTEM_FROM_IMPORTED TRUE)
      endforeach()
    endforeach()
    foreach(small 0 1)
      tc_add_c_test_executable(test_rsa_oaep_decrypt_${small} tiny-crypto-c-test
        tests/rsa/oaep_decrypt_openssl.c ${tc_rsa_sources})
      target_link_libraries(test_rsa_oaep_decrypt_${small} PRIVATE OpenSSL::Crypto)
      target_compile_definitions(test_rsa_oaep_decrypt_${small} PRIVATE TC_ENABLE_RSA=1 TC_RSA_ENABLE_1024=1 TC_RSA_SMALL=${small})
      set_property(TARGET test_rsa_oaep_decrypt_${small} PROPERTY NO_SYSTEM_FROM_IMPORTED TRUE)
      # The OpenSSL OAEP matrix runs as one CTest shard per modulus size.
      foreach(bits 1024 2048 3072 4096)
        tc_register_munit(test_rsa_oaep_decrypt_${small}_${bits} test_rsa_oaep_decrypt_${small} --param bits ${bits})
        list(APPEND tc_rsa_oaep_decrypt_shards test_rsa_oaep_decrypt_${small}_${bits})
      endforeach()
      tc_add_c_test(test_rsa_private_openssl_${small} tiny-crypto-c-test-rsa-${small}
        tests/rsa/private_openssl.c examples/rsa_validate.c examples/rsa_sign.c)
      target_link_libraries(test_rsa_private_openssl_${small} PRIVATE OpenSSL::Crypto)
      set_property(TARGET test_rsa_private_openssl_${small} PROPERTY NO_SYSTEM_FROM_IMPORTED TRUE)
      tc_add_c_test(test_rsa_raw_openssl_${small} tiny-crypto-c-test-rsa-${small}
        tests/rsa/raw_openssl.c)
      target_link_libraries(test_rsa_raw_openssl_${small} PRIVATE OpenSSL::Crypto)
      set_property(TARGET test_rsa_raw_openssl_${small} PROPERTY NO_SYSTEM_FROM_IMPORTED TRUE)
      tc_add_c_test(test_rsa_inverse_openssl_${small} tiny-crypto-c-test-rsa-${small} tests/rsa/inverse_openssl.c)
      tc_add_c_test(test_rsa_number_openssl_${small} tiny-crypto-c-test-rsa-${small} tests/rsa/number_openssl.c)
      target_link_libraries(test_rsa_number_openssl_${small} PRIVATE OpenSSL::Crypto)
      set_property(TARGET test_rsa_number_openssl_${small} PROPERTY NO_SYSTEM_FROM_IMPORTED TRUE)
      tc_add_c_test(test_rsa_prime_openssl_${small} tiny-crypto-c-test-rsa-${small} tests/rsa/prime_openssl.c)
      target_link_libraries(test_rsa_prime_openssl_${small} PRIVATE OpenSSL::Crypto)
      set_property(TARGET test_rsa_prime_openssl_${small} PROPERTY NO_SYSTEM_FROM_IMPORTED TRUE)
      target_link_libraries(test_rsa_inverse_openssl_${small} PRIVATE OpenSSL::Crypto)
      set_property(TARGET test_rsa_inverse_openssl_${small} PROPERTY NO_SYSTEM_FROM_IMPORTED TRUE)
      set(ec_oracle_library tiny-crypto-c-test-ec-oracle-${small})
      tc_add_test_library(${ec_oracle_library} src/common.c src/ec.c src/hash_core.c src/hash.c)
      target_compile_definitions(${ec_oracle_library} PUBLIC
        TC_ENABLE_EC=1 TC_EC_ENABLE_USE=1 TC_EC_ENABLE_KEYGEN=0 TC_EC_SMALL=${small}
        TC_EC_ENABLE_P192=1 TC_EC_ENABLE_P256=1 TC_EC_ENABLE_P384=1 TC_EC_ENABLE_P521=1
        TC_EC_ENABLE_BRAINPOOL_P256=1 TC_EC_ENABLE_BRAINPOOL_P384=1 TC_EC_ENABLE_BRAINPOOL_P512=1
        TC_ENABLE_SHA256=1)
      tc_add_c_test(test_ecdsa_openssl_${small} ${ec_oracle_library} tests/ec/ecdsa_openssl.c)
      target_link_libraries(test_ecdsa_openssl_${small} PRIVATE OpenSSL::Crypto)
      set_property(TARGET test_ecdsa_openssl_${small} PROPERTY NO_SYSTEM_FROM_IMPORTED TRUE)
      tc_add_c_test(test_arithmetic_openssl_${small} tiny-crypto-c-test-ec-${small} tests/ec/arithmetic_openssl.c)
      target_link_libraries(test_arithmetic_openssl_${small} PRIVATE OpenSSL::Crypto)
      set_property(TARGET test_arithmetic_openssl_${small} PROPERTY NO_SYSTEM_FROM_IMPORTED TRUE)
    endforeach()
    tc_add_c_test(test_x509_openssl tiny-crypto-c-test-pki tests/x509/openssl.c
      tests/support/x509_crl_harness.c)
    target_sources(test_x509_openssl PRIVATE examples/x509_client.c)
    target_link_libraries(test_x509_openssl PRIVATE OpenSSL::Crypto)
    set_property(TARGET test_x509_openssl PROPERTY NO_SYSTEM_FROM_IMPORTED TRUE)
    tc_add_c_test(test_x509_ocsp_openssl tiny-crypto-c-test-pki-native tests/x509/ocsp_openssl.c)
    target_link_libraries(test_x509_ocsp_openssl PRIVATE OpenSSL::Crypto)
    set_property(TARGET test_x509_ocsp_openssl PROPERTY NO_SYSTEM_FROM_IMPORTED TRUE)
  endif()
  tc_add_c_test(test_unicode tiny-crypto-c-test-pki tests/unicode/test.c)
  set(TINY_CRYPTO_TEST_UNICODE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/unicode" CACHE PATH
    "Unicode 3.2 data and RFC 3454/4518 reference directory")
  if(TINY_CRYPTO_TEST_UNICODE_DIR)
    if(NOT Python3_Interpreter_FOUND)
      message(FATAL_ERROR "Unicode reference tests require Python 3")
    endif()
    add_test(NAME test_unicode_reference_data COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tools/unicode_tables.py
      --data-dir ${TINY_CRYPTO_TEST_UNICODE_DIR}
      --stringprep ${TINY_CRYPTO_TEST_UNICODE_DIR}/rfc3454.txt
      --license ${CMAKE_CURRENT_SOURCE_DIR}/LICENSES/Unicode-3.0.txt
      --output ${CMAKE_CURRENT_SOURCE_DIR}/src/unicode_data.inc --check)
    set_tests_properties(test_unicode_reference_data PROPERTIES FIXTURES_SETUP unicode_reference)
    add_test(NAME test_unicode_normalization COMMAND ${CMAKE_COMMAND} -E env
      "TC_UNICODE_NORMALIZATION_FILE=${TINY_CRYPTO_TEST_UNICODE_DIR}/NormalizationTest-3.2.0.txt"
      ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/munit_runner.py
      $<TARGET_FILE:test_unicode> /unicode/normalization-file)
    add_test(NAME test_unicode_oracle COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/unicode/oracle.py --reader $<TARGET_FILE:test_unicode>
      --rfc3454 ${TINY_CRYPTO_TEST_UNICODE_DIR}/rfc3454.txt
      --rfc4518 ${TINY_CRYPTO_TEST_UNICODE_DIR}/rfc4518.txt)
    set_tests_properties(test_unicode_normalization test_unicode_oracle
      PROPERTIES FIXTURES_REQUIRED unicode_reference)
  endif()
  tc_add_test_executable(test_x509_reader tests/x509/reader.c)
  target_link_libraries(test_x509_reader PRIVATE tiny-crypto-c-test-pki)
  target_include_directories(test_x509_reader PRIVATE tests/support)
  if(Python3_Interpreter_FOUND)
    add_test(NAME test_x509_schema COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/x509/test.py --reader $<TARGET_FILE:test_x509_reader>)
  endif()
  tc_add_test_executable(test_piv_object_reader tests/piv/object_reader.c)
  target_link_libraries(test_piv_object_reader PRIVATE tiny-crypto-c-test-pki-native)
  if(Python3_Interpreter_FOUND)
    add_test(NAME test_ca_assets COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/piv/ca_assets.py $<TARGET_FILE:test_piv_object_reader>
      $<TARGET_FILE:test_x509_reader> ${CMAKE_CURRENT_SOURCE_DIR}/assets)
  endif()
  if(TINY_CRYPTO_TEST_TLV_CORPUS AND Python3_Interpreter_FOUND)
    add_test(NAME test_gzip_corpus COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/gzip/corpus.py
      --reader $<TARGET_FILE:test_gzip_reader> --corpus ${TINY_CRYPTO_TEST_TLV_CORPUS}/piv)
    add_test(NAME test_piv_certificate_corpus COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/piv/certificate_corpus.py
      --reader $<TARGET_FILE:test_piv_certificate_corpus_reader> --corpus ${TINY_CRYPTO_TEST_TLV_CORPUS}/piv)
    foreach(profile IN ITEMS production cite)
      set(name test_piv_icam)
      set(args)
      if(profile STREQUAL "cite")
        set(name test_piv_icam_cite)
        set(args --cite)
      endif()
      tc_add_c_test_executable(${name}_reader tiny-crypto-c-test-pki-native tests/piv/icam_reader.c)
      if(profile STREQUAL "cite")
        target_sources(${name}_reader PRIVATE src/piv_oid.c)
        target_compile_definitions(${name}_reader PRIVATE TC_PIV_CITE_TEST_OIDS=1)
      endif()
      add_test(NAME ${name} COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/piv/icam.py $<TARGET_FILE:${name}_reader>
        ${TINY_CRYPTO_TEST_TLV_CORPUS} ${args})
      set_tests_properties(${name} PROPERTIES LABELS extended)
    endforeach()
    add_test(NAME test_piv_icam_policies COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/piv/icam.py $<TARGET_FILE:test_piv_icam_cite_reader>
      ${TINY_CRYPTO_TEST_TLV_CORPUS} --policies)
    if(EXISTS "${TINY_CRYPTO_TEST_TLV_CORPUS}/piv/vci_trust_anchors")
      add_test(NAME test_piv_cvc_corpus COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/piv/cvc_corpus.py
        --reader $<TARGET_FILE:test_piv_cvc_corpus_reader> --corpus ${TINY_CRYPTO_TEST_TLV_CORPUS}/piv)
    endif()
    if(EXISTS "${TINY_CRYPTO_TEST_TLV_CORPUS}/eac/cvc")
      add_test(NAME test_eac_corpus COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/eac/corpus.py
        --reader $<TARGET_FILE:test_eac_reader> --corpus ${TINY_CRYPTO_TEST_TLV_CORPUS}/eac/cvc)
    endif()
    add_test(NAME test_x509_corpus COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/x509/corpus.py
      --reader $<TARGET_FILE:test_x509_reader> --corpus ${TINY_CRYPTO_TEST_TLV_CORPUS}/x509)
    add_test(NAME test_x509_malformed COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/x509/synthetic.py
      --spki-reader $<TARGET_FILE:test_piv_object_reader>
      --reader $<TARGET_FILE:test_x509_reader> --corpus ${TINY_CRYPTO_TEST_TLV_CORPUS}/x509/synthetic)
    add_test(NAME test_x509_crl_corpus COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/x509/crl_corpus.py
      --reader $<TARGET_FILE:test_x509_crl> --corpus ${TINY_CRYPTO_TEST_TLV_CORPUS}/x509/synthetic
      --reference-corpus ${TINY_CRYPTO_TEST_TLV_CORPUS}/x509)
    add_test(NAME test_x509_path_corpus COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/x509/path_corpus.py
      --reader $<TARGET_FILE:test_x509_path_corpus_reader> --corpus ${TINY_CRYPTO_TEST_TLV_CORPUS}/x509)
    add_test(NAME test_x509_pkits_corpus COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/x509/pkits_corpus.py
      --reader $<TARGET_FILE:test_x509_path_corpus_reader>
      --corpus ${TINY_CRYPTO_TEST_TLV_CORPUS}/x509/nist/pkits)
    add_test(NAME test_piv_corpus COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/piv/corpus.py
      --reader $<TARGET_FILE:test_piv_object_reader> --corpus ${TINY_CRYPTO_TEST_TLV_CORPUS}/piv)
    add_test(NAME test_cms_corpus COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/cms/corpus.py
      --reader $<TARGET_FILE:test_cms_corpus_reader> --corpus ${TINY_CRYPTO_TEST_TLV_CORPUS}/piv)
  endif()
  set(TINY_CRYPTO_TEST_TLV_MBEDTLS_SUITE
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/tlv/test_suite_asn1parse.data" CACHE FILEPATH
    "External ASN.1 test data file")
  if(TINY_CRYPTO_TEST_FULL)
    add_test(NAME test_full_requirements COMMAND ${CMAKE_COMMAND}
      -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}
      -DBINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}/full-requirements
      -DC_COMPILER=${CMAKE_C_COMPILER} -DCXX_COMPILER=${CMAKE_CXX_COMPILER}
      -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/full_requirements.cmake)
    set_tests_properties(test_full_requirements PROPERTIES LABELS extended)
    # Empty cache overrides must not turn a full run into a partial one.
    foreach(option IN ITEMS TINY_CRYPTO_TEST_WYCHEPROOF_DIR TINY_CRYPTO_TEST_EC_CAVP_DIR
        TINY_CRYPTO_TEST_ECDSA_DSS_DIR TINY_CRYPTO_TEST_RSA_DSS_DIR
        TINY_CRYPTO_TEST_UNICODE_DIR TINY_CRYPTO_TEST_TLV_CORPUS)
      if(NOT IS_DIRECTORY "${${option}}")
        message(FATAL_ERROR "Full tests require ${option} to name a corpus directory")
      endif()
    endforeach()
    foreach(folder IN ITEMS x509 x509/nist/pkits x509/synthetic piv/vci_trust_anchors eac/cvc)
      if(NOT IS_DIRECTORY "${TINY_CRYPTO_TEST_TLV_CORPUS}/${folder}")
        message(FATAL_ERROR "Full tests require ${folder} under TINY_CRYPTO_TEST_TLV_CORPUS")
      endif()
    endforeach()
    if(NOT EXISTS "${TINY_CRYPTO_TEST_TLV_MBEDTLS_SUITE}")
      message(FATAL_ERROR "Full tests require TINY_CRYPTO_TEST_TLV_MBEDTLS_SUITE")
    endif()
  endif()
  if(TINY_CRYPTO_TEST_TLV_MBEDTLS_SUITE AND Python3_Interpreter_FOUND)
    add_test(NAME test_tlv_external_lengths COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/tlv/corpus.py
      --reader $<TARGET_FILE:test_tlv_corpus_reader> --mbedtls-suite ${TINY_CRYPTO_TEST_TLV_MBEDTLS_SUITE})
  endif()
  if(TINY_CRYPTO_TEST_TLV_CORPUS AND Python3_Interpreter_FOUND)
    add_test(NAME test_tlv_corpus COMMAND ${Python3_EXECUTABLE}
      ${CMAKE_CURRENT_SOURCE_DIR}/tests/tlv/corpus.py
      --reader $<TARGET_FILE:test_tlv_corpus_reader> --corpus ${TINY_CRYPTO_TEST_TLV_CORPUS})
  endif()
  if(tc_build_cpp_tests)
    foreach(small 0 1)
      tc_add_linked_test(test_cpp_rsa_${small} tiny-crypto-c-test-rsa-${small}
        tests/cpp/rsa.cpp tests/cpp/main.cpp)
      target_include_directories(test_cpp_rsa_${small} PRIVATE tests/support)
      if(TINY_CRYPTO_TEST_OPENSSL)
        tc_add_linked_test(test_cpp_rsa_openssl_${small} tiny-crypto-c-test
          tests/cpp/rsa_openssl.cpp tests/cpp/main.cpp ${tc_rsa_sources})
        target_compile_definitions(test_cpp_rsa_openssl_${small} PRIVATE TC_ENABLE_RSA=1 TC_RSA_ENABLE_1024=1 TC_RSA_SMALL=${small})
        target_include_directories(test_cpp_rsa_openssl_${small} PRIVATE tests/support)
        target_link_libraries(test_cpp_rsa_openssl_${small} PRIVATE OpenSSL::Crypto)
        set_property(TARGET test_cpp_rsa_openssl_${small} PROPERTY NO_SYSTEM_FROM_IMPORTED TRUE)
      endif()
    endforeach()
    foreach(pair "sskdf;sskdf" "aes_dynamic;aes-dynamic" "ec;ec-rfc6979" "piv_sm;piv-sm")
      list(GET pair 0 name)
      list(GET pair 1 library)
      tc_add_linked_test(test_cpp_${name} tiny-crypto-c-test-${library}
        tests/cpp/${name}.cpp tests/cpp/main.cpp)
      target_include_directories(test_cpp_${name} PRIVATE tests/support)
    endforeach()
    tc_sm_fixture_header(test_cpp_piv_sm)
    foreach(suite cs2 cs7)
      tc_add_linked_test(test_cpp_piv_sm_${suite} tiny-crypto-c-test-piv-sm-${suite}
        tests/cpp/piv_sm.cpp tests/cpp/main.cpp)
      target_include_directories(test_cpp_piv_sm_${suite} PRIVATE tests/support)
      tc_sm_fixture_header(test_cpp_piv_sm_${suite})
    endforeach()
    tc_add_linked_test(test_cpp_tlv tiny-crypto-c-test-tlv-full tests/cpp/tlv.cpp tests/cpp/main.cpp)
    tc_add_linked_test(test_cpp_apdu tiny-crypto-c-test-apdu tests/cpp/apdu.cpp tests/cpp/main.cpp)
    tc_add_linked_test(test_cpp_piv_command tiny-crypto-c-test-piv-command
      tests/cpp/piv_command.cpp tests/cpp/main.cpp)
    tc_add_linked_test(test_cpp_piv_catalog tiny-crypto-c-test-piv-command
      tests/cpp/piv_catalog.cpp tests/cpp/main.cpp)
    target_include_directories(test_cpp_piv_catalog PRIVATE tests/support)
    tc_add_linked_test(test_cpp_piv_key_proof tiny-crypto-c-test-pki-native
      tests/cpp/piv_key_proof.cpp ${tc_card_simulator_sources} tests/support/cavp.c
      tests/support/munit.c tests/cpp/main.cpp)
    target_include_directories(test_cpp_piv_key_proof PRIVATE tests/support)
    target_compile_definitions(test_cpp_piv_key_proof PRIVATE
      TC_CARD_FIXTURE_DIR="${PROJECT_SOURCE_DIR}/tests/vectors/piv/sm_captures/fixtures")
    foreach(reader piv_card_check piv_objects cms x509_validation lds)
      tc_add_linked_test(test_cpp_${reader} tiny-crypto-c-test-pki-native
        tests/cpp/${reader}.cpp tests/cpp/main.cpp)
      target_include_directories(test_cpp_${reader} PRIVATE tests/support)
    endforeach()
    target_compile_definitions(test_cpp_x509_validation PRIVATE
      TC_PKITS_ROOT="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/x509/nist/pkits")
    tc_add_linked_test(test_cpp_eac_cvc tiny-crypto-c-test-pki
      tests/cpp/eac_cvc.cpp tests/cpp/main.cpp)
    target_include_directories(test_cpp_eac_cvc PRIVATE tests/support)
    tc_add_linked_test(test_cpp_piv_sm_apdu tiny-crypto-c-test-piv-sm
      tests/cpp/piv_sm_apdu.cpp tests/support/sm_card.c tests/support/sm_card_session.c
      tests/cpp/main.cpp)
    target_include_directories(test_cpp_piv_sm_apdu PRIVATE tests/support)
    tc_sm_fixture_header(test_cpp_piv_sm_apdu)
    target_include_directories(test_cpp_piv_command PRIVATE tests/support)
    tc_add_linked_test(test_cpp_piv_vci tiny-crypto-c-test-piv-vci
      tests/cpp/piv_vci.cpp tests/support/sm_card.c tests/support/sm_card_session.c
      tests/cpp/main.cpp)
    target_include_directories(test_cpp_piv_vci PRIVATE tests/support)
    tc_sm_fixture_header(test_cpp_piv_vci)
    target_include_directories(test_cpp_apdu PRIVATE tests/support)
    target_include_directories(test_cpp_tlv PRIVATE tests/support)
  endif()
  option(TINY_CRYPTO_BUILD_FUZZERS "Build libFuzzer targets (Clang only)" OFF)
  if(TINY_CRYPTO_BUILD_FUZZERS)
    if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
      message(FATAL_ERROR "Fuzz targets require Clang with libFuzzer")
    endif()
    function(tc_add_fuzzer target)
      add_executable(${target} ${ARGN})
      target_include_directories(${target} PRIVATE src)
      target_compile_options(${target} PRIVATE -fsanitize=fuzzer,address,undefined
        -fno-omit-frame-pointer)
      target_link_options(${target} PRIVATE -fsanitize=fuzzer,address,undefined)
      tc_warnings(${target})
    endfunction()
    # Replay tests/fuzz/<name> and any listed fixture directories once without
    # mutation. Add each crash reproducer to tests/fuzz/<name> after the fix.
    function(tc_add_fuzz_regression name)
      add_test(NAME test_fuzz_${name}_regression COMMAND fuzz_${name} -runs=0
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/fuzz/${name} ${ARGN})
    endfunction()
    set(tc_vectors ${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors)

    get_target_property(gzip_fuzz_sources tiny-crypto-c-test-gzip SOURCES)
    get_target_property(gzip_fuzz_definitions tiny-crypto-c-test-gzip COMPILE_DEFINITIONS)
    tc_add_fuzzer(fuzz_gzip tests/gzip/fuzz.c ${gzip_fuzz_sources})
    target_compile_definitions(fuzz_gzip PRIVATE ${gzip_fuzz_definitions})
    tc_add_fuzz_regression(gzip)

    tc_add_fuzzer(fuzz_tlv tests/tlv/fuzz.c src/tlv.c src/tlv_walk.c src/der.c)
    target_compile_definitions(fuzz_tlv PRIVATE TC_ENABLE_TLV=1 TC_ENABLE_DER=1
      TC_TLV_ENABLE_BER=1 TC_TLV_ENABLE_STREAM=1)
    tc_add_fuzz_regression(tlv ${tc_vectors}/x509/rfc)

    get_target_property(pki_fuzz_sources tiny-crypto-c-test-pki SOURCES)
    get_target_property(pki_fuzz_definitions tiny-crypto-c-test-pki COMPILE_DEFINITIONS)
    list(REMOVE_ITEM pki_fuzz_definitions TC_ENABLE_SHA256=0)
    tc_add_fuzzer(fuzz_pki tests/x509/fuzz.c tests/support/x509_crl_harness.c ${tc_hash_sources}
      ${pki_fuzz_sources} src/x509_trust_anchor.c)
    target_compile_definitions(fuzz_pki PRIVATE ${pki_fuzz_definitions}
      TC_ENABLE_SHA256=1 TC_ENABLE_TRUST_ANCHOR_FORMAT=1)
    tc_add_fuzz_regression(pki ${tc_vectors}/x509/rfc ${tc_vectors}/twic/synthetic/legacy
      ${tc_vectors}/twic/synthetic/nexgen)

    get_target_property(ocsp_fuzz_sources tiny-crypto-c-test-pki-native SOURCES)
    get_target_property(ocsp_fuzz_definitions tiny-crypto-c-test-pki-native COMPILE_DEFINITIONS)
    tc_add_fuzzer(fuzz_ocsp tests/x509/fuzz_ocsp.c ${ocsp_fuzz_sources})
    target_include_directories(fuzz_ocsp PRIVATE tests/support)
    target_compile_definitions(fuzz_ocsp PRIVATE ${ocsp_fuzz_definitions}
      TC_OCSP_FUZZ_ROOT="${tc_vectors}/x509/ocsp/icam")
    tc_add_fuzz_regression(ocsp ${tc_vectors}/x509/ocsp/icam ${tc_vectors}/x509/ocsp/local
      ${tc_vectors}/x509/ocsp/sd33)

    # The PIV card stack on arbitrary card answers. Secured links use the
    # tools/sm_fixtures.py handshakes and the card model in tests/support.
    get_target_property(piv_apdu_fuzz_sources tiny-crypto-c-test-pki-native SOURCES)
    get_target_property(piv_apdu_fuzz_definitions tiny-crypto-c-test-pki-native
      COMPILE_DEFINITIONS)
    tc_add_fuzzer(fuzz_piv_apdu tests/piv/apdu_fuzz.c tests/support/sm_card.c
      tests/support/sm_card_session.c ${piv_apdu_fuzz_sources})
    target_include_directories(fuzz_piv_apdu PRIVATE tests/support)
    target_compile_definitions(fuzz_piv_apdu PRIVATE ${piv_apdu_fuzz_definitions})
    tc_sm_fixture_header(fuzz_piv_apdu)
    # Coverage feedback from wiping loops and the cipher, hash and
    # big-number rounds finds no new paths and dominates the run time, so
    # those sources stay without it.
    set(piv_apdu_ignorelist ${CMAKE_CURRENT_BINARY_DIR}/fuzz_piv_apdu_ignorelist.txt)
    file(WRITE ${piv_apdu_ignorelist} "src:*/src/common.c\nsrc:*/src/aes*.c\n"
      "src:*/src/mac_core.c\nsrc:*/src/block_modes.c\nsrc:*/src/hash*.c\nsrc:*/src/sha512.c\n"
      "src:*/src/ec.c\nsrc:*/src/rsa_*.c\n")
    target_compile_options(fuzz_piv_apdu PRIVATE
      -fsanitize-coverage-ignorelist=${piv_apdu_ignorelist})
    tc_add_fuzz_regression(piv_apdu ${tc_vectors}/piv/sd33/card01)

    tc_add_fuzzer(fuzz_twic tests/twic/fuzz.c src/common.c src/tlv.c src/tlv_walk.c src/der.c
      src/credential_text_internal.c src/twic_ccl.c src/snapshot.c src/aamva.c src/twic_tpk.c)
    target_compile_definitions(fuzz_twic PRIVATE TC_ENABLE_TLV=1 TC_ENABLE_DER=1
      TC_ENABLE_TWIC_CCL=1 TC_ENABLE_AAMVA=1 TC_ENABLE_TWIC_TPK=1
      TC_ENABLE_AES=0 TC_ENABLE_SHA256=0)
    tc_add_fuzz_regression(twic ${tc_vectors}/twic/synthetic/legacy)
  endif()

  tc_add_c_test(test_kmac tiny-crypto-c-test tests/kmac/test.c)
  tc_add_c_test(test_kmac_acvp tiny-crypto-c-test tests/kmac/acvp.c)
  # KMAC alone, without the SHA and AES cores of the full test library.
  tc_add_test_library(tiny-crypto-c-test-kmac-only src/common.c src/kmac.c)
  target_compile_definitions(tiny-crypto-c-test-kmac-only PUBLIC
    TC_ENABLE_KMAC256=1 TC_ENABLE_AES=0 TC_ENABLE_SHA256=0)
  tc_add_c_test(test_kmac_only tiny-crypto-c-test-kmac-only tests/kmac/test.c)
  tc_add_test_library(tiny-crypto-c-test-kmac-table src/common.c src/kmac.c)
  target_compile_definitions(tiny-crypto-c-test-kmac-table PUBLIC
    TC_ENABLE_KMAC256=1 TC_ENABLE_AES=0 TC_ENABLE_SHA256=0
    TC_KMAC_KECCAK_MODE=TC_KMAC_KECCAK_MODE_TABLE)
  tc_add_c_test(test_kmac_table tiny-crypto-c-test-kmac-table tests/kmac/test.c)
  tc_add_c_test(test_kmac_acvp_table tiny-crypto-c-test-kmac-table tests/kmac/acvp.c)
  foreach(target test_kmac_acvp test_kmac_acvp_table)
    target_compile_definitions(${target} PRIVATE
      KMAC_ACVP_FILE="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/kmac/kmac256.tsv")
  endforeach()
  if(TINY_CRYPTO_TEST_WYCHEPROOF_DIR)
    add_test(NAME test_wycheproof_kmac
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/wycheproof.py
        --vectors ${TINY_CRYPTO_TEST_WYCHEPROOF_DIR}
        --kmac-reader $<TARGET_FILE:test_kmac> --kmac-reader $<TARGET_FILE:test_kmac_only>
        --kmac-reader $<TARGET_FILE:test_kmac_table>)
    add_test(NAME test_wycheproof_dynamic_cmac
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/wycheproof.py
        --vectors ${TINY_CRYPTO_TEST_WYCHEPROOF_DIR}
        --cmac-reader $<TARGET_FILE:test_aes_dynamic>)
    add_test(NAME test_wycheproof_hmac
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/wycheproof.py
        --vectors ${TINY_CRYPTO_TEST_WYCHEPROOF_DIR}
        --hmac-reader $<TARGET_FILE:test_hash>)
  endif()

  tc_add_c_test(test_hash tiny-crypto-c-test
    tests/hash/test.c tests/hash/hmac_test.c tests/hash/cavp.c)
  target_include_directories(test_hash PRIVATE tests/hash)
  target_compile_definitions(test_hash PRIVATE
    CAVP_VECTOR_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/hash/cavp"
    HMAC_WYCHEPROOF_DIR="${tc_wycheproof_vectors}")

  function(tc_add_aes_test target library)
    tc_add_c_test(${target} ${library} tests/aes/test.c tests/aes/cavp.c
      tests/aes/eax_test.c tests/aes/siv_test.c tests/aes/cmac_test.c tests/aes/kw_test.c)
    target_include_directories(${target} PRIVATE tests/aes)
    target_compile_definitions(${target} PRIVATE
      CAVP_VECTOR_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/aes/cavp"
      EAX_VECTOR_FILE="${tc_wycheproof_vectors}/aes_eax_test.json"
      SIV_VECTOR_FILE="${tc_wycheproof_vectors}/aead_aes_siv_cmac_test.json"
      CMAC_WYCHEPROOF_FILE="${tc_wycheproof_vectors}/aes_cmac_test.json"
      CMAC_CAVP_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/aes/cmac"
      KW_CAVP_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/aes/kw")
  endfunction()

  tc_add_aes_test(test_aes tiny-crypto-c-test)
  tc_add_c_test(test_mac_core tiny-crypto-c-test tests/aes/mac_core.c)
  tc_add_aes_test(test_aes_192 tiny-crypto-c-test-aes192)
  tc_add_aes_test(test_aes_256 tiny-crypto-c-test-aes256)
  tc_add_aes_test(test_aes_packed tiny-crypto-c-test-aes-packed)
  tc_add_aes_test(test_aes_runtime_words tiny-crypto-c-test-aes-runtime-words)
  tc_add_c_test(test_aes_runtime_words_sbox tiny-crypto-c-test-aes-runtime-words
    tests/aes/runtime_sbox_test.c)

  tc_add_c_test(test_des tiny-crypto-c-test
    tests/des/test.c tests/des/test_edge_vectors.c)
  target_include_directories(test_des PRIVATE tests/des)
  target_compile_definitions(test_des PRIVATE
    CAVP_VECTOR_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/des/cavp")
  tc_add_c_test(test_des_fast tiny-crypto-c-test-des-fast
    tests/des/test.c tests/des/test_edge_vectors.c)
  target_include_directories(test_des_fast PRIVATE tests/des)
  target_compile_definitions(test_des_fast PRIVATE
    CAVP_VECTOR_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/des/cavp")

  if(TINY_CRYPTO_TEST_FULL)
    tc_add_test_library(tiny-crypto-c-test-des-cmac-cavp
      src/common.c ${tc_des_sources})
    target_compile_definitions(tiny-crypto-c-test-des-cmac-cavp PUBLIC
      TC_ENABLE_AES=0 TC_ENABLE_SHA256=0 TC_ENABLE_DES=1
      TC_DES_ENABLE_TDES=1 TC_DES_ENABLE_CMAC=1 TC_DES_REJECT_WEAK_KEYS=0)
    tc_add_c_test(test_des_cmac_cavp tiny-crypto-c-test-des-cmac-cavp
      tests/des/cmac_cavp.c)
    target_compile_definitions(test_des_cmac_cavp PRIVATE
      CMAC_TDES_CAVP_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/des/cmac")
    tc_add_c_test(test_des_cmac_cavp_fast tiny-crypto-c-test-des-fast
      tests/des/cmac_cavp.c)
    target_compile_definitions(test_des_cmac_cavp_fast PRIVATE
      CMAC_TDES_CAVP_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/des/cmac")
    add_executable(test_des_cavp
      tests/des/cavp_main.c tests/des/cavp.c
      tests/support/cavp.c tests/support/munit.c)
    target_link_libraries(test_des_cavp PRIVATE tiny-crypto-c-test)
    target_include_directories(test_des_cavp PRIVATE tests/support tests/des)
    target_compile_definitions(test_des_cavp PRIVATE
      CAVP_VECTOR_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/des/cavp")
    tc_warnings(test_des_cavp)
    tc_use_test_sanitizers(test_des_cavp)
    foreach(group kat mmt mct-ecb mct-cbc mct-cfb1 mct-cfb8 mct-cfb64 mct-ofb)
      tc_register_munit(test_des_cavp_${group} test_des_cavp /tiny-des-cavp/${group})
    endforeach()
    add_executable(test_des_cavp_fast
      tests/des/cavp_main.c tests/des/cavp.c
      tests/support/cavp.c tests/support/munit.c)
    target_link_libraries(test_des_cavp_fast PRIVATE tiny-crypto-c-test-des-fast)
    target_include_directories(test_des_cavp_fast PRIVATE tests/support tests/des)
    target_compile_definitions(test_des_cavp_fast PRIVATE
      CAVP_VECTOR_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/des/cavp")
    tc_warnings(test_des_cavp_fast)
    tc_use_test_sanitizers(test_des_cavp_fast)
    foreach(group kat mmt mct-ecb mct-cbc mct-cfb1 mct-cfb8 mct-cfb64 mct-ofb)
      tc_register_munit(test_des_cavp_fast_${group} test_des_cavp_fast /tiny-des-cavp/${group})
    endforeach()
  endif()

  # One KDF binary per AES key size: each runs the AES-CMAC CAVP sections for
  # its key size, and the 128-bit binary also runs every non-AES PRF section.
  function(tc_add_kdf_test target library)
    tc_add_c_test(${target} ${library}
      tests/kdf/test.c tests/kdf/kbkdf_test.c tests/kdf/cavp.c)
    target_include_directories(${target} PRIVATE tests/kdf)
    target_compile_definitions(${target} PRIVATE
      KDF_CAVP_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/kdf/cavp")
  endfunction()

  tc_add_kdf_test(test_kdf tiny-crypto-c-test)
  tc_add_c_test(test_an10922 tiny-crypto-c-test tests/an10922/test.c)
  tc_add_c_test(test_scp tiny-crypto-c-test tests/scp/test.c)
  tc_add_c_test(test_scp_tdea tiny-crypto-c-test tests/scp/tdea_test.c)
  tc_add_c_test(test_scp11 tiny-crypto-c-test tests/scp/scp11_test.c)
  if(TINY_CRYPTO_TEST_FULL)
    # Compile the library and callers with identical role selections. Each
    # endpoint has to match its own transcript without linking its peer.
    get_target_property(scp_definitions tiny-crypto-c-test INTERFACE_COMPILE_DEFINITIONS)
    foreach(role IN ITEMS host card)
      set(channel_library tiny-crypto-c-test-scp-${role})
      tc_add_test_library(${channel_library} src/common.c src/ec.c ${tc_aes_sources}
        ${tc_des_sources} ${tc_hash_sources} src/kdf.c src/scp.c src/scp_tdea.c
        src/scp02.c src/scp03.c src/scp_aes_message.c src/scp11.c
        src/tlv.c src/tlv_walk.c src/tlv_write.c src/der.c src/hash_info.c)
      target_compile_definitions(${channel_library} PUBLIC ${scp_definitions}
        TC_SCP02_ENABLE_HOST=$<STREQUAL:${role},host> TC_SCP02_ENABLE_CARD=$<STREQUAL:${role},card>
        TC_SCP03_ENABLE_HOST=$<STREQUAL:${role},host> TC_SCP03_ENABLE_CARD=$<STREQUAL:${role},card>
        TC_SCP11_ENABLE_HOST=$<STREQUAL:${role},host> TC_SCP11_ENABLE_CARD=$<STREQUAL:${role},card>)
      tc_add_c_test(test_scp_${role} ${channel_library} tests/scp/test.c)
      tc_add_c_test(test_scp11_${role} ${channel_library} tests/scp/scp11_test.c)
    endforeach()
  endif()
  tc_add_c_test(test_osdp_sc tiny-crypto-c-test tests/test_osdp_sc.c)
  tc_add_linked_test(test_osdp_sc_exchange_example tiny-crypto-c-test examples/osdp_sc_exchange.c)
  tc_add_linked_test(test_scp03_exchange_example tiny-crypto-c-test examples/scp03_exchange.c)
  tc_add_kdf_test(test_kdf_192 tiny-crypto-c-test-aes192)
  tc_add_kdf_test(test_kdf_256 tiny-crypto-c-test-aes256)
  tc_add_c_test(test_pbkdf2 tiny-crypto-c-test tests/kdf/pbkdf2_test.c)
  tc_add_c_test(test_blake2 tiny-crypto-c-test tests/blake2/test.c)
  if(TINY_CRYPTO_TEST_FULL)
    target_compile_definitions(test_blake2 PRIVATE
      TC_BLAKE2_KAT_DIR="${PROJECT_SOURCE_DIR}/tests/vectors/blake2")
  endif()
  tc_add_c_test(test_stream tiny-crypto-c-test tests/stream/test.c)
  tc_add_c_test(test_hkdf tiny-crypto-c-test tests/kdf/hkdf_test.c)
  target_include_directories(test_hkdf PRIVATE tests/kdf)
  tc_add_linked_test(test_hkdf_example tiny-crypto-c-test examples/hkdf.c)
  tc_add_linked_test(test_aes_kw_example tiny-crypto-c-test examples/aes_kw.c)
  if(Python3_Interpreter_FOUND)
    tc_add_test_executable(test_hkdf_reader tests/kdf/hkdf_reader.c
      tests/support/cavp.c tests/support/munit.c)
    target_link_libraries(test_hkdf_reader PRIVATE tiny-crypto-c-test)
    target_include_directories(test_hkdf_reader PRIVATE tests/support)
    add_test(NAME test_hkdf_wycheproof
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/kdf/hkdf_wycheproof.py
        $<TARGET_FILE:test_hkdf_reader>
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/wycheproof/testvectors_v1)
    set_tests_properties(test_hkdf_wycheproof PROPERTIES LABELS extended)
    add_test(NAME test_hkdf_acvp
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/kdf/hkdf_acvp.py
        $<TARGET_FILE:test_hkdf_reader>
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/kdf/acvp_hkdf)
    set_tests_properties(test_hkdf_acvp PROPERTIES LABELS extended)
    add_test(NAME test_pbkdf2_acvp
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/kdf/pbkdf2_acvp.py
        $<TARGET_FILE:test_pbkdf2>
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/kdf/acvp_pbkdf)
    set_tests_properties(test_pbkdf2_acvp PROPERTIES LABELS extended)
  endif()

  tc_add_c_test(test_des_weak_keys_allowed tiny-crypto-c-test
    tests/des/weak_keys_test.c)
  tc_add_c_test(test_des_weak_keys_rejected tiny-crypto-c-test-des-reject-weak
    tests/des/weak_keys_test.c)

  tc_add_c_test(test_default_profile tiny-crypto-c
    tests/default_profile.c)

  tc_add_c_test(test_aes_runtime_sbox tiny-crypto-c-test-aes-runtime-sbox
    tests/aes/runtime_sbox_test.c)

  foreach(ghash_mode 1 2 3 4)
    tc_add_c_test(test_aes_gcm_${ghash_mode}
      tiny-crypto-c-test-gcm-${ghash_mode} tests/aes/gcm_profile_test.c
      tests/aes/gcm_hardware_stub.c)
  endforeach()

  # C++ wrapper suites use the vendored doctest header (tests/support/doctest.h)
  # with one shared main so each binary supports doctest's filters and reporters.
  if(tc_build_cpp_tests)
    tc_add_test_library(tiny-crypto-c-test-credentials
      src/aamva.c src/credential_text_internal.c src/fascn.c src/crc.c
      src/twic_uuid.c src/twic_tpk.c src/twic_cipher.c)
    target_link_libraries(tiny-crypto-c-test-credentials PUBLIC tiny-crypto-c-test)
    target_compile_definitions(tiny-crypto-c-test-credentials PUBLIC
      TC_ENABLE_AAMVA=1 TC_ENABLE_FASCN=1 TC_ENABLE_TWIC_UUID=1
      TC_ENABLE_TWIC_TPK=1 TC_ENABLE_TWIC_OBJECT_CRYPTO=1)
    tc_add_linked_test(test_cpp_credentials tiny-crypto-c-test-credentials
      tests/cpp/credentials.cpp tests/cpp/main.cpp)
    target_include_directories(test_cpp_credentials PRIVATE tests/support)
    foreach(algorithm hash aes des kdf kmac pbkdf2 blake2 stream)
      tc_add_linked_test(test_cpp_${algorithm} tiny-crypto-c-test
        tests/cpp/${algorithm}.cpp tests/cpp/main.cpp)
      target_include_directories(test_cpp_${algorithm} PRIVATE
        tests/support tests/${algorithm})
    endforeach()
    foreach(protocol scp_tdea scp03 scp11 osdp_sc)
      tc_add_linked_test(test_cpp_${protocol} tiny-crypto-c-test
        tests/cpp/${protocol}.cpp tests/cpp/main.cpp)
      target_include_directories(test_cpp_${protocol} PRIVATE tests/support)
    endforeach()
    target_sources(test_cpp_scp11 PRIVATE tests/cpp/scp11_certificates.cpp)
    tc_add_linked_test(test_cpp_hkdf tiny-crypto-c-test
      tests/cpp/hkdf.cpp tests/cpp/main.cpp)
    target_include_directories(test_cpp_hkdf PRIVATE tests/support)
    tc_add_linked_test(test_cpp_aes_kw tiny-crypto-c-test
      tests/cpp/aes_kw.cpp tests/cpp/main.cpp)
    target_include_directories(test_cpp_aes_kw PRIVATE tests/support)
    tc_add_linked_test(test_cpp_drbg tiny-crypto-c-test-drbg
      tests/cpp/drbg.cpp tests/cpp/main.cpp)
    target_include_directories(test_cpp_drbg PRIVATE tests/support)

    foreach(key_bits 192 256)
      foreach(algorithm aes kdf)
        tc_add_linked_test(test_cpp_${algorithm}_${key_bits}
          tiny-crypto-c-test-aes${key_bits}
          tests/cpp/${algorithm}.cpp tests/cpp/main.cpp)
        target_include_directories(test_cpp_${algorithm}_${key_bits} PRIVATE
          tests/support tests/${algorithm})
      endforeach()
    endforeach()
  endif()

  # Compile both umbrellas with each feature family's smallest legal profile.
  # This catches accidental feature coupling and keeps their C API surface equal.
  foreach(header_profile rsa tlv apdu piv_command aamva fascn twic_uuid twic_tpk twic_object hkdf aes_kw
      piv_oids x509 key_challenge x509_path x509_revocation x509_ocsp cms cms_readers cms_content cms_validation piv_objects credential piv_cvc piv_chuid
      piv_sm piv_sm_apdu piv_vci piv_catalog piv_key_proof piv_card_certificate piv_card_check twic_ccl)
    set(header_profile_definitions TC_ENABLE_AES=0 TC_ENABLE_SHA256=0)
    if(header_profile STREQUAL "hkdf")
      list(REMOVE_ITEM header_profile_definitions TC_ENABLE_SHA256=0)
      list(APPEND header_profile_definitions
        TC_ENABLE_SHA256=1 TC_ENABLE_HMAC=1 TC_ENABLE_HKDF=1 TC_ENABLE_KDF=0
        TC_TEST_HEADER_HKDF=1)
    elseif(header_profile STREQUAL "aes_kw")
      list(REMOVE_ITEM header_profile_definitions TC_ENABLE_AES=0)
      list(APPEND header_profile_definitions
        TC_ENABLE_AES=1 TC_AES_ENABLE_CTR=0 TC_AES_ENABLE_KW=1 TC_TEST_HEADER_AES_KW=1)
    elseif(header_profile STREQUAL "rsa")
      list(APPEND header_profile_definitions TC_ENABLE_RSA=1 TC_RSA_ENABLE_1024=1 TC_TEST_HEADER_RSA=1)
    elseif(header_profile STREQUAL "tlv")
      list(APPEND header_profile_definitions TC_ENABLE_TLV=1 TC_TEST_HEADER_TLV=1)
    elseif(header_profile STREQUAL "apdu")
      list(APPEND header_profile_definitions TC_ENABLE_APDU=1 TC_TEST_HEADER_APDU=1)
    elseif(header_profile STREQUAL "piv_command")
      list(APPEND header_profile_definitions TC_ENABLE_APDU=1 TC_ENABLE_TLV=1
        TC_ENABLE_PIV_COMMAND=1 TC_ENABLE_TWIC=1 TC_TEST_HEADER_PIV_COMMAND=1)
    elseif(header_profile STREQUAL "piv_catalog")
      list(APPEND header_profile_definitions TC_ENABLE_APDU=1 TC_ENABLE_TLV=1
        TC_ENABLE_PIV_COMMAND=1 TC_ENABLE_TWIC=1 TC_ENABLE_PIV_CATALOG=1 TC_TEST_HEADER_PIV_CATALOG=1)
    elseif(header_profile STREQUAL "piv_key_proof")
      list(APPEND header_profile_definitions TC_ENABLE_APDU=1 TC_ENABLE_TLV=1 TC_ENABLE_DER=1
        TC_ENABLE_X509=1 TC_ENABLE_KEY_CHALLENGE=1 TC_ENABLE_PIV_COMMAND=1 TC_ENABLE_TWIC=1
        TC_ENABLE_PIV_KEY_PROOF=1 TC_TEST_HEADER_PIV_KEY_PROOF=1)
    elseif(header_profile STREQUAL "piv_card_certificate")
      list(APPEND header_profile_definitions TC_ENABLE_TLV=1 TC_TLV_ENABLE_BER=1 TC_ENABLE_DER=1
        TC_ENABLE_FASCN=1 TC_ENABLE_PIV_OIDS=1 TC_ENABLE_X509=1 TC_ENABLE_X509_PATH=1
        TC_ENABLE_X509_REVOCATION=1 TC_ENABLE_CMS=1 TC_ENABLE_CMS_VALIDATION=1
        TC_ENABLE_PIV_CERTIFICATE_IDENTITY=1 TC_ENABLE_PIV_CARD_CERTIFICATE_VALIDATION=1
        TC_TEST_HEADER_PIV_CARD_CHECK=1)
    elseif(header_profile STREQUAL "piv_card_check")
      list(APPEND header_profile_definitions TC_ENABLE_APDU=1 TC_ENABLE_TLV=1 TC_ENABLE_DER=1
        TC_TLV_ENABLE_BER=1 TC_ENABLE_X509=1 TC_ENABLE_PIV_OIDS=1 TC_ENABLE_X509_PATH=1
        TC_ENABLE_X509_REVOCATION=1 TC_ENABLE_CMS=1 TC_ENABLE_CMS_VALIDATION=1 TC_ENABLE_FASCN=1
        TC_ENABLE_TWIC_UUID=1 TC_ENABLE_PIV_OBJECTS=1 TC_ENABLE_TWIC=1 TC_ENABLE_PIV_CHUID=1 TC_ENABLE_CREDENTIAL=1
        TC_ENABLE_PIV_COMMAND=1 TC_ENABLE_TWIC=1 TC_ENABLE_PIV_CATALOG=1 TC_ENABLE_GZIP=1
        TC_ENABLE_PIV_CARD_CHECK=1 TC_TEST_HEADER_PIV_CARD_CHECK=1)
    elseif(header_profile STREQUAL "aamva")
      list(APPEND header_profile_definitions TC_ENABLE_AAMVA=1 TC_TEST_HEADER_AAMVA=1)
    elseif(header_profile STREQUAL "fascn")
      list(APPEND header_profile_definitions TC_ENABLE_FASCN=1 TC_TEST_HEADER_FASCN=1)
    elseif(header_profile STREQUAL "twic_uuid")
      list(APPEND header_profile_definitions
        TC_ENABLE_FASCN=1 TC_ENABLE_TWIC_UUID=1 TC_TEST_HEADER_TWIC_UUID=1)
    elseif(header_profile STREQUAL "twic_tpk")
      list(APPEND header_profile_definitions
        TC_ENABLE_TLV=1 TC_ENABLE_TWIC_TPK=1 TC_TEST_HEADER_TWIC_TPK=1)
    elseif(header_profile STREQUAL "twic_object")
      list(REMOVE_ITEM header_profile_definitions TC_ENABLE_AES=0)
      list(APPEND header_profile_definitions
        TC_ENABLE_AES=1 TC_AES_ENABLE_ECB=1 TC_ENABLE_TWIC_OBJECT_CRYPTO=1
        TC_TEST_HEADER_TWIC_TPK=1)
    elseif(header_profile STREQUAL "piv_oids")
      list(APPEND header_profile_definitions
        TC_ENABLE_PIV_OIDS=1 TC_TEST_HEADER_PIV_OIDS=1)
    elseif(header_profile STREQUAL "x509")
      list(APPEND header_profile_definitions
        TC_ENABLE_TLV=1 TC_ENABLE_DER=1 TC_ENABLE_X509=1 TC_TEST_HEADER_X509=1)
    elseif(header_profile STREQUAL "key_challenge")
      list(APPEND header_profile_definitions
        TC_ENABLE_TLV=1 TC_ENABLE_DER=1 TC_ENABLE_X509=1
        TC_ENABLE_KEY_CHALLENGE=1 TC_TEST_HEADER_KEY_CHALLENGE=1)
    elseif(header_profile STREQUAL "x509_path")
      list(APPEND header_profile_definitions
        TC_ENABLE_TLV=1 TC_ENABLE_DER=1 TC_ENABLE_X509=1 TC_ENABLE_X509_PATH=1
        TC_TEST_HEADER_X509_PATH=1)
    elseif(header_profile STREQUAL "x509_revocation")
      list(APPEND header_profile_definitions
        TC_ENABLE_TLV=1 TC_ENABLE_DER=1 TC_ENABLE_X509=1 TC_ENABLE_X509_PATH=1
        TC_ENABLE_X509_REVOCATION=1 TC_TEST_HEADER_X509_REVOCATION=1)
    elseif(header_profile STREQUAL "x509_ocsp")
      list(REMOVE_ITEM header_profile_definitions TC_ENABLE_SHA256=0)
      list(APPEND header_profile_definitions
        TC_ENABLE_TLV=1 TC_ENABLE_DER=1 TC_ENABLE_X509=1 TC_ENABLE_X509_PATH=1
        TC_ENABLE_SHA1=1 TC_ENABLE_SHA256=1 TC_ENABLE_X509_OCSP=1 TC_TEST_HEADER_X509_OCSP=1)
    elseif(header_profile STREQUAL "cms")
      list(APPEND header_profile_definitions
        TC_ENABLE_TLV=1 TC_ENABLE_DER=1 TC_TLV_ENABLE_BER=1 TC_ENABLE_X509=1 TC_ENABLE_PIV_OIDS=1
        TC_ENABLE_CMS=1 TC_TEST_HEADER_CMS=1)
    elseif(header_profile STREQUAL "cms_readers")
      list(APPEND header_profile_definitions
        TC_ENABLE_TLV=1 TC_ENABLE_DER=1 TC_ENABLE_CMS_SIGNED_DATA_DER=1
        TC_ENABLE_CMS_SIGNERS_DER=1 TC_ENABLE_CMS_ATTRIBUTES_DER=1
        TC_TEST_HEADER_CMS=1 TC_TEST_HEADER_CMS_READERS=1)
    elseif(header_profile STREQUAL "cms_content")
      list(REMOVE_ITEM header_profile_definitions TC_ENABLE_SHA256=0)
      list(APPEND header_profile_definitions
        TC_ENABLE_TLV=1 TC_ENABLE_DER=1 TC_ENABLE_SHA256=1 TC_ENABLE_CMS_SIGNER_VERIFY_CONTENT=1
        TC_TEST_HEADER_CMS=1 TC_TEST_HEADER_CMS_CONTENT=1)
    elseif(header_profile STREQUAL "cms_validation")
      list(APPEND header_profile_definitions
        TC_ENABLE_TLV=1 TC_ENABLE_DER=1 TC_TLV_ENABLE_BER=1 TC_ENABLE_X509=1 TC_ENABLE_PIV_OIDS=1
        TC_ENABLE_X509_PATH=1 TC_ENABLE_X509_REVOCATION=1 TC_ENABLE_CMS=1
        TC_ENABLE_CMS_VALIDATION=1 TC_TEST_HEADER_CMS_VALIDATION=1)
    elseif(header_profile STREQUAL "piv_objects")
      list(APPEND header_profile_definitions
        TC_ENABLE_TLV=1 TC_ENABLE_DER=1 TC_TLV_ENABLE_BER=1 TC_ENABLE_X509=1 TC_ENABLE_PIV_OIDS=1
        TC_ENABLE_CMS=1 TC_ENABLE_FASCN=1
        TC_ENABLE_TWIC_UUID=1 TC_ENABLE_PIV_OBJECTS=1 TC_ENABLE_TWIC=1 TC_TEST_HEADER_PIV_OBJECTS=1)
    elseif(header_profile STREQUAL "credential")
      list(APPEND header_profile_definitions
        TC_ENABLE_TLV=1 TC_ENABLE_DER=1 TC_TLV_ENABLE_BER=1 TC_ENABLE_X509=1 TC_ENABLE_PIV_OIDS=1 TC_ENABLE_X509_PATH=1
        TC_ENABLE_X509_REVOCATION=1 TC_ENABLE_CMS=1 TC_ENABLE_CMS_VALIDATION=1 TC_ENABLE_FASCN=1
        TC_ENABLE_TWIC_UUID=1 TC_ENABLE_PIV_OBJECTS=1 TC_ENABLE_TWIC=1 TC_ENABLE_PIV_CHUID=1
        TC_ENABLE_CREDENTIAL=1 TC_TEST_HEADER_CREDENTIAL=1)
    elseif(header_profile STREQUAL "piv_cvc")
      list(APPEND header_profile_definitions
        TC_ENABLE_TLV=1 TC_ENABLE_DER=1 TC_ENABLE_PIV_CVC=1 TC_TEST_HEADER_PIV_CVC=1)
    elseif(header_profile STREQUAL "piv_chuid")
      list(APPEND header_profile_definitions
        TC_ENABLE_TLV=1 TC_ENABLE_PIV_CHUID=1 TC_TEST_HEADER_PIV_CHUID=1)
    elseif(header_profile STREQUAL "piv_sm")
      list(REMOVE_ITEM header_profile_definitions TC_ENABLE_AES=0 TC_ENABLE_SHA256=0)
      list(APPEND header_profile_definitions
        TC_ENABLE_AES=1 TC_AES_ENABLE_DYNAMIC=1 TC_ENABLE_SHA256=1
        TC_ENABLE_SSKDF=1 TC_ENABLE_EC=1 TC_EC_ENABLE_P256=1
        TC_ENABLE_PIV_SM=0 TC_PIV_SM_ENABLE_RAW_CS2=1
        TC_TEST_HEADER_PIV_SM=1)
    elseif(header_profile STREQUAL "piv_sm_apdu")
      list(REMOVE_ITEM header_profile_definitions TC_ENABLE_AES=0 TC_ENABLE_SHA256=0)
      list(APPEND header_profile_definitions
        TC_ENABLE_AES=1 TC_AES_ENABLE_DYNAMIC=1 TC_ENABLE_SHA256=1
        TC_ENABLE_SSKDF=1 TC_ENABLE_EC=1 TC_EC_ENABLE_P256=1
        TC_ENABLE_PIV_SM=0 TC_PIV_SM_ENABLE_RAW_CS2=1
        TC_ENABLE_TLV=1 TC_ENABLE_DER=1 TC_ENABLE_PIV_CVC=1 TC_ENABLE_APDU=1
        TC_ENABLE_PIV_COMMAND=1 TC_ENABLE_TWIC=1 TC_ENABLE_PIV_SM_APDU=1 TC_TEST_HEADER_PIV_SM_APDU=1)
    elseif(header_profile STREQUAL "piv_vci")
      list(REMOVE_ITEM header_profile_definitions TC_ENABLE_AES=0 TC_ENABLE_SHA256=0)
      list(APPEND header_profile_definitions
        TC_ENABLE_AES=1 TC_AES_ENABLE_DYNAMIC=1 TC_ENABLE_SHA256=1
        TC_ENABLE_SSKDF=1 TC_ENABLE_EC=1 TC_EC_ENABLE_P256=1
        TC_ENABLE_PIV_SM=0 TC_PIV_SM_ENABLE_RAW_CS2=1
        TC_ENABLE_TLV=1 TC_ENABLE_DER=1 TC_ENABLE_PIV_CVC=1 TC_ENABLE_APDU=1
        TC_ENABLE_PIV_COMMAND=1 TC_ENABLE_TWIC=1 TC_ENABLE_PIV_SM_APDU=1 TC_TLV_ENABLE_BER=1 TC_ENABLE_X509=1
        TC_ENABLE_PIV_OIDS=1 TC_ENABLE_CMS=1 TC_ENABLE_FASCN=1 TC_ENABLE_TWIC_UUID=1
        TC_ENABLE_PIV_OBJECTS=1 TC_ENABLE_TWIC=1 TC_ENABLE_PIV_VCI=1 TC_TEST_HEADER_PIV_VCI=1)
    elseif(header_profile STREQUAL "twic_ccl")
      list(APPEND header_profile_definitions TC_ENABLE_TWIC_CCL=1 TC_TEST_HEADER_TWIC_CCL=1)
    endif()

    add_library(test_c_umbrella_${header_profile} OBJECT tests/headers/umbrella_compile.c)
    target_include_directories(test_c_umbrella_${header_profile} PRIVATE src)
    target_compile_definitions(test_c_umbrella_${header_profile} PRIVATE ${header_profile_definitions})
    tc_warnings(test_c_umbrella_${header_profile})

    add_library(test_cpp_umbrella_${header_profile} OBJECT tests/headers/umbrella_compile.cpp)
    target_include_directories(test_cpp_umbrella_${header_profile} PRIVATE src)
    target_compile_definitions(test_cpp_umbrella_${header_profile} PRIVATE ${header_profile_definitions})
    set_property(TARGET test_cpp_umbrella_${header_profile} PROPERTY CXX_STANDARD 11)
    tc_warnings(test_cpp_umbrella_${header_profile})
  endforeach()

  # Include feature headers directly with their features off. The probes fail
  # to compile when a header declares an API that the profile does not build.
  set(tc_feature_off_kdf
    TC_ENABLE_SHA256=1 TC_ENABLE_SHA384=1 TC_ENABLE_HMAC=1 TC_ENABLE_AES=1
    TC_AES_ENABLE_CMAC=1 TC_ENABLE_KDF=0 TC_ENABLE_SSKDF=0 TC_ENABLE_MD5=0)
  set(tc_feature_off_no_sha
    TC_ENABLE_SHA1=0 TC_ENABLE_SHA224=0 TC_ENABLE_SHA256=0 TC_ENABLE_SHA384=0
    TC_ENABLE_SHA512=0 TC_ENABLE_HMAC=0 TC_ENABLE_KDF=0 TC_ENABLE_SSKDF=0
    TC_ENABLE_MD5=0 TC_TEST_HEADER_NO_SHA=1)
  set(tc_feature_off_digest_operations
    TC_ENABLE_SHA256=1 TC_SHA256_PUBLIC_STREAM=0 TC_ENABLE_SHA384=1
    TC_SHA384_PUBLIC_ONESHOT=0 TC_TEST_HEADER_DIGEST_OPERATIONS=1)
  foreach(feature_profile kdf no_sha digest_operations)
    foreach(language c cpp)
      set(feature_target test_${language}_feature_off_${feature_profile})
      add_library(${feature_target} OBJECT tests/headers/feature_off.${language})
      target_include_directories(${feature_target} PRIVATE src)
      target_compile_definitions(${feature_target} PRIVATE
        ${tc_feature_off_${feature_profile}})
      tc_warnings(${feature_target})
    endforeach()
    set_property(TARGET test_cpp_feature_off_${feature_profile} PROPERTY CXX_STANDARD 11)
  endforeach()

  # header_compile.cpp instantiates every C++ wrapper. Both the C++17 object,
  # where TC_CPP_NODISCARD is [[nodiscard]], and the AVR object enable every
  # wrapper family and treat warnings as errors.
  set(tc_cpp_header_definitions ${tc_full_definitions} TC_AES_KEY_BITS=128
    TC_AES_ENABLE_EAX_PRIME=1 TC_AES_ENABLE_DYNAMIC=1 TC_ENABLE_MD5=1 TC_ENABLE_GZIP=1
    TC_ENABLE_DRBG=1 TC_DRBG_ENABLE_HMAC=1 TC_ENABLE_RSA=1 TC_RSA_ENABLE_1024=1 TC_ENABLE_TLV=1 TC_ENABLE_DER=1 TC_ENABLE_X509=1
    TC_ENABLE_PIV_CHUID=1 TC_ENABLE_PIV_CVC=1 TC_ENABLE_EAC_CVC=1 TC_ENABLE_PIV_SM=1
    TC_ENABLE_EC=1 TC_ENABLE_SSKDF=1 TC_ENABLE_APDU=1 TC_ENABLE_PIV_COMMAND=1 TC_ENABLE_TWIC=1
    TC_ENABLE_PIV_SM_APDU=1 TC_TLV_ENABLE_BER=1 TC_TLV_ENABLE_STREAM=1 TC_ENABLE_PIV_OIDS=1 TC_ENABLE_CMS=1
    TC_ENABLE_AAMVA=1 TC_ENABLE_FASCN=1 TC_ENABLE_TWIC_UUID=1 TC_ENABLE_PIV_OBJECTS=1 TC_ENABLE_TWIC=1 TC_ENABLE_PIV_VCI=1
    TC_ENABLE_PIV_CATALOG=1 TC_ENABLE_KEY_CHALLENGE=1 TC_ENABLE_PIV_KEY_PROOF=1 TC_ENABLE_TWIC_CCL=1
    TC_ENABLE_X509_CRL_READ=1 TC_ENABLE_X509_CRL_EXTENSIONS=1 TC_ENABLE_X509_CRL_INDEX=1)
  add_library(test_cpp_headers_cxx17 OBJECT tests/cpp/header_compile.cpp)
  target_include_directories(test_cpp_headers_cxx17 PRIVATE src)
  set_property(TARGET test_cpp_headers_cxx17 PROPERTY CXX_STANDARD 17)
  target_compile_definitions(test_cpp_headers_cxx17 PRIVATE ${tc_cpp_header_definitions})
  tc_warnings(test_cpp_headers_cxx17)
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(test_cpp_headers_cxx17 PRIVATE -Werror)
  endif()

  # const_descriptors.c passes const workspace descriptors to every public
  # entry that takes one. The C object needs -Werror for discarded qualifiers.
  foreach(language c cpp)
    add_library(test_${language}_const_descriptors OBJECT tests/headers/const_descriptors.${language})
    target_include_directories(test_${language}_const_descriptors PRIVATE src)
    # The probe calls the path, revocation, trust-anchor, CMS validation,
    # credential and OCSP entries, so their features are on.
    target_compile_definitions(test_${language}_const_descriptors PRIVATE ${tc_cpp_header_definitions}
      TC_ENABLE_X509_PATH=1 TC_ENABLE_X509_REVOCATION=1 TC_ENABLE_TRUST_ANCHOR_FORMAT=1
      TC_ENABLE_CMS_VALIDATION=1 TC_ENABLE_CREDENTIAL=1 TC_ENABLE_X509_OCSP=1)
    tc_warnings(test_${language}_const_descriptors)
    if(language STREQUAL "c")
      set(compiler_id ${CMAKE_C_COMPILER_ID})
    else()
      set(compiler_id ${CMAKE_CXX_COMPILER_ID})
    endif()
    if(compiler_id MATCHES "GNU|Clang")
      target_compile_options(test_${language}_const_descriptors PRIVATE -Werror)
    elseif(MSVC)
      target_compile_options(test_${language}_const_descriptors PRIVATE /WX)
    endif()
  endforeach()
  set_property(TARGET test_cpp_const_descriptors PROPERTY CXX_STANDARD 11)

  # copy_contract.cpp asserts the documented copy and move rules of every
  # wrapper class in C++11. avr-g++ has no <type_traits>, so it runs on the host.
  add_library(test_cpp_copy_contract OBJECT tests/cpp/copy_contract.cpp)
  target_include_directories(test_cpp_copy_contract PRIVATE src)
  set_property(TARGET test_cpp_copy_contract PROPERTY CXX_STANDARD 11)
  target_compile_definitions(test_cpp_copy_contract PRIVATE ${tc_cpp_header_definitions})
  tc_warnings(test_cpp_copy_contract)
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(test_cpp_copy_contract PRIVATE -Werror)
  endif()

  # Discarding a wrapper status must draw a compiler warning.
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    add_test(NAME test_cpp_nodiscard COMMAND ${CMAKE_COMMAND}
      -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR} -DCXX_COMPILER=${CMAKE_CXX_COMPILER}
      -DBINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}
      -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/cpp_nodiscard.cmake)
  endif()
  if(NOT MSVC AND CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    add_test(NAME test_cpp_card_selectors COMMAND ${CMAKE_COMMAND}
      -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR} -DCXX_COMPILER=${CMAKE_CXX_COMPILER}
      -DBINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}/cpp-card-selectors
      -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/cpp_card_selectors.cmake)
  endif()
  # A C build that includes a C++ header must stop at the header's guard.
  if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    add_test(NAME test_cpp_headers_reject_c COMMAND ${CMAKE_COMMAND}
      -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR} -DC_COMPILER=${CMAKE_C_COMPILER}
      -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/cpp_headers_reject_c.cmake)
  endif()

  # RSA, EC and key-challenge work budgets keep exact 32-bit types.
  if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    add_test(NAME test_work_budget_types COMMAND ${CMAKE_COMMAND}
      -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR} -DC_COMPILER=${CMAKE_C_COMPILER}
      -DBINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}/work_budget
      -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/work_budget_width.cmake)
  endif()

  find_program(TC_AVR_CXX NAMES avr-g++)
  find_program(TC_AVR_CC NAMES avr-gcc)
  if(TC_AVR_CC)
    # size_t is 16 bits on AVR. Width-changing conversions are errors in the
    # RSA, EC and key-challenge compile checks, so copying a 32-bit budget
    # into a size_t fails. Sign conversions keep the width and stay allowed.
    set(tc_avr_work_width_flags -Wconversion -Wno-sign-conversion)
    add_test(NAME test_work_budget_types_avr COMMAND ${CMAKE_COMMAND}
      -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR} -DC_COMPILER=${TC_AVR_CC}
      -DBINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}/work_budget_avr
      "-DFLAGS=-Os;-mmcu=atmega2560;${tc_avr_work_width_flags}" -DNARROWING=ON
      -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/work_budget_width.cmake)
    foreach(rsa_source ${tc_rsa_sources} examples/rsa_validate.c examples/rsa_sign.c examples/rsa_encrypt.c)
      get_filename_component(rsa_name ${rsa_source} NAME_WE)
      add_test(NAME test_${rsa_name}_compile_avr
        COMMAND ${TC_AVR_CC} -std=c99 -Wall -Wextra -Werror ${tc_avr_work_width_flags} -Os
          -mmcu=atmega2560 -DTC_ENABLE_RSA=1 -DTC_RSA_ENABLE_1024=1
          -I${CMAKE_CURRENT_SOURCE_DIR}/src
          -c ${CMAKE_CURRENT_SOURCE_DIR}/${rsa_source}
          -o ${CMAKE_CURRENT_BINARY_DIR}/tiny-crypto-c-${rsa_name}-compile.o)
    endforeach()
    # The secure messaging framing sources build with the session and the PIV
    # card commands for a 16-bit size_t.
    foreach(sm_source piv_sm piv_sm_message piv_sm_apdu piv_sm_key_request)
      add_test(NAME test_${sm_source}_compile_avr
        COMMAND ${TC_AVR_CC} -std=c99 -Wall -Wextra -Werror -Os -mmcu=atmega328p
          -DTC_RESOURCE_PROFILE=1 -DTC_ENABLE_PIV_SM=1 -DTC_ENABLE_EC=1
          -DTC_ENABLE_SSKDF=1 -DTC_ENABLE_SHA384=1 -DTC_AES_ENABLE_DYNAMIC=1
          -DTC_ENABLE_TLV=1 -DTC_ENABLE_DER=1 -DTC_ENABLE_PIV_CVC=1
          -DTC_ENABLE_APDU=1 -DTC_ENABLE_PIV_COMMAND=1 -DTC_ENABLE_TWIC=1 -DTC_ENABLE_PIV_SM_APDU=1
          -I${CMAKE_CURRENT_SOURCE_DIR}/src
          -c ${CMAKE_CURRENT_SOURCE_DIR}/src/${sm_source}.c
          -o ${CMAKE_CURRENT_BINARY_DIR}/tiny-crypto-c-${sm_source}-compile.o)
    endforeach()
    foreach(vci_source piv_discovery_get piv_vci)
      add_test(NAME test_${vci_source}_compile_avr
        COMMAND ${TC_AVR_CC} -std=c99 -Wall -Wextra -Werror -Os -mmcu=atmega328p
          -DTC_RESOURCE_PROFILE=1 -DTC_ENABLE_PIV_SM=1 -DTC_ENABLE_EC=1
          -DTC_ENABLE_SSKDF=1 -DTC_ENABLE_SHA384=1 -DTC_AES_ENABLE_DYNAMIC=1
          -DTC_ENABLE_TLV=1 -DTC_ENABLE_DER=1 -DTC_ENABLE_PIV_CVC=1
          -DTC_ENABLE_APDU=1 -DTC_ENABLE_PIV_COMMAND=1 -DTC_ENABLE_TWIC=1 -DTC_ENABLE_PIV_SM_APDU=1
          -DTC_TLV_ENABLE_BER=1 -DTC_ENABLE_X509=1 -DTC_ENABLE_PIV_OIDS=1 -DTC_ENABLE_CMS=1
          -DTC_ENABLE_FASCN=1 -DTC_ENABLE_TWIC_UUID=1 -DTC_ENABLE_PIV_OBJECTS=1 -DTC_ENABLE_TWIC=1
          -DTC_ENABLE_PIV_VCI=1 -I${CMAKE_CURRENT_SOURCE_DIR}/src
          -c ${CMAKE_CURRENT_SOURCE_DIR}/src/${vci_source}.c
          -o ${CMAKE_CURRENT_BINARY_DIR}/tiny-crypto-c-${vci_source}-compile.o)
    endforeach()
    # Hash descriptors live in flash on AVR; build every hash source with all
    # digests and HMAC enabled so program-memory access stays covered.
    foreach(hash_source hash_core hash sha512 md5)
      add_test(NAME test_${hash_source}_compile_avr
        COMMAND ${TC_AVR_CC} -std=c99 -Wall -Wextra -Werror -Os -mmcu=atmega2560
          -DTC_ENABLE_HMAC=1 -DTC_ENABLE_MD5=1 -DTC_ENABLE_SHA1=1 -DTC_ENABLE_SHA224=1
          -DTC_ENABLE_SHA384=1 -DTC_ENABLE_SHA512=1 -I${CMAKE_CURRENT_SOURCE_DIR}/src
          -c ${CMAKE_CURRENT_SOURCE_DIR}/src/${hash_source}.c
          -o ${CMAKE_CURRENT_BINARY_DIR}/tiny-crypto-c-${hash_source}-compile.o)
    endforeach()
    add_test(NAME test_ec_compile_avr
      COMMAND ${TC_AVR_CC} -std=c99 -Wall -Wextra -Werror ${tc_avr_work_width_flags} -Os
        -mmcu=atmega328p -DTC_ENABLE_EC=1 -I${CMAKE_CURRENT_SOURCE_DIR}/src
        -c ${CMAKE_CURRENT_SOURCE_DIR}/src/ec.c
        -o ${CMAKE_CURRENT_BINARY_DIR}/tiny-crypto-c-ec-compile.o)
    add_test(NAME test_kdf_compile_avr
      COMMAND ${TC_AVR_CC} -std=c99 -Wall -Wextra -Werror -Os -mmcu=atmega2560
        -DTC_ENABLE_KDF=1 -DTC_ENABLE_HMAC=1 -DTC_ENABLE_SHA256=1 -I${CMAKE_CURRENT_SOURCE_DIR}/src
        -c ${CMAKE_CURRENT_SOURCE_DIR}/src/kdf.c
        -o ${CMAKE_CURRENT_BINARY_DIR}/tiny-crypto-c-kdf-compile.o)
    add_test(NAME test_x509_crypto_compile_avr
      COMMAND ${TC_AVR_CC} -std=c99 -Wall -Wextra -Werror -Os -mmcu=atmega2560
        -DTC_ENABLE_X509=1 -DTC_ENABLE_TLV=1 -DTC_ENABLE_DER=1 -DTC_ENABLE_RSA=1
        -DTC_RSA_ENABLE_1024=1 -I${CMAKE_CURRENT_SOURCE_DIR}/src
        -c ${CMAKE_CURRENT_SOURCE_DIR}/src/x509_crypto.c
        -o ${CMAKE_CURRENT_BINARY_DIR}/tiny-crypto-c-x509-crypto-compile.o)
    # Test CTR_DRBG with the default dynamic AES widths. Enable the hashes so HMAC and Hash_DRBG
    # compile with both seed lengths.
    foreach(drbg_source drbg drbg_hash drbg_hmac drbg_ctr drbg_random)
      add_test(NAME test_${drbg_source}_compile_avr
        COMMAND ${TC_AVR_CC} -std=c99 -Wall -Wextra -Werror -Os -mmcu=atmega2560
          -DTC_ENABLE_DRBG=1 -DTC_DRBG_ENABLE_HASH=1 -DTC_DRBG_ENABLE_HMAC=1
          -DTC_DRBG_ENABLE_CTR=1 -DTC_ENABLE_HMAC=1 -DTC_AES_ENABLE_DYNAMIC=1
          -DTC_ENABLE_SHA1=1 -DTC_ENABLE_SHA384=1 -DTC_ENABLE_SHA512=1
          -I${CMAKE_CURRENT_SOURCE_DIR}/src
          -c ${CMAKE_CURRENT_SOURCE_DIR}/src/${drbg_source}.c
          -o ${CMAKE_CURRENT_BINARY_DIR}/tiny-crypto-c-${drbg_source}-compile.o)
    endforeach()
    # Run AES on an emulated ATmega328P in each S-box mode. Flash-resident
    # tables and the runtime SRAM table use different read paths on AVR.
    find_program(TC_QEMU_AVR NAMES qemu-system-avr)
    if(TC_QEMU_AVR AND Python3_Interpreter_FOUND)
      foreach(sbox_mode 1 2 3 4 5)
        add_test(NAME test_aes_sbox_${sbox_mode}_qemu_avr
          COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/avr/run_qemu.py
            --cc ${TC_AVR_CC} --qemu ${TC_QEMU_AVR} --expect AES-OK
            --include ${CMAKE_CURRENT_SOURCE_DIR}/src
            --define TC_AES_SBOX_MODE=${sbox_mode} --define TC_AES_ENABLE_ECB=1
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/avr/aes_known_answer.c
            ${CMAKE_CURRENT_SOURCE_DIR}/src/aes.c ${CMAKE_CURRENT_SOURCE_DIR}/src/aes_modes.c
            ${CMAKE_CURRENT_SOURCE_DIR}/src/block_modes.c ${CMAKE_CURRENT_SOURCE_DIR}/src/common.c)
        add_test(NAME test_aes_kw_sbox_${sbox_mode}_qemu_avr
          COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/avr/run_qemu.py
            --cc ${TC_AVR_CC} --qemu ${TC_QEMU_AVR} --expect KW-OK --timeout 120
            --include ${CMAKE_CURRENT_SOURCE_DIR}/src
            --define TC_AES_SBOX_MODE=${sbox_mode} --define TC_AES_ENABLE_KW=1
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/avr/aes_kw_known_answer.c
            ${CMAKE_CURRENT_SOURCE_DIR}/src/aes.c ${CMAKE_CURRENT_SOURCE_DIR}/src/aes_kw.c
            ${CMAKE_CURRENT_SOURCE_DIR}/src/common.c)
      endforeach()
      # APDU lengths with a 16-bit size_t and a scripted plain PIV read, built
      # from the apdu_piv_read profile sources.
      set(tc_avr_apdu_piv_read_sources
        apdu_encode apdu_response apdu_channel piv_aid piv_link piv_select piv_get_data
        piv_verify piv_status piv_template_internal piv_container_internal tlv tlv_walk
        tlv_write common)
      list(TRANSFORM tc_avr_apdu_piv_read_sources
        REPLACE "(.+)" "${CMAKE_CURRENT_SOURCE_DIR}/src/\\1.c")
      add_test(NAME test_apdu_piv_read_qemu_avr
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/avr/run_qemu.py
          --cc ${TC_AVR_CC} --qemu ${TC_QEMU_AVR} --expect APDU-OK
          --include ${CMAKE_CURRENT_SOURCE_DIR}/src
          --define TC_ENABLE_APDU=1 --define TC_ENABLE_TLV=1 --define TC_ENABLE_PIV_COMMAND=1
          ${CMAKE_CURRENT_SOURCE_DIR}/tests/avr/apdu_piv_read.c ${tc_avr_apdu_piv_read_sources})
    endif()
    # The key challenge carries a 32-bit work budget across size_t PKI code.
    add_test(NAME test_key_challenge_compile_avr
      COMMAND ${TC_AVR_CC} -std=c99 -Wall -Wextra -Werror ${tc_avr_work_width_flags} -Os
        -mmcu=atmega2560 -DTC_ENABLE_KEY_CHALLENGE=1 -DTC_ENABLE_X509=1 -DTC_ENABLE_TLV=1
        -DTC_ENABLE_DER=1 -DTC_ENABLE_RSA=1 -DTC_RSA_ENABLE_1024=1 -DTC_ENABLE_EC=1
        -I${CMAKE_CURRENT_SOURCE_DIR}/src
        -c ${CMAKE_CURRENT_SOURCE_DIR}/src/key_challenge.c
        -o ${CMAKE_CURRENT_BINARY_DIR}/tiny-crypto-c-key_challenge-compile.o)
    # TC_APDU_command.ne holds 65536 with a 16-bit size_t.
    add_test(NAME test_apdu_compile_avr
      COMMAND ${TC_AVR_CC} -std=c99 -Wall -Wextra -Werror -Os -mmcu=atmega2560
        -DTC_ENABLE_APDU=1 -I${CMAKE_CURRENT_SOURCE_DIR}/src
        -c ${CMAKE_CURRENT_SOURCE_DIR}/src/apdu_encode.c
        -o ${CMAKE_CURRENT_BINARY_DIR}/tiny-crypto-c-apdu_encode-compile.o)
    add_test(NAME test_apdu_channel_compile_avr
      COMMAND ${TC_AVR_CC} -std=c99 -Wall -Wextra -Werror -Os -mmcu=atmega2560
        -DTC_ENABLE_APDU=1 -I${CMAKE_CURRENT_SOURCE_DIR}/src
        -c ${CMAKE_CURRENT_SOURCE_DIR}/src/apdu_channel.c
        -o ${CMAKE_CURRENT_BINARY_DIR}/tiny-crypto-c-apdu_channel-compile.o)
    # The PIV card commands compile for AVR with a 16-bit size_t.
    set(tc_avr_piv_command_dir ${CMAKE_CURRENT_BINARY_DIR}/avr-piv-command)
    file(MAKE_DIRECTORY ${tc_avr_piv_command_dir})
    add_test(NAME test_piv_command_compile_avr
      COMMAND ${TC_AVR_CC} -std=c99 -Wall -Wextra -Werror -Os -mmcu=atmega2560
        -DTC_ENABLE_APDU=1 -DTC_ENABLE_TLV=1 -DTC_ENABLE_PIV_COMMAND=1 -DTC_ENABLE_TWIC=1
        -I${CMAKE_CURRENT_SOURCE_DIR}/src
        -c ${CMAKE_CURRENT_SOURCE_DIR}/src/piv_aid.c
        ${CMAKE_CURRENT_SOURCE_DIR}/src/piv_link.c ${CMAKE_CURRENT_SOURCE_DIR}/src/piv_select.c
        ${CMAKE_CURRENT_SOURCE_DIR}/src/piv_get_data.c ${CMAKE_CURRENT_SOURCE_DIR}/src/piv_verify.c
        ${CMAKE_CURRENT_SOURCE_DIR}/src/piv_status.c
        ${CMAKE_CURRENT_SOURCE_DIR}/src/piv_template_internal.c
        ${CMAKE_CURRENT_SOURCE_DIR}/src/twic_aid.c ${CMAKE_CURRENT_SOURCE_DIR}/src/twic_command.c
      WORKING_DIRECTORY ${tc_avr_piv_command_dir})
    # The catalog tables and the inventory need only the card commands.
    add_test(NAME test_piv_catalog_compile_avr
      COMMAND ${TC_AVR_CC} -std=c99 -Wall -Wextra -Werror -Os -mmcu=atmega2560
        -DTC_ENABLE_APDU=1 -DTC_ENABLE_TLV=1 -DTC_ENABLE_PIV_COMMAND=1 -DTC_ENABLE_TWIC=1
        -DTC_ENABLE_PIV_CATALOG=1 -I${CMAKE_CURRENT_SOURCE_DIR}/src
        -c ${CMAKE_CURRENT_SOURCE_DIR}/src/piv_catalog.c
        ${CMAKE_CURRENT_SOURCE_DIR}/src/piv_inventory.c
      WORKING_DIRECTORY ${tc_avr_piv_command_dir})
    # The key policy and the key proof need the card commands, key
    # challenges and the X.509 reader.
    add_test(NAME test_piv_key_proof_compile_avr
      COMMAND ${TC_AVR_CC} -std=c99 -Wall -Wextra -Werror -Os -mmcu=atmega2560
        -DTC_ENABLE_APDU=1 -DTC_ENABLE_TLV=1 -DTC_ENABLE_DER=1 -DTC_ENABLE_X509=1
        -DTC_ENABLE_KEY_CHALLENGE=1 -DTC_ENABLE_PIV_COMMAND=1 -DTC_ENABLE_TWIC=1 -DTC_ENABLE_PIV_KEY_PROOF=1
        -I${CMAKE_CURRENT_SOURCE_DIR}/src
        -c ${CMAKE_CURRENT_SOURCE_DIR}/src/piv_key_policy.c
        ${CMAKE_CURRENT_SOURCE_DIR}/src/piv_key_proof.c
      WORKING_DIRECTORY ${tc_avr_piv_command_dir})
    add_test(NAME test_sskdf_compile_avr
      COMMAND ${TC_AVR_CC} -std=c99 -Wall -Wextra -Werror -mmcu=atmega328p
        -DTC_ENABLE_SSKDF=1 -DTC_ENABLE_SHA384=1 -I${CMAKE_CURRENT_SOURCE_DIR}/src
        -c ${CMAKE_CURRENT_SOURCE_DIR}/src/sskdf.c
        -o ${CMAKE_CURRENT_BINARY_DIR}/tiny-crypto-c-sskdf-compile.o)
  endif()
  if(TC_AVR_CXX)
    list(TRANSFORM tc_cpp_header_definitions PREPEND "-D" OUTPUT_VARIABLE tc_avr_cpp_flags)
    add_test(NAME test_cpp_headers_avr
      COMMAND ${TC_AVR_CXX} -std=gnu++11 -fno-exceptions -fno-rtti -Wall -Wextra -Werror -Os
        ${tc_avr_cpp_flags} -mmcu=atmega2560 -I${CMAKE_CURRENT_SOURCE_DIR}/src
        -c ${CMAKE_CURRENT_SOURCE_DIR}/tests/cpp/header_compile.cpp
        -o ${CMAKE_CURRENT_BINARY_DIR}/tiny-crypto-c-header-compile.o)
    # avr-g++ must also diagnose every discarded wrapper result.
    add_test(NAME test_cpp_nodiscard_avr COMMAND ${CMAKE_COMMAND}
      -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR} -DCXX_COMPILER=${TC_AVR_CXX}
      -DBINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}/avr
      "-DEXTRA_FLAGS=-mmcu=atmega2560;-fno-exceptions;-fno-rtti"
      -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/cpp_nodiscard.cmake)
  endif()

  # Tests that take more than a few seconds in a Release build. Faster vector
  # suites stay in `make test` and the pre-release sanitizer runs.
  set(tc_extended_tests
    test_rsa_validation_1
    test_nist_dss_ec_1
    test_nist_dss_ecdsa_signatures_1
    test_nist_dss_rsa_generation
    test_nist_dss_rsa_keygen_validation
    test_wycheproof_ec
    test_wycheproof_ec_extended
    test_wycheproof_rsa_signatures
    test_wycheproof_rsa_generation
    test_wycheproof_primality
    test_wycheproof_ecdsa
    test_wycheproof_ecdsa_extended
    test_ec_cavp
    test_trust_anchor_options
    test_config_rules
    test_enum_width
    test_installed_consumer
    test_installed_consumer_debug_environment
    test_resource_profiles
    test_application_targets
    test_benchmark_fast
    test_benchmark_runtime
    test_drbg_cavp
    test_rsa_key_openssl
    test_rsa_oaep_openssl
    test_rsa_oaep_openssl_small
    test_rsa_pss_openssl
    test_rsa_pss_openssl_small
    ${tc_rsa_oaep_decrypt_shards}
    test_rsa_private_openssl_0
    test_rsa_private_openssl_1)
  foreach(tc_extended_test IN LISTS tc_extended_tests)
    if(TEST ${tc_extended_test})
      set_tests_properties(${tc_extended_test} PROPERTIES LABELS extended)
    endif()
  endforeach()
  if(TINY_CRYPTO_TEST_FULL)
    set_tests_properties(
      test_des_cavp_kat test_des_cavp_mmt test_des_cavp_mct-ecb
      test_des_cavp_mct-cbc test_des_cavp_mct-cfb1 test_des_cavp_mct-cfb8
      test_des_cavp_mct-cfb64 test_des_cavp_mct-ofb
      test_des_cavp_fast_kat test_des_cavp_fast_mmt test_des_cavp_fast_mct-ecb
      test_des_cavp_fast_mct-cbc test_des_cavp_fast_mct-cfb1 test_des_cavp_fast_mct-cfb8
      test_des_cavp_fast_mct-cfb64 test_des_cavp_fast_mct-ofb
      PROPERTIES LABELS extended)
  endif()

  tc_null_guard_tests()
endif()
