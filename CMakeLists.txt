# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later

cmake_minimum_required(VERSION 3.24)
project(tiny-crypto-c VERSION 3.0.0 LANGUAGES C)
include(GNUInstallDirs)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR AND
   NOT CMAKE_CONFIGURATION_TYPES AND NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# Use the standard preprocessor for the nested feature-mask expressions.
set(tc_msvc_preprocessor
  "$<$<OR:$<COMPILE_LANG_AND_ID:C,MSVC>,$<COMPILE_LANG_AND_ID:CXX,MSVC>>:/Zc:preprocessor>")
add_compile_options("${tc_msvc_preprocessor}")

include(cmake/Profiles.cmake)
# cmake/features.json declares every feature option. Features.cmake resolves
# them and selects the sources they compile.
include(cmake/Features.cmake)

set(tc_tests_available OFF)
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/support/munit.c" AND
   EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tools/pki_fixtures.py" AND
   EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tools/sm_fixtures.py")
  set(tc_tests_available ON)
endif()
set(tc_tests_default OFF)
if(PROJECT_IS_TOP_LEVEL AND tc_tests_available)
  set(tc_tests_default ON)
endif()
option(TINY_CRYPTO_BUILD_TESTS "Build host tests" ${tc_tests_default})
if(TINY_CRYPTO_BUILD_TESTS AND NOT tc_tests_available)
  message(FATAL_ERROR "Host tests require the tests and tools directories from a source checkout")
endif()
option(TINY_CRYPTO_TEST_FULL "Run checked-in CAVP corpora" OFF)
option(TINY_CRYPTO_BUILD_SPLIT_SECTIONS "Place functions and data in separate linker sections" OFF)
option(TINY_CRYPTO_BUILD_FFI "Build the host shared library for foreign language bindings" OFF)
option(TINY_CRYPTO_TEST_PIV_CARD "Build the opt-in PIV card hardware tests over PC/SC" OFF)
set(TINY_CRYPTO_SANITIZE "" CACHE STRING
    "Test sanitizers, for example address,undefined")

# config.h owns every dependency rule. A build with every feature off is valid
# and contains only the core sources.
get_property(TC_PUBLIC_DEFINITIONS GLOBAL PROPERTY TINY_CRYPTO_PUBLIC_DEFINITIONS)
include(cmake/ConfigCheck.cmake)
tc_check_config("${TC_PUBLIC_DEFINITIONS}")
list(APPEND TC_PUBLIC_DEFINITIONS "TC_EXPECTED_RESULT_BYTES=${TC_RESULT_BYTES}")
set(tc_build_config "${CMAKE_CURRENT_BINARY_DIR}/install-include/tiny_crypto/build_config.h")
tc_write_build_config("${tc_build_config}" "${TC_PUBLIC_DEFINITIONS}")

function(tc_warnings target)
  if(MSVC)
    target_compile_options(${target} PRIVATE /W4 /we4456 /we4457)
  elseif(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wundef -Werror=shadow)
  endif()
endfunction()

# Family source lists for the test libraries, which select modes with their
# own definitions.
tc_registry_family_sources(tc_aes_sources TC_ENABLE_AES)
tc_registry_family_sources(tc_des_sources TC_ENABLE_DES)
tc_registry_family_sources(tc_hash_sources TC_ENABLE_SHA1 TC_ENABLE_SHA224 TC_ENABLE_SHA256
  TC_ENABLE_SHA384 TC_ENABLE_SHA512)
tc_registry_family_sources(tc_drbg_sources TC_ENABLE_DRBG)
tc_registry_family_sources(tc_rsa_sources TC_ENABLE_RSA)

tc_registry_sources(tc_sources)

add_library(tiny-crypto-c STATIC ${tc_sources})
add_library(tiny-crypto-c::tiny-crypto-c ALIAS tiny-crypto-c)
target_include_directories(tiny-crypto-c PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src>
  $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
target_compile_options(tiny-crypto-c INTERFACE "${tc_msvc_preprocessor}")
# The build tree passes the configuration as definitions. The installed
# build_config.h carries it for installed consumers, with or without CMake.
target_compile_definitions(tiny-crypto-c PUBLIC "$<BUILD_INTERFACE:${TC_PUBLIC_DEFINITIONS}>")
if(TINY_CRYPTO_BUILD_SPLIT_SECTIONS)
  if(MSVC)
    target_compile_options(tiny-crypto-c PRIVATE /Gy /Gw)
  elseif(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(tiny-crypto-c PRIVATE -ffunction-sections -fdata-sections)
  else()
    message(FATAL_ERROR "TINY_CRYPTO_BUILD_SPLIT_SECTIONS requires GCC, Clang or MSVC")
  endif()
endif()
tc_warnings(tiny-crypto-c)

if(TC_RUST_ABI_SOURCE)
  set_source_files_properties("${TC_RUST_ABI_SOURCE}" PROPERTIES GENERATED TRUE)
  add_library(tc_rust_abi_check OBJECT "${TC_RUST_ABI_SOURCE}")
  set_target_properties(tc_rust_abi_check PROPERTIES EXCLUDE_FROM_ALL TRUE)
  target_include_directories(tc_rust_abi_check PRIVATE
    "${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_INCLUDEDIR}" "${CMAKE_CURRENT_SOURCE_DIR}/src")
endif()

include(cmake/Sanitizers.cmake)
tc_use_test_sanitizers(tiny-crypto-c)

find_program(TC_SIZE_TOOL NAMES llvm-size size)
if(TC_SIZE_TOOL)
  set(tc_size_command ${TC_SIZE_TOOL} $<TARGET_FILE:tiny-crypto-c>)
else()
  # Keep the frontend target portable even on toolchains without binutils.
  set(tc_size_command ${CMAKE_COMMAND} -E echo
      "No size utility found; inspect $<TARGET_FILE:tiny-crypto-c>")
endif()
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  set(tc_size_target size)
else()
  set(tc_size_target tiny-crypto-c-size)
endif()
add_custom_target(${tc_size_target}
  COMMAND ${tc_size_command}
  DEPENDS tiny-crypto-c
  COMMENT "Static-library section sizes for the selected profile")

include(cmake/Fixtures.cmake)
include(cmake/Tests.cmake)
include(cmake/Benchmarks.cmake)

if(ESP_PLATFORM)
  # ESP-IDF components link SDK targets that exist only inside an ESP-IDF build.
  return()
endif()

include(CMakePackageConfigHelpers)
install(TARGETS tiny-crypto-c EXPORT tiny-crypto-cTargets
  ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
  LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
  RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
if(TINY_CRYPTO_BUILD_FFI)
  add_library(tiny-crypto-c-ffi SHARED
    ffi/ffi.c ffi/layout.c ffi/crc.c ffi/drbg.c ffi/piv_sm.c ffi/piv_link.c ffi/piv_proof.c ffi/piv_secure.c
    ffi/gzip.c ffi/ec.c
    ffi/scp03.c ffi/scp11.c ffi/scp11_certificates.c ffi/scp_aes.c
    ffi/aead.c ffi/an10922.c ffi/hash.c ffi/hkdf.c ffi/kbkdf.c ffi/key_wrap.c ffi/key_challenge.c ffi/mac.c
    ffi/osdp_sc.c ffi/rsa.c ffi/rsa_operations.c ffi/rsa_keygen.c ffi/scp_tdea.c ffi/siv.c ffi/cipher.c ffi/stream.c ffi/tlv.c ffi/apdu.c
    ffi/cms.c ffi/der.c ffi/eac_cvc.c ffi/lds.c ffi/identity.c ffi/piv_objects.c ffi/piv_identifiers.c ffi/piv_report.c
    ffi/piv_biometric.c ffi/piv_security.c ffi/twic_ccl.c
    ffi/x509_extensions.c ffi/x509_lists.c ffi/x509_checks.c ffi/x509_crl.c ffi/x509_crl_prepare.c ffi/x509_path.c ffi/x509_ocsp.c ffi/x509_trust_anchor.c
    ffi/twic_ccl_index.c ffi/twic_ccl_store.c ffi/validation.c ffi/x509_store.c
    ${tc_sources})
  add_library(tiny-crypto-c::ffi ALIAS tiny-crypto-c-ffi)
  set_target_properties(tiny-crypto-c-ffi PROPERTIES
    C_VISIBILITY_PRESET hidden EXPORT_NAME ffi
    VERSION "${PROJECT_VERSION}" SOVERSION "${PROJECT_VERSION_MAJOR}")
  target_include_directories(tiny-crypto-c-ffi PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/ffi>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
  target_compile_definitions(tiny-crypto-c-ffi PRIVATE TC_FFI_BUILD ${TC_PUBLIC_DEFINITIONS})
  tc_warnings(tiny-crypto-c-ffi)
  tc_use_test_sanitizers(tiny-crypto-c-ffi)
  install(TARGETS tiny-crypto-c-ffi EXPORT tiny-crypto-cTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
  install(FILES ffi/tiny_crypto/ffi.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/tiny_crypto)
endif()
install(DIRECTORY src/tiny_crypto DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
  PATTERN build_config.h EXCLUDE)
install(FILES ${tc_build_config} DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/tiny_crypto)
install(FILES LICENSE LICENSES/Unicode-3.0.txt
  DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/tiny-crypto-c)

# Keep trust data separate from firmware and the default library install.
foreach(collection IN ITEMS fpki dod widepoint)
  set(directory "${CMAKE_CURRENT_SOURCE_DIR}/assets/${collection}")
  if(EXISTS "${directory}/SHA256SUMS")
    install(DIRECTORY "${directory}/" DESTINATION ${CMAKE_INSTALL_DATADIR}/tiny-crypto-c/${collection}
      COMPONENT ${collection} EXCLUDE_FROM_ALL
      FILES_MATCHING PATTERN "README.md" PATTERN "SHA256SUMS"
      PATTERN "*.p7b" PATTERN "*.p7c" PATTERN "*.crt" PATTERN "*.zip")
  endif()
endforeach()
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/assets/widepoint/SHA256SUMS")
  install(FILES assets/fpki/fcpcag2.crt
    DESTINATION ${CMAKE_INSTALL_DATADIR}/tiny-crypto-c/widepoint/anchors
    COMPONENT widepoint EXCLUDE_FROM_ALL)
endif()

set(tc_cmake_dir ${CMAKE_INSTALL_LIBDIR}/cmake/tiny-crypto-c)
configure_package_config_file(cmake/tiny-crypto-cConfig.cmake.in
  ${CMAKE_CURRENT_BINARY_DIR}/tiny-crypto-cConfig.cmake
  INSTALL_DESTINATION ${tc_cmake_dir})
write_basic_package_version_file(
  ${CMAKE_CURRENT_BINARY_DIR}/tiny-crypto-cConfigVersion.cmake
  VERSION ${PROJECT_VERSION} COMPATIBILITY SameMajorVersion)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/tiny-crypto-cConfig.cmake
              ${CMAKE_CURRENT_BINARY_DIR}/tiny-crypto-cConfigVersion.cmake
        DESTINATION ${tc_cmake_dir})
install(EXPORT tiny-crypto-cTargets FILE tiny-crypto-cTargets.cmake
  NAMESPACE tiny-crypto-c:: DESTINATION ${tc_cmake_dir})
