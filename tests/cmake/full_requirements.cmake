# SPDX-License-Identifier: GPL-2.0-or-later
cmake_minimum_required(VERSION 3.24)

# Reuse one compiler probe for all failure paths. Each case resets the
# previous override and checks the reason configuration stopped.
function(require_failure option diagnostic)
  execute_process(COMMAND "${CMAKE_COMMAND}" -S "${SOURCE_DIR}" -B "${BINARY_DIR}"
    "-DCMAKE_C_COMPILER=${C_COMPILER}" "-DCMAKE_CXX_COMPILER=${CXX_COMPILER}"
    -DTINY_CRYPTO_BUILD_TESTS=ON -DTINY_CRYPTO_TEST_FULL=ON -DTINY_CRYPTO_TEST_OPENSSL=OFF
    -UCMAKE_DISABLE_FIND_PACKAGE_Python3 -UTINY_CRYPTO_TEST_TLV_CORPUS
    -UTINY_CRYPTO_TEST_TLV_MBEDTLS_SUITE "${option}"
    RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error)
  if(result EQUAL 0 OR NOT "${error}" MATCHES "${diagnostic}")
    message(FATAL_ERROR "Expected rejection of ${option} for ${diagnostic}.\n${output}\n${error}")
  endif()
endfunction()

require_failure("-DCMAKE_DISABLE_FIND_PACKAGE_Python3=ON" "CMAKE_DISABLE_FIND_PACKAGE_Python3")
require_failure("-DTINY_CRYPTO_TEST_TLV_CORPUS:PATH=" "Full tests require TINY_CRYPTO_TEST_TLV_CORPUS")
require_failure("-DTINY_CRYPTO_TEST_TLV_CORPUS:PATH=${BINARY_DIR}" "Full tests require x509 under")
require_failure("-DTINY_CRYPTO_TEST_TLV_MBEDTLS_SUITE:FILEPATH=" "Full tests require TINY_CRYPTO_TEST_TLV_MBEDTLS_SUITE")
