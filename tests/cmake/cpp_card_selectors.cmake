# SPDX-License-Identifier: GPL-2.0-or-later

file(MAKE_DIRECTORY "${BINARY_DIR}")

function(check_cpp header declaration symbol expected)
  set(probe "${BINARY_DIR}/card_selector.cpp")
  file(WRITE "${probe}" "#include <tiny_crypto/${header}.hpp>\n${declaration}\n")
  execute_process(COMMAND "${CXX_COMPILER}" -std=c++11 -fsyntax-only -I "${SOURCE_DIR}/src"
    ${ARGN} "${probe}"
    RESULT_VARIABLE status OUTPUT_VARIABLE output ERROR_VARIABLE error)
  if(expected AND NOT status EQUAL 0)
    message(FATAL_ERROR "${header}.hpp must expose ${symbol}:\n${output}${error}")
  endif()
  if(NOT expected AND (status EQUAL 0 OR NOT error MATCHES "${symbol}"))
    message(FATAL_ERROR "${header}.hpp must hide ${symbol}:\n${output}${error}")
  endif()
endfunction()

set(catalog_options -DTC_PIV_ENABLE_CATALOG_TABLE=1 -DTC_ENABLE_PIV_CATALOG=0
  -DTC_ENABLE_PIV_INVENTORY=0 -DTC_ENABLE_PIV_COMMAND=0)
foreach(header piv_catalog tiny_crypto)
  check_cpp(${header} "auto count = &tiny_crypto::piv_catalog_count;
auto at = &tiny_crypto::piv_catalog_at;
auto find = &tiny_crypto::piv_catalog_find;" piv_catalog_count TRUE ${catalog_options})
  check_cpp(${header} "tiny_crypto::PIVInventory* inventory;" PIVInventory FALSE ${catalog_options})
endforeach()

set(proof_options -DTC_ENABLE_APDU=1 -DTC_APDU_ENABLE_CHANNEL=1 -DTC_ENABLE_DER=1
  -DTC_ENABLE_TLV=1 -DTC_ENABLE_PIV_COMMAND=1 -DTC_ENABLE_TWIC=1
  -DTC_ENABLE_TWIC_NEXGEN_KEY_PROOF=1 -DTC_ENABLE_PIV_KEY_PROOF=0
  -DTC_ENABLE_X509_CERTIFICATE=1 -DTC_ENABLE_KEY_CHALLENGE=1
  -DTC_KEY_CHALLENGE_ENABLE_RSA_V15=1 -DTC_ENABLE_RSA=1 -DTC_RSA_ENABLE_2048=1
  -DTC_ENABLE_SHA256=1)
foreach(header piv_key_proof tiny_crypto)
  check_cpp(${header} "auto prove = &tiny_crypto::twic_nexgen_key_prove;" twic_nexgen_key_prove
    TRUE ${proof_options})
  check_cpp(${header} "auto prove = &tiny_crypto::piv_key_prove;" piv_key_prove FALSE ${proof_options})
endforeach()

# A raw session requires explicit CVC verification for its own curve.
set(sm_options -DTC_ENABLE_AES=1 -DTC_AES_ENABLE_DYNAMIC=1 -DTC_ENABLE_SHA256=1
  -DTC_ENABLE_SSKDF=1 -DTC_ENABLE_EC=1 -DTC_EC_ENABLE_P256=1 -DTC_EC_ENABLE_P384=1
  -DTC_ENABLE_PIV_SM=0 -DTC_PIV_SM_ENABLE_RAW_CS2=1 -DTC_ENABLE_TLV=1
  -DTC_ENABLE_DER=1 -DTC_ENABLE_X509_CERTIFICATE=1)
foreach(header piv_sm tiny_crypto)
  check_cpp(${header} "auto auth = &tiny_crypto::PIVSM::authenticate_response;"
    authenticate_response TRUE ${sm_options} -DTC_ENABLE_PIV_CVC_VERIFY_P256=1)
  check_cpp(${header} "auto auth = &tiny_crypto::PIVSM::authenticate_response;"
    authenticate_response FALSE ${sm_options} -DTC_ENABLE_PIV_CVC_VERIFY_P384=1)
endforeach()
