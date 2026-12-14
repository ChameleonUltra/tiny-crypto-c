# SPDX-License-Identifier: GPL-2.0-or-later
#
# Checks that CMake enforces the dependency rules in config.h. Each invalid
# option set must fail configuration with the config.h #error text. Each edge
# profile that config.h accepts must configure and build.
#
# One build directory is reused. Every case clears the TINY_CRYPTO_* cache
# entries first, so options from one case never reach the next.

if(NOT SOURCE_DIR OR NOT BINARY_DIR OR NOT C_COMPILER)
  message(FATAL_ERROR "SOURCE_DIR, BINARY_DIR and C_COMPILER are required")
endif()
file(REMOVE_RECURSE "${BINARY_DIR}")

function(tc_configure_case options result_var output_var)
  set(arguments)
  foreach(option IN LISTS options)
    list(APPEND arguments "-D${option}")
  endforeach()
  execute_process(
    COMMAND "${CMAKE_COMMAND}" -S "${SOURCE_DIR}" -B "${BINARY_DIR}"
      "-DCMAKE_C_COMPILER=${C_COMPILER}" -U "TINY_CRYPTO_*"
      -DTINY_CRYPTO_BUILD_TESTS=OFF -DTINY_CRYPTO_BUILD_BENCHMARKS=OFF ${arguments}
    RESULT_VARIABLE result
    OUTPUT_VARIABLE output
    ERROR_VARIABLE error)
  set(${result_var} "${result}" PARENT_SCOPE)
  set(${output_var} "${output}${error}" PARENT_SCOPE)
endfunction()

# Expect configuration to fail with a message that contains expected.
function(tc_reject name options expected)
  tc_configure_case("${options}" result output)
  if(result EQUAL 0)
    message(FATAL_ERROR "${name}: ${options} was accepted")
  endif()
  string(FIND "${output}" "${expected}" position)
  if(position EQUAL -1)
    message(FATAL_ERROR "${name}: expected \"${expected}\":\n${output}")
  endif()
endfunction()

# Expect the options to configure and the library to build.
function(tc_accept name options)
  tc_configure_case("${options}" result output)
  if(NOT result EQUAL 0)
    message(FATAL_ERROR "${name}: ${options} was rejected:\n${output}")
  endif()
  execute_process(
    COMMAND "${CMAKE_COMMAND}" --build "${BINARY_DIR}" --target tiny-crypto-c --parallel 4
    RESULT_VARIABLE result
    OUTPUT_VARIABLE output
    ERROR_VARIABLE error)
  if(NOT result EQUAL 0)
    message(FATAL_ERROR "${name}: build failed:\n${output}${error}")
  endif()
endfunction()

set(tlv TINY_CRYPTO_ENABLE_TLV=ON)
set(der ${tlv} TINY_CRYPTO_ENABLE_DER=ON)
set(x509 ${der} TINY_CRYPTO_ENABLE_X509=ON)
set(path ${x509} TINY_CRYPTO_ENABLE_X509_PATH=ON)
set(revocation ${path} TINY_CRYPTO_ENABLE_X509_REVOCATION=ON)
set(cms ${x509} TINY_CRYPTO_TLV_ENABLE_BER=ON TINY_CRYPTO_ENABLE_PIV_OIDS=ON TINY_CRYPTO_ENABLE_CMS=ON)
set(cms_validation ${cms} ${revocation} TINY_CRYPTO_ENABLE_CMS_VALIDATION=ON)
set(piv_objects ${cms} TINY_CRYPTO_ENABLE_FASCN=ON TINY_CRYPTO_ENABLE_TWIC_UUID=ON
  TINY_CRYPTO_ENABLE_PIV_OBJECTS=ON)
set(no_sha TINY_CRYPTO_ENABLE_SHA1=OFF TINY_CRYPTO_ENABLE_SHA224=OFF
  TINY_CRYPTO_ENABLE_SHA256=OFF TINY_CRYPTO_ENABLE_SHA384=OFF TINY_CRYPTO_ENABLE_SHA512=OFF)
set(no_des_modes TINY_CRYPTO_DES_ENABLE_ECB=OFF TINY_CRYPTO_DES_ENABLE_CBC=OFF
  TINY_CRYPTO_DES_ENABLE_CTR=OFF TINY_CRYPTO_DES_ENABLE_OFB=OFF TINY_CRYPTO_DES_ENABLE_CFB1=OFF
  TINY_CRYPTO_DES_ENABLE_CFB8=OFF TINY_CRYPTO_DES_ENABLE_CFB64=OFF TINY_CRYPTO_DES_ENABLE_CMAC=OFF
  TINY_CRYPTO_DES_ENABLE_ISO9797=OFF)
set(piv_sm TINY_CRYPTO_ENABLE_PIV_SM=ON TINY_CRYPTO_AES_ENABLE_DYNAMIC=ON
  TINY_CRYPTO_ENABLE_SSKDF=ON TINY_CRYPTO_ENABLE_EC=ON TINY_CRYPTO_ENABLE_SHA384=ON)

# Rules owned by the feature registry. CMake wraps long messages, so the value
# checks match the start of the message.
tc_reject(bad_choice "TINY_CRYPTO_ENABLE_MD5=maybe" "TINY_CRYPTO_ENABLE_MD5 must be AUTO, ON, or OFF")
tc_reject(bad_sbox "TINY_CRYPTO_AES_SBOX_MODE=table" "TINY_CRYPTO_AES_SBOX_MODE must be one of:")
tc_reject(bad_ghash "TINY_CRYPTO_AES_GCM_GHASH_MODE=table"
  "TINY_CRYPTO_AES_GCM_GHASH_MODE must be one of:")
tc_reject(aes_key_bits "TINY_CRYPTO_AES_KEY_BITS=100" "TINY_CRYPTO_AES_KEY_BITS must be one of:")

# Rules owned by config.h, in header order.
tc_reject(hmac_without_sha "TINY_CRYPTO_ENABLE_HMAC=ON;${no_sha}"
  "HMAC requires an enabled SHA algorithm")
tc_reject(hmac_without_selected_sha
  "TINY_CRYPTO_ENABLE_HMAC=ON;TINY_CRYPTO_ENABLE_SHA256=ON;TINY_CRYPTO_ENABLE_SHA384=OFF;TINY_CRYPTO_HMAC_SHA384_GENERATE_STREAM=ON"
  "Selected HMAC operations require their matching SHA algorithm")
tc_reject(eac_without_der "${tlv};TINY_CRYPTO_ENABLE_EAC_CVC=ON"
  "EAC CVC parsing requires TC_ENABLE_DER")
tc_reject(piv_cvc_without_der "${tlv};TINY_CRYPTO_ENABLE_PIV_CVC=ON"
  "PIV CVC parsing requires DER")
tc_reject(x509_without_der "${tlv};TINY_CRYPTO_ENABLE_X509=ON" "X.509 parsing requires DER")
tc_reject(twic_tpk_without_tlv "TINY_CRYPTO_ENABLE_TWIC_TPK=ON"
  "TWIC TPK parsing requires TLV support")
tc_reject(chuid_without_tlv "TINY_CRYPTO_ENABLE_PIV_CHUID=ON" "CHUID parsing requires TLV")
tc_reject(der_without_tlv "TINY_CRYPTO_ENABLE_DER=ON"
  "DER, BER, and incremental parsing require TC_ENABLE_TLV")
tc_reject(taf_without_choice "${path};TINY_CRYPTO_ENABLE_TRUST_ANCHOR_FORMAT=ON;TINY_CRYPTO_TAF_ENABLE_CERTIFICATE=OFF;TINY_CRYPTO_TAF_ENABLE_TBS_CERTIFICATE=OFF;TINY_CRYPTO_TAF_ENABLE_TRUST_ANCHOR_INFO=OFF"
  "Trust-anchor format requires at least one choice")
tc_reject(taf_choice_without_format "${path};TINY_CRYPTO_TAF_ENABLE_CERTIFICATE=ON"
  "Trust-anchor choices require trust-anchor format")
tc_reject(path_without_x509 "${der};TINY_CRYPTO_ENABLE_X509_PATH=ON"
  "X.509 path validation requires the X.509 reader")
tc_reject(revocation_without_path "${x509};TINY_CRYPTO_ENABLE_X509_REVOCATION=ON"
  "X.509 revocation requires path validation")
tc_reject(ocsp_without_path "${x509};TINY_CRYPTO_ENABLE_SHA1=ON;TINY_CRYPTO_ENABLE_X509_OCSP=ON"
  "X.509 OCSP requires path validation")
tc_reject(ocsp_verify_without_sha1
  "${der};TINY_CRYPTO_ENABLE_X509_OCSP_VERIFY=ON;TINY_CRYPTO_ENABLE_SHA1=OFF"
  "X.509 OCSP response verification requires SHA-1")
tc_reject(cms_without_ber "${cms};TINY_CRYPTO_TLV_ENABLE_BER=OFF"
  "CMS requires X.509, BER parsing, and PIV/TWIC identifier classification")
tc_reject(cms_validation_without_revocation "${cms};TINY_CRYPTO_ENABLE_CMS_VALIDATION=ON"
  "CMS validation requires CMS and X.509 revocation support")
tc_reject(piv_objects_without_fascn
  "${piv_objects};TINY_CRYPTO_ENABLE_TWIC_UUID=OFF;TINY_CRYPTO_ENABLE_FASCN=OFF"
  "PIV object readers require CMS, FASC-N, and PIV identifiers")
tc_reject(twic_objects_without_uuid
  "${piv_objects};TINY_CRYPTO_ENABLE_TWIC=ON;TINY_CRYPTO_ENABLE_TWIC_UUID=OFF"
  "TWIC card objects require the TWIC UUID helpers")
tc_reject(credential_without_chuid "${piv_objects};${cms_validation};TINY_CRYPTO_ENABLE_CREDENTIAL=ON"
  "Credential composition requires PIV objects, CHUID, and CMS validation")
tc_reject(hkdf_without_hmac "TINY_CRYPTO_ENABLE_HKDF=ON"
  "HKDF requires HMAC and an enabled SHA algorithm")
tc_reject(hkdf_without_operation
  "TINY_CRYPTO_ENABLE_HKDF=ON;TINY_CRYPTO_ENABLE_HMAC=ON;${no_sha};TINY_CRYPTO_ENABLE_SHA256=ON;TINY_CRYPTO_HKDF_SHA256_EXTRACT=OFF;TINY_CRYPTO_HKDF_SHA256_EXPAND=OFF;TINY_CRYPTO_HKDF_SHA256_DERIVE=OFF"
  "HKDF requires at least one enabled operation")
tc_reject(kmac_without_operation
  "TINY_CRYPTO_ENABLE_KMAC256=ON;TINY_CRYPTO_KMAC256_GENERATE=OFF;TINY_CRYPTO_KMAC256_VERIFY=OFF"
  "KMAC256 requires generation or verification")
tc_reject(ec_without_curve "TINY_CRYPTO_ENABLE_EC=ON;TINY_CRYPTO_EC_ENABLE_P256=OFF;TINY_CRYPTO_EC_ENABLE_P384=OFF"
  "EC requires at least one curve")
tc_reject(sskdf_without_sha "TINY_CRYPTO_ENABLE_SSKDF=ON;${no_sha}"
  "Single-step KDF requires an enabled SHA algorithm")
tc_reject(dynamic_without_aes "TINY_CRYPTO_ENABLE_AES=OFF;TINY_CRYPTO_AES_ENABLE_DYNAMIC=ON"
  "Dynamic AES requires TC_ENABLE_AES")
tc_reject(aes_block_binding_without_widths
  "TINY_CRYPTO_ENABLE_AES=ON;TINY_CRYPTO_AES_BINDING_BLOCK=ON"
  "Selected block directions require at least one AES operation and key width")
tc_reject(aes_binding_without_widths
  "TINY_CRYPTO_ENABLE_AES=ON;TINY_CRYPTO_AES_BINDING_IV_MODES=ON"
  "Selected IV modes require at least one AES operation and key width")
tc_reject(tiny_fast_table "TINY_CRYPTO_AES_TINY=ON;TINY_CRYPTO_AES_GCM_GHASH_MODE=fast-table"
  "TC_AES_TINY forbids the 256-byte fast GHASH table")
tc_reject(twic_object_without_aes
  "TINY_CRYPTO_ENABLE_TWIC_OBJECT_CRYPTO=ON;TINY_CRYPTO_TWIC_OBJECT_ENCRYPT=ON;TINY_CRYPTO_ENABLE_AES=OFF"
  "TWIC object operations require TWIC object crypto and AES")
tc_reject(des_without_mode "TINY_CRYPTO_ENABLE_DES=ON;${no_des_modes}"
  "DES requires at least one enabled mode or MAC")
tc_reject(kdf_without_prf "TINY_CRYPTO_ENABLE_KDF=ON"
  "TC_ENABLE_KDF needs a PRF: HMAC with an enabled SHA, TC_AES_CMAC_KDF_PROVIDER or TC_DES_CMAC_KDF_PROVIDER")
tc_reject(piv_sm_without_sskdf "${piv_sm};TINY_CRYPTO_ENABLE_SSKDF=OFF"
  "PIV SM requires dynamic AES, SHA-256, single-step KDF, and EC")
tc_reject(piv_sm_without_suite "${piv_sm};TINY_CRYPTO_PIV_SM_ENABLE_CS2=OFF;TINY_CRYPTO_PIV_SM_ENABLE_CS7=OFF"
  "PIV SM requires at least one cipher suite")
tc_reject(cs2_without_p256 "${piv_sm};TINY_CRYPTO_EC_ENABLE_P256=OFF" "CS2 requires P-256")
tc_reject(cs7_without_sha384 "${piv_sm};TINY_CRYPTO_ENABLE_SHA384=OFF"
  "CS7 requires P-384 and SHA-384")
tc_reject(drbg_short_entropy
  "TINY_CRYPTO_ENABLE_DRBG=ON;TINY_CRYPTO_DRBG_ENABLE_HASH=ON;TINY_CRYPTO_DRBG_MAX_ENTROPY_BYTES=47"
  "TC_DRBG_MAX_ENTROPY_BYTES must hold a CTR_DRBG seed")
tc_reject(drbg_without_mechanism "TINY_CRYPTO_ENABLE_DRBG=ON"
  "DRBG requires at least one mechanism")
tc_reject(hash_drbg_without_sha
  "TINY_CRYPTO_ENABLE_DRBG=ON;TINY_CRYPTO_DRBG_ENABLE_HASH=ON;${no_sha}"
  "Hash_DRBG requires a SHA algorithm")
tc_reject(hmac_drbg_without_hmac "TINY_CRYPTO_ENABLE_DRBG=ON;TINY_CRYPTO_DRBG_ENABLE_HMAC=ON"
  "HMAC_DRBG requires TC_ENABLE_HMAC")
tc_reject(ctr_drbg_without_dynamic "TINY_CRYPTO_ENABLE_DRBG=ON;TINY_CRYPTO_DRBG_ENABLE_CTR=ON"
  "CTR_DRBG requires AES and a selected key width")

# Edge profiles that config.h accepts.
tc_accept(ecdsa_challenge_without_x509
  "TINY_CRYPTO_ENABLE_TLV=OFF;TINY_CRYPTO_ENABLE_DER=OFF;TINY_CRYPTO_ENABLE_X509=OFF;TINY_CRYPTO_ENABLE_KEY_CHALLENGE=ON;TINY_CRYPTO_KEY_CHALLENGE_ENABLE_ECDSA=ON;TINY_CRYPTO_KEY_CHALLENGE_ENABLE_RSA_V15=OFF;TINY_CRYPTO_KEY_CHALLENGE_ENABLE_RSA_PSS=OFF")
tc_accept(twic_uuid_without_fascn
  "TINY_CRYPTO_ENABLE_TWIC_UUID=ON;TINY_CRYPTO_ENABLE_FASCN=OFF")
tc_accept(taf_without_path
  "${der};TINY_CRYPTO_ENABLE_X509=OFF;TINY_CRYPTO_ENABLE_X509_PATH=OFF;TINY_CRYPTO_ENABLE_TRUST_ANCHOR_FORMAT=ON")
tc_accept(twic_object_with_aes256_default
  "TINY_CRYPTO_ENABLE_TWIC_OBJECT_CRYPTO=ON;TINY_CRYPTO_ENABLE_AES=ON;TINY_CRYPTO_AES_ENABLE_ECB=OFF;TINY_CRYPTO_AES_KEY_BITS=256")
tc_accept(ec_p192_only
  "TINY_CRYPTO_ENABLE_EC=ON;TINY_CRYPTO_EC_ENABLE_P192=ON;TINY_CRYPTO_EC_ENABLE_P256=OFF;TINY_CRYPTO_EC_ENABLE_P384=OFF")
tc_accept(sha384_only
  "TINY_CRYPTO_ENABLE_AES=OFF;${no_sha};TINY_CRYPTO_ENABLE_SHA384=ON")
tc_accept(des_iso9797_only
  "TINY_CRYPTO_ENABLE_AES=OFF;${no_sha};TINY_CRYPTO_ENABLE_DES=ON;${no_des_modes};TINY_CRYPTO_DES_ENABLE_ISO9797=ON")
set(iso9797_verify_paddings
  TINY_CRYPTO_DES_ISO9797_ALG1_TDEA2_GENERATE_PADDINGS=off
  TINY_CRYPTO_DES_ISO9797_ALG1_TDEA2_VERIFY_PADDINGS=off
  TINY_CRYPTO_DES_ISO9797_ALG1_TDEA3_GENERATE_PADDINGS=off
  TINY_CRYPTO_DES_ISO9797_ALG1_TDEA3_VERIFY_PADDINGS=off
  TINY_CRYPTO_DES_ISO9797_ALG3_TDEA2_GENERATE_PADDINGS=off
  TINY_CRYPTO_DES_ISO9797_ALG3_TDEA2_VERIFY_PADDINGS=method2
  TINY_CRYPTO_DES_ISO9797_ALG3_TDEA3_GENERATE_PADDINGS=off
  TINY_CRYPTO_DES_ISO9797_ALG3_TDEA3_VERIFY_PADDINGS=off)
tc_accept(des_iso9797_verify_only
  "TINY_CRYPTO_ENABLE_AES=OFF;${no_sha};TINY_CRYPTO_ENABLE_DES=ON;${no_des_modes};TINY_CRYPTO_DES_ENABLE_ISO9797=ON;${iso9797_verify_paddings}")
tc_accept(sskdf_sha1_only
  "TINY_CRYPTO_ENABLE_SSKDF=ON;${no_sha};TINY_CRYPTO_ENABLE_SHA1=ON")
tc_accept(private_aes_an10922
  "TINY_CRYPTO_ENABLE_AN10922=ON;TINY_CRYPTO_AN10922_ENABLE_AES128=ON;TINY_CRYPTO_AES_KEY_BITS=256;TINY_CRYPTO_AES_ENABLE_CMAC=OFF")
tc_accept(private_tdea_an10922
  "TINY_CRYPTO_ENABLE_AN10922=ON;TINY_CRYPTO_ENABLE_AES=OFF;TINY_CRYPTO_ENABLE_DES=ON;${no_des_modes};TINY_CRYPTO_AN10922_ENABLE_TDEA2=ON")
tc_accept(piv_sm_with_private_sskdf
  "${piv_sm};TINY_CRYPTO_PIV_SM_ENABLE_CS2=ON;TINY_CRYPTO_PIV_SM_ENABLE_CS7=ON;TINY_CRYPTO_SSKDF_SHA256_PUBLIC=OFF;TINY_CRYPTO_SSKDF_SHA384_PUBLIC=OFF")
tc_accept(hkdf_with_private_hmac
  "TINY_CRYPTO_ENABLE_HKDF=ON;TINY_CRYPTO_ENABLE_HMAC=ON;TINY_CRYPTO_SHA256_PUBLIC=OFF;TINY_CRYPTO_HMAC_SHA256_GENERATE=OFF;TINY_CRYPTO_HMAC_SHA256_VERIFY=OFF")


tc_accept(private_aes_cmac_kdf
  "TINY_CRYPTO_ENABLE_AES=ON;TINY_CRYPTO_AES_ENABLE_CMAC=ON;TINY_CRYPTO_ENABLE_KDF=ON;TINY_CRYPTO_AES_CMAC_GENERATE_WIDTHS=none;TINY_CRYPTO_AES_CMAC_VERIFY_WIDTHS=none")
tc_accept(aes256_cmac_pipeline_on_aes128
  "TINY_CRYPTO_ENABLE_AES=ON;TINY_CRYPTO_AES_KEY_BITS=128;TINY_CRYPTO_AES_ENABLE_CMAC=ON;TINY_CRYPTO_ENABLE_KDF=ON;TINY_CRYPTO_AES_CMAC_GENERATE_WIDTHS=none;TINY_CRYPTO_AES_CMAC_VERIFY_WIDTHS=none;TINY_CRYPTO_AES_CMAC_KDF_COUNTER_WIDTHS=none;TINY_CRYPTO_AES_CMAC_KDF_FEEDBACK_WIDTHS=none;TINY_CRYPTO_AES_CMAC_KDF_PIPELINE_WIDTHS=256")
tc_accept(kbkdf_fixed_input_only
  "TINY_CRYPTO_ENABLE_AES=OFF;${no_sha};TINY_CRYPTO_ENABLE_KDF=OFF;TINY_CRYPTO_KBKDF_FIXED_INPUT_PUBLIC=ON")
tc_accept(private_hmac_kbkdf
  "TINY_CRYPTO_ENABLE_KDF=ON;TINY_CRYPTO_ENABLE_HMAC=ON;TINY_CRYPTO_SHA256_PUBLIC=OFF;TINY_CRYPTO_HMAC_SHA256_GENERATE=OFF;TINY_CRYPTO_HMAC_SHA256_VERIFY=OFF;TINY_CRYPTO_KBKDF_SHA256_COUNTER=OFF;TINY_CRYPTO_KBKDF_SHA256_FEEDBACK=OFF;TINY_CRYPTO_KBKDF_SHA256_PIPELINE=ON")
tc_accept(private_des_cmac_kdf
  "TINY_CRYPTO_ENABLE_AES=OFF;TINY_CRYPTO_ENABLE_DES=ON;TINY_CRYPTO_ENABLE_KDF=ON;${no_des_modes};TINY_CRYPTO_DES_CMAC_KDF_PROVIDER=ON")
tc_accept(des_binding_cbc_inverse_only
  "TINY_CRYPTO_ENABLE_AES=OFF;TINY_CRYPTO_ENABLE_DES=ON;${no_des_modes};TINY_CRYPTO_DES_BINDING_CBC_DECRYPT_INVERSE_WIDTHS=tdea2")
tc_accept(des_binding_cfb1_decrypt_only
  "TINY_CRYPTO_ENABLE_AES=OFF;TINY_CRYPTO_ENABLE_DES=ON;${no_des_modes};TINY_CRYPTO_DES_BINDING_CFB1_DECRYPT_WIDTHS=tdea3")
tc_accept(des_cmac_mixed
  "TINY_CRYPTO_ENABLE_DES=ON;${no_des_modes};TINY_CRYPTO_DES_ENABLE_CMAC=ON;TINY_CRYPTO_DES_CMAC_DES_GENERATE=ON;TINY_CRYPTO_DES_CMAC_DES_VERIFY=OFF;TINY_CRYPTO_DES_CMAC_TDEA2_GENERATE=OFF;TINY_CRYPTO_DES_CMAC_TDEA2_VERIFY=ON;TINY_CRYPTO_DES_CMAC_TDEA3_GENERATE=OFF;TINY_CRYPTO_DES_CMAC_TDEA3_VERIFY=OFF")
tc_accept(aes_binding_cbc_decrypt
  "TINY_CRYPTO_ENABLE_AES=ON;TINY_CRYPTO_AES_ENABLE_CTR=OFF;TINY_CRYPTO_AES_BINDING_IV_MODES=ON;TINY_CRYPTO_AES_CBC_DECRYPT_WIDTHS=256")
