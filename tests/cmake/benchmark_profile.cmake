# SPDX-License-Identifier: GPL-2.0-or-later
function(run)
  execute_process(COMMAND ${ARGV} RESULT_VARIABLE status
    OUTPUT_VARIABLE output ERROR_VARIABLE error)
  if(NOT status EQUAL 0)
    message(FATAL_ERROR "${ARGV}\n${output}\n${error}")
  endif()
  set(last_output "${output}" PARENT_SCOPE)
endfunction()
if(PIV_SM)
  set(target benchmark_piv_sm)
  set(options -DTINY_CRYPTO_RESOURCE_PROFILE=desktop)
  set(expected "PIV SM suite=CS7")
else()
  set(target benchmark_aes)
  set(options -DTINY_CRYPTO_AES_KEY_BITS=256 "-DTINY_CRYPTO_AES_SBOX_MODE=${SBOX}"
    -DTINY_CRYPTO_AES_ENABLE_GCM=ON -DTINY_CRYPTO_AES_GCM_GHASH_MODE=wide)
  set(expected "key_bits=256 aes_sbox=${SBOX_VALUE} ghash=2 wide=0 DES=0 des_sbox=1")
endif()
file(REMOVE_RECURSE "${BINARY_DIR}")
run("${CMAKE_COMMAND}" -S "${SOURCE_DIR}" -B "${BINARY_DIR}"
  "-DCMAKE_C_COMPILER=${C_COMPILER}" -DCMAKE_BUILD_TYPE=Release
  -DTINY_CRYPTO_BUILD_TESTS=OFF -DTINY_CRYPTO_BUILD_BENCHMARKS=ON
  ${options})
run("${CMAKE_COMMAND}" --build "${BINARY_DIR}" --config Release
  --target ${target})
if(EXISTS "${BINARY_DIR}/Release/${target}.exe")
  set(executable "${BINARY_DIR}/Release/${target}.exe")
else()
  set(executable "${BINARY_DIR}/${target}")
endif()
run("${executable}")
if(NOT last_output MATCHES "${expected}")
  message(FATAL_ERROR "Benchmark did not use the requested profile: ${last_output}")
endif()
