# SPDX-License-Identifier: GPL-2.0-or-later
# Reconfigure the same build tree to catch stale type-size probes.
function(run)
  execute_process(COMMAND ${ARGV} RESULT_VARIABLE status OUTPUT_VARIABLE out ERROR_VARIABLE err)
  if(NOT status EQUAL 0)
    message(FATAL_ERROR "${ARGV}\n${out}\n${err}")
  endif()
endfunction()

function(check_width headers accepted rejected)
  foreach(language c cpp)
    if(language STREQUAL "c")
      set(compiler "${C_COMPILER}" -std=c99)
    else()
      set(compiler "${CXX_COMPILER}" -std=c++11)
    endif()
    set(probe "${BINARY_DIR}/probe.${language}")
    file(WRITE "${probe}" "#include <tiny_crypto/common.h>\n")
    run(${compiler} -I "${headers}" ${ARGN} ${accepted} -fsyntax-only "${probe}")
    execute_process(COMMAND ${compiler} -I "${headers}" ${ARGN} ${rejected} -fsyntax-only "${probe}"
      RESULT_VARIABLE status ERROR_VARIABLE err)
    if(status EQUAL 0 OR NOT err MATCHES "tc_result_width_mismatch")
      message(FATAL_ERROR "Expected ${language} enum mismatch with ${rejected} for ${headers}: ${err}")
    endif()
  endforeach()
endfunction()

foreach(width 1 4)
  if(width EQUAL 1)
    set(accepted -fshort-enums)
    set(rejected -fno-short-enums)
  else()
    set(accepted -fno-short-enums)
    set(rejected -fshort-enums)
  endif()
  run("${CMAKE_COMMAND}" -S "${SOURCE_DIR}" -B "${BINARY_DIR}/library"
    "-DCMAKE_C_COMPILER=${C_COMPILER}" "-DCMAKE_C_FLAGS=${accepted}"
    -DTINY_CRYPTO_BUILD_TESTS=OFF -DTINY_CRYPTO_BUILD_BENCHMARKS=OFF
    "-DCMAKE_INSTALL_PREFIX=${BINARY_DIR}/prefix" -DCMAKE_INSTALL_INCLUDEDIR=include)
  run("${CMAKE_COMMAND}" --build "${BINARY_DIR}/library" --target install --config Release)
  check_width("${BINARY_DIR}/prefix/include" ${accepted} ${rejected})
  check_width("${SOURCE_DIR}/src" ${accepted} ${rejected} -DTC_EXPECTED_RESULT_BYTES=${width})
endforeach()
