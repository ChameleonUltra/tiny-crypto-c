# SPDX-License-Identifier: GPL-2.0-or-later
cmake_minimum_required(VERSION 3.24)

if(NOT SOURCE_DIR OR NOT BINARY_DIR OR NOT C_COMPILER)
  message(FATAL_ERROR "SOURCE_DIR, BINARY_DIR and C_COMPILER are required")
endif()

# A source archive contains the build inputs but omits the development trees.
file(REMOVE_RECURSE "${BINARY_DIR}")
set(source "${BINARY_DIR}/source")
set(build "${BINARY_DIR}/build")
file(COPY "${SOURCE_DIR}/CMakeLists.txt" "${SOURCE_DIR}/cmake" "${SOURCE_DIR}/src"
  "${SOURCE_DIR}/benchmarks" "${SOURCE_DIR}/LICENSE" "${SOURCE_DIR}/LICENSES"
  DESTINATION "${source}")
execute_process(COMMAND "${CMAKE_COMMAND}" -S "${source}" -B "${build}"
  "-DCMAKE_C_COMPILER=${C_COMPILER}" COMMAND_ERROR_IS_FATAL ANY)
file(STRINGS "${build}/CMakeCache.txt" cache)
foreach(option TINY_CRYPTO_BUILD_TESTS TINY_CRYPTO_BUILD_BENCHMARKS)
  if(NOT "${option}:BOOL=OFF" IN_LIST cache)
    message(FATAL_ERROR "${option} should default to OFF in a source archive")
  endif()
endforeach()
execute_process(COMMAND "${CMAKE_COMMAND}" --build "${build}" --config Release
  COMMAND_ERROR_IS_FATAL ANY)
execute_process(COMMAND "${CMAKE_COMMAND}" --install "${build}" --config Release
  --prefix "${BINARY_DIR}/install" COMMAND_ERROR_IS_FATAL ANY)
