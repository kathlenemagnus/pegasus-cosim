cmake_minimum_required(VERSION 3.28)

project(PegasusCoSimFramework C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

################################################################################
# Sparta
#
# Point SPARTA_SEARCH_DIR at a Sparta install, e.g.
#   cmake -B build -DSPARTA_SEARCH_DIR=/path/to/sparta_install

if(NOT DEFINED SPARTA_SEARCH_DIR)
  message(FATAL_ERROR "Please provide the Sparta install location: -DSPARTA_SEARCH_DIR=<directory>")
endif()

################################################################################
# Spike
#
# Pegasus pulls Spike in with FetchContent. Use our Spike submodule instead
# of letting it clone a fresh copy into the Pegasus source tree.

set(FETCHCONTENT_SOURCE_DIR_SPIKE ${PROJECT_SOURCE_DIR}/spike CACHE PATH "Spike source directory")

################################################################################
# Pegasus

add_subdirectory(pegasus)

file (CREATE_LINK ${PROJECT_SOURCE_DIR}/pegasus/arch       ${CMAKE_CURRENT_BINARY_DIR}/arch SYMBOLIC)
file (CREATE_LINK ${PROJECT_SOURCE_DIR}/pegasus/mavis/json ${CMAKE_CURRENT_BINARY_DIR}/mavis_json SYMBOLIC)

################################################################################
# Spike (built from the spike submodule with its autotools build)
#
# Spike is configured, built and installed into the build directory. Its
# libriscv shared library carries Spike's own copy of softfloat, which keeps it
# separate from the softfloat that Pegasus links statically.

include(ExternalProject)
include(ProcessorCount)
ProcessorCount(SPIKE_BUILD_JOBS)
if(SPIKE_BUILD_JOBS EQUAL 0)
  set(SPIKE_BUILD_JOBS 1)
endif()

set(SPIKE_SOURCE_DIR  ${PROJECT_SOURCE_DIR}/spike)
set(SPIKE_BUILD_DIR   ${CMAKE_BINARY_DIR}/spike-build)
set(SPIKE_INSTALL_DIR ${CMAKE_BINARY_DIR}/spike-install)
set(SPIKE_RISCV_LIB   ${SPIKE_INSTALL_DIR}/lib/libriscv.so)

ExternalProject_Add(spike_build
  SOURCE_DIR        ${SPIKE_SOURCE_DIR}
  BINARY_DIR        ${SPIKE_BUILD_DIR}
  INSTALL_DIR       ${SPIKE_INSTALL_DIR}
  # SpikeCoSim runs Spike without a device tree, so the device-tree compiler is
  # not needed. Presetting DTC to any absolute path skips configure's check for
  # it (Spike always runs "dtc" by name when it does need one).
  CONFIGURE_COMMAND ${SPIKE_SOURCE_DIR}/configure
                      --prefix=${SPIKE_INSTALL_DIR}
                      --without-boost --without-boost-asio --without-boost-regex
                      DTC=/usr/bin/true
  BUILD_COMMAND     make -j${SPIKE_BUILD_JOBS}
  INSTALL_COMMAND   make install
  BUILD_ALWAYS      FALSE
  BUILD_BYPRODUCTS  ${SPIKE_RISCV_LIB}
)

# The include directory must exist at configure time for the imported target
file(MAKE_DIRECTORY ${SPIKE_INSTALL_DIR}/include)

add_library(spike_riscv SHARED IMPORTED GLOBAL)
set_target_properties(spike_riscv PROPERTIES
  IMPORTED_LOCATION ${SPIKE_RISCV_LIB}
  INTERFACE_SYSTEM_INCLUDE_DIRECTORIES ${SPIKE_INSTALL_DIR}/include
  INTERFACE_INCLUDE_DIRECTORIES ${SPIKE_INSTALL_DIR}/include
)
add_dependencies(spike_riscv spike_build)

################################################################################
# CoSim framework

# Spike implementation of the Pegasus CoSim API
add_library(spikecosimlib STATIC src/SpikeCoSim.cpp)
target_include_directories(spikecosimlib PUBLIC ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(spikecosimlib PUBLIC pegasuscosimlib spike_riscv)

add_executable(run_cosim src/run_cosim.cpp src/CoSimCompare.cpp)
target_link_libraries(run_cosim PRIVATE pegasuscosimlib spikecosimlib)
# Pegasus otherwise looks for its ISA and uarch files relative to the current directory
target_compile_definitions(run_cosim PRIVATE
  PEGASUS_ISA_JSON_DIR="${PROJECT_SOURCE_DIR}/pegasus/mavis/json"
  PEGASUS_ARCH_DIR="${PROJECT_SOURCE_DIR}/pegasus/arch"
)
