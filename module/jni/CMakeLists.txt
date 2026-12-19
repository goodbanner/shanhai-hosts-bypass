cmake_minimum_required(VERSION 3.22.1)
project(shbypass C CXX ASM)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_C_STANDARD 17)
add_compile_options(-Wall -Wextra -fno-exceptions -fno-rtti)

# ---------------------------------------------------------------------------
# shadowhook (ByteDance inline hook, arm64) — static source build
# ---------------------------------------------------------------------------
set(SHADOWHOOK_DIR ${CMAKE_CURRENT_SOURCE_DIR}/shadowhook)
set(SH_ARCH arm64)
file(GLOB SH_SRC
  ${SHADOWHOOK_DIR}/*.c
  ${SHADOWHOOK_DIR}/arch/${SH_ARCH}/*.c
  ${SHADOWHOOK_DIR}/common/*.c
  ${SHADOWHOOK_DIR}/third_party/*/*.c)
file(GLOB SH_ASM ${SHADOWHOOK_DIR}/arch/${SH_ARCH}/*.S)

add_library(shadowhook_src STATIC ${SH_SRC} ${SH_ASM})
target_include_directories(shadowhook_src PUBLIC
  ${SHADOWHOOK_DIR}
  ${SHADOWHOOK_DIR}/include
  ${SHADOWHOOK_DIR}/arch/${SH_ARCH}
  ${SHADOWHOOK_DIR}/common
  ${SHADOWHOOK_DIR}/third_party/xdl
  ${SHADOWHOOK_DIR}/third_party/bsd
  ${SHADOWHOOK_DIR}/third_party/lss)
target_compile_options(shadowhook_src PRIVATE -O2 -Wno-everything)

# ---------------------------------------------------------------------------
# Main Zygisk module
# ---------------------------------------------------------------------------
add_library(shbypass SHARED main.cpp)
target_include_directories(shbypass PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/zygisk
  ${SHADOWHOOK_DIR}/include)
target_link_libraries(shbypass shadowhook_src log)
target_link_options(shbypass PRIVATE -Wl,-z,max-page-size=16384)

# ---------------------------------------------------------------------------
# Root DNS daemon (v12). Independent of Zygisk/shadowhook; runs in ksu domain.
# ---------------------------------------------------------------------------
add_executable(dnsd dnsd.cpp)
target_link_libraries(dnsd log)

# Verification-only IPC client (not packaged into the flashable zip).
add_executable(dnsclient dnsclient.cpp)
