cmake_minimum_required(VERSION 3.20)
project(secretguard VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release)
endif()

option(SECRETGUARD_SANITIZE "Build with address and undefined behavior sanitizers" OFF)

add_library(secretguard_core STATIC
  src/json.cpp
  src/sha256.cpp
  src/glob.cpp
  src/detect.cpp
  src/config.cpp
  src/paths.cpp
  src/shell.cpp
  src/engine.cpp
  src/app.cpp)
target_include_directories(secretguard_core PUBLIC src)
target_compile_options(secretguard_core PRIVATE -Wall -Wextra -Wpedantic)
if(SECRETGUARD_SANITIZE)
  target_compile_options(secretguard_core PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
  target_link_options(secretguard_core PUBLIC -fsanitize=address,undefined)
endif()

add_executable(secretguard src/main.cpp)
target_link_libraries(secretguard PRIVATE secretguard_core)

include(GNUInstallDirs)
install(TARGETS secretguard RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

include(CTest)
if(BUILD_TESTING)
  add_executable(secretguard_tests tests/test_main.cpp)
  target_link_libraries(secretguard_tests PRIVATE secretguard_core)
  add_test(NAME unit COMMAND secretguard_tests)
  add_test(NAME e2e COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e.sh $<TARGET_FILE:secretguard>)
endif()
