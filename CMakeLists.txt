# SPDX-FileCopyrightText: 2026 Phosphor Works Team
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.25)
project(stria VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

include(CTest)
include(GNUInstallDirs)

if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    add_compile_options(-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wno-sign-conversion)
endif()

add_library(stria_core STATIC
    src/Source.cpp
    src/Diag.cpp
    src/Lexer.cpp
    src/Ast.cpp
    src/Parser.cpp
)
target_include_directories(stria_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)

add_executable(stria src/main.cpp)
target_link_libraries(stria PRIVATE stria_core)
install(TARGETS stria RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

if(BUILD_TESTING)
    find_package(GTest REQUIRED)
    include(GoogleTest)

    add_executable(stria_tests
        tests/LexerTest.cpp
        tests/ParserTest.cpp
        tests/DiagJsonTest.cpp
    )
    target_link_libraries(stria_tests PRIVATE stria_core GTest::gtest_main)
    gtest_discover_tests(stria_tests)
endif()
