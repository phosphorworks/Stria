# SPDX-FileCopyrightText: 2026 Phosphor Works Team
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.25)
project(stria VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(PROJECT_IS_TOP_LEVEL AND NOT CMAKE_CXX_COMPILER_LAUNCHER)
    find_program(CCACHE_PROGRAM ccache)
    if(CCACHE_PROGRAM)
        set(CMAKE_CXX_COMPILER_LAUNCHER "${CCACHE_PROGRAM}")
    endif()
endif()

option(BUILD_TESTING "Build the test suite" OFF)
include(CTest)
include(GNUInstallDirs)

add_library(stria_warnings INTERFACE)
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(stria_warnings INTERFACE
        -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wno-sign-conversion
    )
endif()

add_library(stria_core STATIC
    src/Source.cpp
    src/Diag.cpp
    src/CacheDir.cpp
    src/Lexer.cpp
    src/Ast.cpp
    src/Parser.cpp
    src/Formatter.cpp
    src/Linter.cpp
    src/Lockfile.cpp
    src/LspServer.cpp
    src/Manifest.cpp
    src/ModuleGraph.cpp
    src/CIndex.cpp
    src/Types.cpp
    src/Sema.cpp
    src/Rvsdg.cpp
    src/SpirvEmit.cpp
    src/EmitC.cpp
    src/ObjectFormats.cpp
    src/EmitAarch64.cpp
    src/EmitWasm32.cpp
    src/EmitNative.cpp
    src/Query.cpp
    src/McpServer.cpp
)
target_include_directories(stria_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(stria_core PUBLIC STRIA_VERSION="${PROJECT_VERSION}")
set_source_files_properties(src/ModuleGraph.cpp PROPERTIES
    COMPILE_DEFINITIONS "STRIA_DEFAULT_STD_DIR=\"${CMAKE_INSTALL_FULL_DATADIR}/stria/std\""
)
target_link_libraries(stria_core PRIVATE stria_warnings)

add_executable(stria src/main.cpp)
target_link_libraries(stria PRIVATE stria_core stria_warnings)
install(TARGETS stria RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(DIRECTORY std DESTINATION ${CMAKE_INSTALL_DATADIR}/stria FILES_MATCHING PATTERN "*.stria")

if(PROJECT_IS_TOP_LEVEL AND BUILD_TESTING)
    find_package(GTest REQUIRED)
    include(GoogleTest)

    add_executable(stria_tests
        tests/TestMain.cpp
        tests/TestHelpers.cpp
        tests/SourceTest.cpp
        tests/LexerTest.cpp
        tests/ParserTest.cpp
        tests/DiagJsonTest.cpp
        tests/SemaTest.cpp
        tests/EmitCTest.cpp
        tests/ModuleTest.cpp
        tests/GenericsTest.cpp
        tests/EffectsLinearTest.cpp
        tests/ClosuresFfiStdTest.cpp
        tests/LayoutsSimdTest.cpp
        tests/ConcurrencyTest.cpp
        tests/PerfIntrinsicsTest.cpp
        tests/CImportOverlayTest.cpp
        tests/QueryMcpTest.cpp
        tests/ContainersBorrowsTest.cpp
        tests/KernelRvsdgTest.cpp
        tests/SelfHostFrontendTest.cpp
        tests/SelfHostSemaTest.cpp
        tests/SelfHostBootstrapTest.cpp
        tests/SelfHostCliWorkflowsTest.cpp
        tests/SelfHostToolingTest.cpp
        tests/NativeX86BackendTest.cpp
        tests/NativeTargetsTest.cpp
        tests/NativeOptimizerTest.cpp
        tests/NativePerfParityTest.cpp
        tests/NativeTortureTest.cpp
        tests/CLibraryEmitTest.cpp
        tests/StdEventMathTest.cpp
        tests/StdCliTestingTest.cpp
        tests/CliWorkflowTest.cpp
        tests/CliToolingTest.cpp
        tests/LspServerTest.cpp
        tests/StdCoreFoundationsTest.cpp
        tests/StdSysFoundationsTest.cpp
        tests/StdCompressUuidTest.cpp
        tests/StdLinuxSysTest.cpp
        tests/StdOrderedLogPerfTest.cpp
        tests/StdUnicodeTomlBigintTest.cpp
        tests/StdOsRaceTest.cpp
        tests/StdCryptoTest.cpp
        tests/StdNetProtocolsTest.cpp
        tests/TraitsImplTest.cpp
        tests/FunctionalIterTest.cpp
    )
    target_compile_definitions(stria_tests PRIVATE
        STRIA_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}"
        STRIA_BIN_PATH="$<TARGET_FILE:stria>"
        STRIA_TEST_CACHE_DIR="${CMAKE_CURRENT_BINARY_DIR}/test_selfhost_cache"
    )
    target_link_libraries(stria_tests PRIVATE stria_core stria_warnings GTest::gtest)
    add_dependencies(stria_tests stria)
    gtest_discover_tests(stria_tests)
endif()
