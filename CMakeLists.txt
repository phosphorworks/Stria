# SPDX-FileCopyrightText: 2026 Phosphor Works Team
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.25)
project(stria VERSION 0.1.0 LANGUAGES C CXX)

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
option(STRIA_INSTALL_BOOTSTRAP "Install the C++ bootstrap seed compiler as stria-bootstrap" OFF)
include(CTest)
include(CMakePackageConfigHelpers)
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
    src/BuildCache.cpp
    src/ModuleCache.cpp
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
    src/Dwarf5.cpp
    src/EmitAarch64.cpp
    src/EmitWasm32.cpp
    src/EmitNative.cpp
    src/LinearRegex.cpp
    src/Query.cpp
    src/McpServer.cpp
)
target_include_directories(stria_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(stria_core PUBLIC STRIA_VERSION="${PROJECT_VERSION}")
set_source_files_properties(src/ModuleGraph.cpp PROPERTIES
    COMPILE_DEFINITIONS "STRIA_DEFAULT_STD_DIR=\"${CMAKE_INSTALL_FULL_DATADIR}/stria/std\""
)
target_link_libraries(stria_core PRIVATE stria_warnings)

add_executable(stria-bootstrap src/main.cpp)
target_link_libraries(stria-bootstrap PRIVATE stria_core stria_warnings)

file(GLOB_RECURSE STRIA_SELFHOST_COMPILER_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/compiler/src/*.stria"
)
list(SORT STRIA_SELFHOST_COMPILER_SOURCES)
file(GLOB_RECURSE STRIA_SELFHOST_STD_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/std/*.stria"
)
list(SORT STRIA_SELFHOST_STD_SOURCES)
set(STRIA_SELFHOST_INPUTS
    "${CMAKE_CURRENT_SOURCE_DIR}/compiler/stria.toml"
    ${STRIA_SELFHOST_COMPILER_SOURCES}
    ${STRIA_SELFHOST_STD_SOURCES}
)

set(STRIA_SELFHOST_BUILD_DIR "${CMAKE_CURRENT_BINARY_DIR}/selfhost_build")
set(STRIA_SELFHOST_STAGE_COMPILER "${STRIA_SELFHOST_BUILD_DIR}/compiler")
set(STRIA_SELFHOST_BIN "${CMAKE_CURRENT_BINARY_DIR}/stria${CMAKE_EXECUTABLE_SUFFIX}")
set(STRIA_SELFHOST_STAMP "${STRIA_SELFHOST_BUILD_DIR}/stria.sha256")
set(STRIA_SELFHOST_STAMP_SCRIPT "${CMAKE_CURRENT_BINARY_DIR}/write_selfhost_stamp.cmake")

set(STRIA_SELFHOST_INPUTS_QUOTED "")
foreach(_stria_in IN LISTS STRIA_SELFHOST_INPUTS)
    string(APPEND STRIA_SELFHOST_INPUTS_QUOTED "    \"${_stria_in}\"\n")
endforeach()

file(CONFIGURE
    OUTPUT "${STRIA_SELFHOST_STAMP_SCRIPT}"
    CONTENT
"# SPDX-FileCopyrightText: 2026 Phosphor Works Team
# SPDX-License-Identifier: GPL-3.0-or-later
if(STRIA_SET_EXEC)
    file(CHMOD \"\${STRIA_SELFHOST_TMP}\"
        PERMISSIONS
            OWNER_READ OWNER_WRITE OWNER_EXECUTE
            GROUP_READ GROUP_EXECUTE
            WORLD_READ WORLD_EXECUTE
    )
endif()
file(RENAME \"\${STRIA_SELFHOST_TMP}\" \"\${STRIA_SELFHOST_BIN}\")
set(_files
    \"\${STRIA_BOOTSTRAP_BIN}\"
@STRIA_SELFHOST_INPUTS_QUOTED@    \"\${STRIA_SELFHOST_BIN}\"
)
set(_out \"\")
foreach(_f IN LISTS _files)
    file(SHA256 \"\${_f}\" _h)
    string(APPEND _out \"\${_h}  \${_f}\\n\")
endforeach()
file(WRITE \"\${STRIA_SELFHOST_STAMP}.tmp\" \"\${_out}\")
file(RENAME \"\${STRIA_SELFHOST_STAMP}.tmp\" \"\${STRIA_SELFHOST_STAMP}\")
"
    @ONLY
)

set(STRIA_SELFHOST_C_LINK_FLAGS "")
if(NOT WIN32)
    list(APPEND STRIA_SELFHOST_C_LINK_FLAGS -lm -pthread)
endif()

set(STRIA_SELFHOST_CC_CMD "${CMAKE_C_COMPILER}")
if(CMAKE_C_COMPILER_ARG1)
    set(_stria_cc_extra_args "${CMAKE_C_COMPILER_ARG1}")
    separate_arguments(_stria_cc_extra_args)
    list(APPEND STRIA_SELFHOST_CC_CMD ${_stria_cc_extra_args})
endif()

set(STRIA_HOST_RUN_PREFIX "")
if(CMAKE_CROSSCOMPILING)
    if(CMAKE_CROSSCOMPILING_EMULATOR)
        set(STRIA_HOST_RUN_PREFIX ${CMAKE_CROSSCOMPILING_EMULATOR})
    else()
        message(FATAL_ERROR
            "Cross-compiling Stria requires CMAKE_CROSSCOMPILING_EMULATOR to run stria-bootstrap on the build host.")
    endif()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux"
   AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$"
   AND NOT CMAKE_CROSSCOMPILING)
    add_custom_command(
        OUTPUT "${STRIA_SELFHOST_BIN}" "${STRIA_SELFHOST_STAMP}"
        COMMAND ${CMAKE_COMMAND} -E rm -rf "${STRIA_SELFHOST_BUILD_DIR}"
        COMMAND ${CMAKE_COMMAND} -E make_directory "${STRIA_SELFHOST_STAGE_COMPILER}"
        COMMAND ${CMAKE_COMMAND} -E copy
            "${CMAKE_CURRENT_SOURCE_DIR}/compiler/stria.toml"
            "${STRIA_SELFHOST_STAGE_COMPILER}/stria.toml"
        COMMAND ${CMAKE_COMMAND} -E copy_directory
            "${CMAKE_CURRENT_SOURCE_DIR}/compiler/src"
            "${STRIA_SELFHOST_STAGE_COMPILER}/src"
        COMMAND ${CMAKE_COMMAND} -E env
            "STRIA_STD_DIR=${CMAKE_CURRENT_SOURCE_DIR}/std"
            $<TARGET_FILE:stria-bootstrap>
            emit-c "${STRIA_SELFHOST_STAGE_COMPILER}"
            -o "${STRIA_SELFHOST_BUILD_DIR}/gen1.c"
        COMMAND ${STRIA_SELFHOST_CC_CMD} -std=c11 -O0
            "${STRIA_SELFHOST_BUILD_DIR}/gen1.c"
            -o "${STRIA_SELFHOST_BUILD_DIR}/stria_gen1"
            ${STRIA_SELFHOST_C_LINK_FLAGS}
        COMMAND ${CMAKE_COMMAND} -E env
            "STRIA_STD_DIR=${CMAKE_CURRENT_SOURCE_DIR}/std"
            "STRIA_NO_CACHE=1"
            "PATH="
            "${STRIA_SELFHOST_BUILD_DIR}/stria_gen1"
            build-native "${STRIA_SELFHOST_STAGE_COMPILER}"
            -o "${STRIA_SELFHOST_BUILD_DIR}/stria.tmp"
        COMMAND ${CMAKE_COMMAND}
            "-DSTRIA_BOOTSTRAP_BIN=$<TARGET_FILE:stria-bootstrap>"
            "-DSTRIA_SELFHOST_TMP=${STRIA_SELFHOST_BUILD_DIR}/stria.tmp"
            "-DSTRIA_SELFHOST_BIN=${STRIA_SELFHOST_BIN}"
            "-DSTRIA_SELFHOST_STAMP=${STRIA_SELFHOST_STAMP}"
            -DSTRIA_SET_EXEC=ON
            -P "${STRIA_SELFHOST_STAMP_SCRIPT}"
        DEPENDS stria-bootstrap "${STRIA_SELFHOST_STAMP_SCRIPT}" ${STRIA_SELFHOST_INPUTS}
        COMMENT "Building self-hosted native stria compiler"
        VERBATIM
    )
else()
    add_custom_command(
        OUTPUT "${STRIA_SELFHOST_BIN}" "${STRIA_SELFHOST_STAMP}"
        COMMAND ${CMAKE_COMMAND} -E rm -rf "${STRIA_SELFHOST_BUILD_DIR}"
        COMMAND ${CMAKE_COMMAND} -E make_directory "${STRIA_SELFHOST_STAGE_COMPILER}"
        COMMAND ${CMAKE_COMMAND} -E copy
            "${CMAKE_CURRENT_SOURCE_DIR}/compiler/stria.toml"
            "${STRIA_SELFHOST_STAGE_COMPILER}/stria.toml"
        COMMAND ${CMAKE_COMMAND} -E copy_directory
            "${CMAKE_CURRENT_SOURCE_DIR}/compiler/src"
            "${STRIA_SELFHOST_STAGE_COMPILER}/src"
        COMMAND ${CMAKE_COMMAND} -E env
            "STRIA_STD_DIR=${CMAKE_CURRENT_SOURCE_DIR}/std"
            ${STRIA_HOST_RUN_PREFIX}
            $<TARGET_FILE:stria-bootstrap>
            emit-c "${STRIA_SELFHOST_STAGE_COMPILER}"
            -o "${STRIA_SELFHOST_BUILD_DIR}/gen1.c"
        COMMAND ${STRIA_SELFHOST_CC_CMD} -std=c11 -O0
            "${STRIA_SELFHOST_BUILD_DIR}/gen1.c"
            -o "${STRIA_SELFHOST_BUILD_DIR}/stria_gen1${CMAKE_EXECUTABLE_SUFFIX}"
            ${STRIA_SELFHOST_C_LINK_FLAGS}
        COMMAND ${CMAKE_COMMAND} -E env
            "STRIA_STD_DIR=${CMAKE_CURRENT_SOURCE_DIR}/std"
            ${STRIA_HOST_RUN_PREFIX}
            "${STRIA_SELFHOST_BUILD_DIR}/stria_gen1${CMAKE_EXECUTABLE_SUFFIX}"
            emit-c "${STRIA_SELFHOST_STAGE_COMPILER}"
            -o "${STRIA_SELFHOST_BUILD_DIR}/gen2.c"
        COMMAND ${STRIA_SELFHOST_CC_CMD} -std=c11 -O2
            "${STRIA_SELFHOST_BUILD_DIR}/gen2.c"
            -o "${STRIA_SELFHOST_BUILD_DIR}/stria.tmp${CMAKE_EXECUTABLE_SUFFIX}"
            ${STRIA_SELFHOST_C_LINK_FLAGS}
        COMMAND ${CMAKE_COMMAND}
            "-DSTRIA_BOOTSTRAP_BIN=$<TARGET_FILE:stria-bootstrap>"
            "-DSTRIA_SELFHOST_TMP=${STRIA_SELFHOST_BUILD_DIR}/stria.tmp${CMAKE_EXECUTABLE_SUFFIX}"
            "-DSTRIA_SELFHOST_BIN=${STRIA_SELFHOST_BIN}"
            "-DSTRIA_SELFHOST_STAMP=${STRIA_SELFHOST_STAMP}"
            -DSTRIA_SET_EXEC=OFF
            -P "${STRIA_SELFHOST_STAMP_SCRIPT}"
        DEPENDS stria-bootstrap "${STRIA_SELFHOST_STAMP_SCRIPT}" ${STRIA_SELFHOST_INPUTS}
        COMMENT "Building self-hosted stria compiler"
        VERBATIM
    )
endif()

add_custom_target(stria_selfhost ALL DEPENDS "${STRIA_SELFHOST_BIN}" "${STRIA_SELFHOST_STAMP}")

install(PROGRAMS "${STRIA_SELFHOST_BIN}" DESTINATION ${CMAKE_INSTALL_BINDIR})
if(STRIA_INSTALL_BOOTSTRAP)
    install(TARGETS stria-bootstrap RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()
install(DIRECTORY std
    DESTINATION ${CMAKE_INSTALL_DATADIR}/stria
    FILES_MATCHING
    PATTERN "*.stria"
    PATTERN ".stria-cache" EXCLUDE
)

set(STRIA_INSTALL_CMAKEDIR "${CMAKE_INSTALL_LIBDIR}/cmake/Stria")
set(STRIA_INSTALL_BINDIR "${CMAKE_INSTALL_BINDIR}")
set(STRIA_INSTALL_STDDIR "${CMAKE_INSTALL_DATADIR}/stria/std")

configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/StriaConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/StriaConfig.cmake"
    INSTALL_DESTINATION "${STRIA_INSTALL_CMAKEDIR}"
    PATH_VARS STRIA_INSTALL_BINDIR STRIA_INSTALL_STDDIR
)

write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/StriaConfigVersion.cmake"
    VERSION "${PROJECT_VERSION}"
    COMPATIBILITY SameMajorVersion
)

install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/StriaConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/StriaConfigVersion.cmake"
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/StriaHelpers.cmake"
    DESTINATION "${STRIA_INSTALL_CMAKEDIR}"
)

if(PROJECT_IS_TOP_LEVEL AND BUILD_TESTING)
    find_package(GTest REQUIRED)
    find_package(Threads REQUIRED)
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
        tests/GitDepSubdirTest.cpp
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
        tests/SpirvGraphicsShaderTest.cpp
        tests/SpirvComputeSyncTest.cpp
        tests/SpirvImagesModesBuiltinsTest.cpp
        tests/SpirvTexturesArraysTest.cpp
        tests/SpirvMatricesOpsTest.cpp
        tests/SpirvControlFlowHelpersSpecConstTest.cpp
        tests/SpirvToolingAndBackendParityTest.cpp
        tests/SelfHostFrontendTest.cpp
        tests/SelfHostSemaTest.cpp
        tests/SelfHostBootstrapTest.cpp
        tests/SelfHostCliWorkflowsTest.cpp
        tests/SelfHostInstallTest.cpp
        tests/SelfHostToolingTest.cpp
        tests/NativeX86BackendTest.cpp
        tests/NativeLirBackendTest.cpp
        tests/NativeDwarfDebugTest.cpp
        tests/NativeElfObjectLibTest.cpp
        tests/NativeTargetsTest.cpp
        tests/NativeAarch64PeMachoParityTest.cpp
        tests/NativeAarch64LirTest.cpp
        tests/NativeOptimizerTest.cpp
        tests/NativePerfParityTest.cpp
        tests/NativeTortureTest.cpp
        tests/NativeMtAllocTest.cpp
        tests/NativeDynLinkCAbiTest.cpp
        tests/DynLinkCAbiThreadConformanceTest.cpp
        tests/CLibraryEmitTest.cpp
        tests/CppExportAbiTest.cpp
        tests/StdEventMathTest.cpp
        tests/StdCliTestingTest.cpp
        tests/CliWorkflowTest.cpp
        tests/BuildCacheTest.cpp
        tests/IncrementalModuleCacheTest.cpp
        tests/CliToolingTest.cpp
        tests/LspServerTest.cpp
        tests/StdCoreFoundationsTest.cpp
        tests/StdSysFoundationsTest.cpp
        tests/StdSyncTest.cpp
        tests/UnifiedWorkstealingPoolTest.cpp
        tests/StdSpscRingTest.cpp
        tests/StdCompressUuidTest.cpp
        tests/StdCompressArchiveFullSpecTest.cpp
        tests/StdLz4CsvMimeCivilTest.cpp
        tests/StdLinuxSysTest.cpp
        tests/StdSysIoUringProcTest.cpp
        tests/StdOrderedLogPerfTest.cpp
        tests/StdUnicodeTomlBigintTest.cpp
        tests/StdOsRaceTest.cpp
        tests/StdCryptoTest.cpp
        tests/StdCryptoRsaP384Test.cpp
        tests/StdTls13X509FullSpecTest.cpp
        tests/StdCryptoTlsX509ConformanceTest.cpp
        tests/StdNetProtocolsTest.cpp
        tests/TraitsImplTest.cpp
        tests/FunctionalIterTest.cpp
        tests/BuiltinsNumericParityTest.cpp
        tests/BuiltinsCompletenessTest.cpp
        tests/TargetDispatchTest.cpp
        tests/EmbedBytesTest.cpp
        tests/EmbedSpirvConformanceTest.cpp
        tests/StdCollectionsAllocTest.cpp
        tests/StdPathPerfUuidTest.cpp
        tests/StdCrossOsSysLogTest.cpp
        tests/StdCrossOsFsIoSyncTest.cpp
        tests/StdCrossOsNetProcSysTest.cpp
        tests/StdSpecTomlSyncBigintTest.cpp
        tests/CompilerUiErgonomicsTest.cpp
        tests/StdSpecUnicodeRegexEncodingTest.cpp
        tests/StdSpecTarHttpDnsCryptoTest.cpp
        tests/StdSpecJsonSemverPercentUtf16Test.cpp
        tests/StdSpecSyncCollectionsCliAeadTest.cpp
        tests/StdP2CompleteTest.cpp
        tests/StdUnicodeRegexConformanceTest.cpp
        tests/StdProtocolsFormatsConformanceTest.cpp
        tests/StdBacktraceTest.cpp
        tests/CustomAttrTest.cpp
        tests/ComptimeReflectionTest.cpp
        tests/SpirvExtCapAttrTest.cpp
        tests/NamedCapHandlerTest.cpp
    )
    target_compile_definitions(stria_tests PRIVATE
        STRIA_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}"
        STRIA_BUILD_DIR="${CMAKE_CURRENT_BINARY_DIR}"
        STRIA_CMAKE_COMMAND="${CMAKE_COMMAND}"
        STRIA_BIN_PATH="$<TARGET_FILE:stria-bootstrap>"
        STRIA_BOOTSTRAP_BIN_PATH="$<TARGET_FILE:stria-bootstrap>"
        STRIA_SELFHOST_BIN_PATH="${STRIA_SELFHOST_BIN}"
        STRIA_SELFHOST_STAMP_PATH="${STRIA_SELFHOST_STAMP}"
        STRIA_INSTALL_CMAKEDIR="${STRIA_INSTALL_CMAKEDIR}"
        STRIA_TEST_CACHE_DIR="${CMAKE_CURRENT_BINARY_DIR}/test_selfhost_cache"
    )
    target_link_libraries(stria_tests PRIVATE stria_core stria_warnings GTest::gtest Threads::Threads)
    add_dependencies(stria_tests stria-bootstrap stria_selfhost)
    gtest_discover_tests(stria_tests)
    set_property(DIRECTORY APPEND PROPERTY TEST_INCLUDE_FILES
        "${CMAKE_CURRENT_SOURCE_DIR}/cmake/SetTestCosts.cmake"
    )
endif()
