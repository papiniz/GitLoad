cmake_minimum_required(VERSION 3.24)
project(GitLoad VERSION 1.0.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
    add_compile_options(/W4 /EHsc /utf-8 /permissive-)
    add_compile_definitions(UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS)
    # Keep warning level sane for third-party C libs
endif()

include(FetchContent)

# --- Third-party dependencies ---
FetchContent_Declare(
    nlohmann_json
    GIT_REPOSITORY https://github.com/nlohmann/json.git
    GIT_TAG v3.11.3
    GIT_SHALLOW TRUE
)
FetchContent_Declare(
    doctest
    GIT_REPOSITORY https://github.com/doctest/doctest.git
    GIT_TAG v2.4.11
    GIT_SHALLOW TRUE
)
FetchContent_Declare(
    miniz
    GIT_REPOSITORY https://github.com/richgel999/miniz.git
    GIT_TAG 3.0.2
    GIT_SHALLOW TRUE
)
FetchContent_Declare(
    sqlite3_amalg
    URL https://www.sqlite.org/2024/sqlite-amalgamation-3470200.zip
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)

set(BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
set(JSON_BuildTests OFF CACHE BOOL "" FORCE)
set(DOCTEST_WITH_TESTS OFF CACHE BOOL "" FORCE)

FetchContent_MakeAvailable(nlohmann_json doctest miniz sqlite3_amalg)

add_library(sqlite3_static STATIC ${sqlite3_amalg_SOURCE_DIR}/sqlite3.c)
target_include_directories(sqlite3_static PUBLIC ${sqlite3_amalg_SOURCE_DIR})
target_compile_definitions(sqlite3_static PUBLIC SQLITE_THREADSAFE=1 SQLITE_ENABLE_FTS5 SQLITE_ENABLE_JSON1)
if(MSVC)
    target_compile_options(sqlite3_static PRIVATE /w)
endif()

if(TARGET miniz AND MSVC)
    target_compile_options(miniz PRIVATE /w)
endif()

# --- WebView2 SDK discovery ---
set(WEBVIEW2_SDK_DIR "" CACHE PATH "Path to Microsoft.Web.WebView2 native build dir")
if(NOT WEBVIEW2_SDK_DIR)
    file(GLOB _wv2_candidates "$ENV{USERPROFILE}/.nuget/packages/microsoft.web.webview2/*")
    if(_wv2_candidates)
        list(SORT _wv2_candidates)
        list(GET _wv2_candidates -1 _wv2_latest)
        set(WEBVIEW2_SDK_DIR "${_wv2_latest}/build/native")
    endif()
endif()
if(NOT EXISTS "${WEBVIEW2_SDK_DIR}/include/WebView2.h")
    message(FATAL_ERROR "WebView2 SDK not found. Set -DWEBVIEW2_SDK_DIR=<path>/build/native")
endif()
message(STATUS "Using WebView2 SDK: ${WEBVIEW2_SDK_DIR}")

add_library(webview2_sdk INTERFACE)
target_include_directories(webview2_sdk INTERFACE "${WEBVIEW2_SDK_DIR}/include")
target_link_libraries(webview2_sdk INTERFACE "${WEBVIEW2_SDK_DIR}/x64/WebView2Loader.dll.lib")

# --- Common Windows libs ---
set(GITLOAD_WIN_LIBS
    winhttp bcrypt advapi32 crypt32 shell32 ole32 oleaut32 comdlg32 dwmapi uxtheme shlwapi uuid ws2_32 version
)

# --- gitload_crypto (minimal library for gitload_sign tool) ---
add_library(gitload_crypto STATIC
    src/core/crypto_utils.cpp
    src/core/path_utils.cpp
)
target_include_directories(gitload_crypto PUBLIC src)
target_link_libraries(gitload_crypto PUBLIC bcrypt advapi32 crypt32 shlwapi shell32 ole32)

# --- gitload_sign tool (ECDSA P-256 release signing) ---
add_executable(gitload_sign tools/gitload_sign.cpp)
target_link_libraries(gitload_sign PRIVATE gitload_crypto)

# --- gitload_core static library ---
set(GITLOAD_CORE_SOURCES
    src/diagnostics/logger.cpp
    src/core/database.cpp
    src/core/http_client.cpp
    src/settings/settings_manager.cpp
    src/i18n/localization.cpp
    src/auth/credential_store.cpp
    src/auth/github_auth.cpp
    src/github/repo_manager.cpp
    src/scanner/cert_filter.cpp
    src/scanner/pe_inspector.cpp
    src/scanner/fs_scanner.cpp
    src/scanner/security_scanner.cpp
    src/sanitizer/staging_manager.cpp
    src/sanitizer/sanitizer_engine.cpp
    src/diff/diff_engine.cpp
    src/git/git_integration.cpp
    src/git/lfs_manager.cpp
    src/upload/upload_engine.cpp
    src/readme/readme_engine.cpp
    src/updater/update_manager.cpp
)

add_library(gitload_core STATIC ${GITLOAD_CORE_SOURCES})
target_include_directories(gitload_core PUBLIC src)
target_compile_definitions(gitload_core PUBLIC GITLOAD_VERSION="${PROJECT_VERSION}")
target_link_libraries(gitload_core PUBLIC
    gitload_crypto
    nlohmann_json::nlohmann_json
    sqlite3_static
    miniz
    ${GITLOAD_WIN_LIBS}
)

# --- GitLoad GUI executable ---
add_executable(GitLoad WIN32
    src/main.cpp
    src/core/app.cpp
    assets/gitload.rc
)
target_include_directories(GitLoad PRIVATE src)
target_link_libraries(GitLoad PRIVATE gitload_core webview2_sdk)
add_custom_command(TARGET GitLoad POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${WEBVIEW2_SDK_DIR}/x64/WebView2Loader.dll"
        "$<TARGET_FILE_DIR:GitLoad>/WebView2Loader.dll"
    COMMENT "Copying WebView2Loader.dll"
)
if(EXISTS "${CMAKE_SOURCE_DIR}/frontend/dist")
    add_custom_command(TARGET GitLoad POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_directory
            "${CMAKE_SOURCE_DIR}/frontend/dist"
            "$<TARGET_FILE_DIR:GitLoad>/ui"
        COMMENT "Copying frontend dist to ui/"
    )
endif()

# --- Headless CLI tool (self-scan, repo create, release publish, update verification) ---
add_executable(gitload_cli tools/gitload_cli.cpp)
target_link_libraries(gitload_cli PRIVATE gitload_core)

# --- Optional native installer (enabled once payload.zip exists or always with flag) ---
option(GITLOAD_BUILD_INSTALLER "Build GitLoadSetup.exe embedding payload.zip" OFF)
set(GITLOAD_PAYLOAD_ZIP "${CMAKE_BINARY_DIR}/payload.zip" CACHE FILEPATH "Path to payload.zip for installer")
if(GITLOAD_BUILD_INSTALLER)
    if(NOT EXISTS "${GITLOAD_PAYLOAD_ZIP}")
        message(FATAL_ERROR "payload.zip not found at ${GITLOAD_PAYLOAD_ZIP}")
    endif()
    add_executable(GitLoadSetup WIN32
        installer/installer_main.cpp
        installer/installer.rc
    )
    target_include_directories(GitLoadSetup PRIVATE src "${CMAKE_SOURCE_DIR}/assets" "${CMAKE_BINARY_DIR}")
    target_compile_definitions(GitLoadSetup PRIVATE GITLOAD_VERSION="${PROJECT_VERSION}")
    target_link_libraries(GitLoadSetup PRIVATE gitload_crypto miniz shell32 ole32 oleaut32 uuid comctl32 advapi32 dwmapi uxtheme shlwapi)
    set_source_files_properties(installer/installer.rc PROPERTIES OBJECT_DEPENDS "${GITLOAD_PAYLOAD_ZIP}")
endif()

# --- Automated test suite ---
enable_testing()
add_executable(gitload_tests
    tests/test_main.cpp
    tests/test_scanner_certs.cpp
    tests/test_sanitizer_diff.cpp
    tests/test_security_gate.cpp
    tests/test_upload_modes.cpp
    tests/test_updater.cpp
)
target_include_directories(gitload_tests PRIVATE src tests)
target_link_libraries(gitload_tests PRIVATE gitload_core doctest::doctest)
add_test(NAME gitload_tests COMMAND gitload_tests)
