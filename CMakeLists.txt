cmake_minimum_required(VERSION 3.20)
project(dx11_overlay LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include(FetchContent)
FetchContent_Declare(
    imgui
    GIT_REPOSITORY https://github.com/ocornut/imgui.git
    GIT_TAG v1.91.5
)
FetchContent_MakeAvailable(imgui)

add_library(imgui STATIC
    ${imgui_SOURCE_DIR}/imgui.cpp
    ${imgui_SOURCE_DIR}/imgui_draw.cpp
    ${imgui_SOURCE_DIR}/imgui_tables.cpp
    ${imgui_SOURCE_DIR}/imgui_widgets.cpp
    ${imgui_SOURCE_DIR}/imgui_demo.cpp
    ${imgui_SOURCE_DIR}/backends/imgui_impl_win32.cpp
    ${imgui_SOURCE_DIR}/backends/imgui_impl_dx11.cpp
)
target_include_directories(imgui PUBLIC
    ${imgui_SOURCE_DIR}
    ${imgui_SOURCE_DIR}/backends
)

add_executable(dx11_overlay WIN32
    src/main.cpp
    src/memory.cpp
    src/esp.cpp
    src/offsets.cpp
    src/spoofer.cpp
)
target_link_libraries(dx11_overlay PRIVATE imgui d3d11 dxgi d3dcompiler dwmapi shell32 advapi32 setupapi)

if(MSVC)
    target_compile_options(dx11_overlay PRIVATE /W4 /permissive-)
    target_compile_definitions(dx11_overlay PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS)
    # embed manifest for admin auto-elevation
    set_target_properties(dx11_overlay PROPERTIES
        LINK_FLAGS "/MANIFESTUAC:\"level='requireAdministrator' uiAccess='false'\"")
else()
    target_compile_options(dx11_overlay PRIVATE -Wall -Wextra)
endif()

# standalone spoofer (console app, no overlay/imgui)
add_executable(jb_spoofer
    src/spoofer_main.cpp
    src/spoofer.cpp
)
target_link_libraries(jb_spoofer PRIVATE advapi32 setupapi)
if(MSVC)
    target_compile_options(jb_spoofer PRIVATE /W4 /permissive-)
    target_compile_definitions(jb_spoofer PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS)
    set_target_properties(jb_spoofer PROPERTIES
        LINK_FLAGS "/MANIFESTUAC:\"level='requireAdministrator' uiAccess='false'\"")
endif()

# copy offsets.cfg next to exe on every build
add_custom_command(TARGET dx11_overlay POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_SOURCE_DIR}/offsets.cfg"
        "$<TARGET_FILE_DIR:dx11_overlay>/offsets.cfg"
    COMMENT "Copying offsets.cfg to output directory"
)

# ---- FiveM overlay (external ESP + smooth aim) ----
add_executable(fivem_overlay WIN32
    src/fivem_main.cpp
    src/fivem_esp.cpp
    src/fivem_rage.cpp
    src/memory.cpp
)
target_link_libraries(fivem_overlay PRIVATE imgui d3d11 dxgi d3dcompiler dwmapi shell32 advapi32 setupapi)
if(MSVC)
    target_compile_options(fivem_overlay PRIVATE /W4 /permissive-)
    target_compile_definitions(fivem_overlay PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS)
    set_target_properties(fivem_overlay PROPERTIES
        LINK_FLAGS "/MANIFESTUAC:\"level='requireAdministrator' uiAccess='false'\"")
else()
    target_compile_options(fivem_overlay PRIVATE -Wall -Wextra)
endif()
add_custom_command(TARGET fivem_overlay POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_SOURCE_DIR}/fivem_offsets.cfg"
        "$<TARGET_FILE_DIR:fivem_overlay>/fivem_offsets.cfg"
    COMMENT "Copying fivem_offsets.cfg to output directory"
)

# ---- FiveM silent aim (no ESP, aim + trigger only) ----
# console subsystem so the exe always has a visible console for errors
add_executable(fivem_silent
    src/fivem_silent_main.cpp
    src/fivem_silent.cpp
    src/fivem_rage.cpp
    src/memory.cpp
)
target_link_libraries(fivem_silent PRIVATE imgui d3d11 dxgi d3dcompiler dwmapi shell32 advapi32 setupapi)
if(MSVC)
    target_compile_options(fivem_silent PRIVATE /W4 /permissive-)
    target_compile_definitions(fivem_silent PRIVATE UNICODE _UNICODE NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS)
    # static CRT so no vcruntime140.dll dependency
    set_property(TARGET fivem_silent PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    set_target_properties(fivem_silent PROPERTIES
        LINK_FLAGS "/MANIFESTUAC:\"level='requireAdministrator' uiAccess='false'\"")
else()
    target_compile_options(fivem_silent PRIVATE -Wall -Wextra)
endif()
# imgui also needs static CRT to match
set_property(TARGET imgui PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
add_custom_command(TARGET fivem_silent POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_SOURCE_DIR}/fivem_offsets.cfg"
        "$<TARGET_FILE_DIR:fivem_silent>/fivem_offsets.cfg"
    COMMENT "Copying fivem_offsets.cfg to output directory"
)
