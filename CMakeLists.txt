# Copyright (c) 2025-2026 BlackShield LDA
# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.16)
project(shieldnet-client VERSION 1.0.2 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_VISIBILITY_PRESET hidden)
set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

option(BUILD_SHARED_LIBS "Build libshieldnet-client as a shared library" ON)
option(SNC_TESTING "Build the tests and the SNC_TESTING hooks" OFF)
option(SNC_WERROR "Treat warnings in this library's own sources and examples as errors (CI)" OFF)

set(SNC_WARN -Wall -Wextra -Wpedantic)
if(SNC_WERROR)
    list(APPEND SNC_WARN -Werror)
endif()

# The protocol core. Only its source lists are used, never its own CMakeLists.txt.
set(SHIELDNET_DIR "${CMAKE_CURRENT_LIST_DIR}/../libshieldnet" CACHE PATH "libshieldnet checkout")
include(${SHIELDNET_DIR}/shieldnet.cmake)

include(GNUInstallDirs)
find_package(PkgConfig REQUIRED)
# A cross build (MinGW-w64) must not find the build host's libsodium there.
if(NOT CMAKE_CROSSCOMPILING)
    set(ENV{PKG_CONFIG_PATH} "$ENV{PKG_CONFIG_PATH}:$ENV{HOME}/.local/lib/pkgconfig")
endif()
# crypto_kdf_hkdf_sha256_* first shipped in libsodium 1.0.19.
find_package(Threads REQUIRED)
pkg_check_modules(SODIUM REQUIRED libsodium>=1.0.19)

# The platform layer (src/plat.h): Win32 on Windows (MinGW-w64; MSVC is not supported, the
# library needs C11 <stdatomic.h>), POSIX everywhere else. SNC_SYSTEM_LIBS is what it links.
if(WIN32)
    set(SNC_PLAT_SOURCE src/plat_win32.c)
    set(SNC_SYSTEM_LIBS ws2_32 iphlpapi winmm)
    set(SNC_PC_LIBS_PRIVATE "-lws2_32 -liphlpapi -lwinmm")
else()
    set(SNC_PLAT_SOURCE src/plat_posix.c)
    set(SNC_SYSTEM_LIBS Threads::Threads)
    set(SNC_PC_LIBS_PRIVATE "-pthread")
endif()

# Every src/*.c plus the client libshieldnet sources. The public libraries are built
# from it, and tests link it directly so internal functions and SNC_TESTING hooks are
# reachable regardless of -fvisibility=hidden.
add_library(snc_core OBJECT
    src/snc.c
    ${SNC_PLAT_SOURCE}
    src/disc.c
    ${SHIELDNET_CLIENT_SOURCES}
    ${SHIELDNET_VENDOR_SOURCES}
)
target_include_directories(snc_core
    PUBLIC  ${CMAKE_CURRENT_LIST_DIR}/include
    PRIVATE ${CMAKE_CURRENT_LIST_DIR}/vendor/mdns)
# libshieldnet's and libsodium's headers (libshieldnet's vendored ikcp.h among them)
# are not ours: their warnings must not fail SNC_WERROR builds of our sources. Both
# lists move together so their relative search order is unchanged: a quoted
# "lz4.h"/"ikcp.h" must still find libshieldnet's copy before anything in the
# libsodium prefix.
target_include_directories(snc_core SYSTEM PRIVATE ${SHIELDNET_INCLUDE_DIRS} ${SODIUM_INCLUDE_DIRS})
target_compile_definitions(snc_core PRIVATE SNC_BUILDING)
if(SNC_TESTING)
    target_compile_definitions(snc_core PUBLIC SNC_TESTING)
endif()
if(WIN32)
    # Windows 8 and later (GetSystemTimePreciseAsFileTime). The tests link these objects
    # directly, not through the DLL, so they see the header without dllimport. A static
    # library has no dllexport either.
    target_compile_definitions(snc_core PRIVATE _WIN32_WINNT=0x0602 INTERFACE SNC_STATIC)
    if(NOT BUILD_SHARED_LIBS)
        target_compile_definitions(snc_core PRIVATE SNC_STATIC)
    endif()
    # vendor/mdns/mdns.h includes <Winsock2.h> and <Ws2tcpip.h>; MinGW-w64's headers are
    # lower case, which matters when cross-compiling on a case-sensitive file system.
    if(NOT CMAKE_HOST_WIN32)
        set(_snc_case ${CMAKE_CURRENT_BINARY_DIR}/mingw-case)
        file(WRITE ${_snc_case}/Winsock2.h "#include <winsock2.h>\n")
        file(WRITE ${_snc_case}/Ws2tcpip.h "#include <ws2tcpip.h>\n")
        target_include_directories(snc_core SYSTEM PRIVATE ${_snc_case})
        unset(_snc_case)
    endif()
    target_link_libraries(snc_core INTERFACE ${SNC_SYSTEM_LIBS})
endif()
# Strict warnings for this library's own sources only; vendored and libshieldnet
# sources keep their own.
set_source_files_properties(src/snc.c ${SNC_PLAT_SOURCE} src/disc.c PROPERTIES COMPILE_OPTIONS "${SNC_WARN}")

# The ABI holds within a major version (docs/abi.md): the soname is .so.<major> and
# the package version file is SameMajorVersion. A 0.x version tracked the minor.
if(PROJECT_VERSION_MAJOR EQUAL 0)
    set(SNC_SOVERSION "${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR}")
    set(SNC_CONFIG_COMPAT SameMinorVersion)
else()
    set(SNC_SOVERSION "${PROJECT_VERSION_MAJOR}")
    set(SNC_CONFIG_COMPAT SameMajorVersion)
endif()

# A static archive has no version script, and hidden visibility does not keep the
# libshieldnet, LZ4 and KCP globals out of a consumer's link. On Linux, partially link
# every object into one and keep only snc_* global, so the archive defines what the
# shared library exports. Skipped under a multi-config generator (one fixed output) and
# with sanitizers (their per-object registration symbols must stay global). LTO is off
# for these objects: objcopy cannot localize symbols inside LTO bytecode. Not done on
# Windows: the archive there holds every object as compiled (README, "Windows").
get_property(_snc_multi_config GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
if(NOT BUILD_SHARED_LIBS AND CMAKE_SYSTEM_NAME STREQUAL "Linux"
   AND NOT _snc_multi_config AND NOT CMAKE_C_FLAGS MATCHES "-fsanitize")
    if(NOT CMAKE_OBJCOPY)
        message(FATAL_ERROR "A static libshieldnet-client needs objcopy (CMAKE_OBJCOPY is empty)")
    endif()
    set_property(TARGET snc_core PROPERTY INTERPROCEDURAL_OPTIMIZATION OFF)
    target_compile_options(snc_core PRIVATE -fno-lto)
    add_library(snc_core_archive STATIC $<TARGET_OBJECTS:snc_core>)
    # The -r link must see the same target as the compile: CMAKE_C_FLAGS, and a
    # toolchain file's target and sysroot (CMake passes these to clang compiles only).
    separate_arguments(_snc_r_flags UNIX_COMMAND "${CMAKE_C_FLAGS}")
    if(CMAKE_C_COMPILER_TARGET AND CMAKE_C_COMPILER_ID MATCHES "Clang")
        list(APPEND _snc_r_flags --target=${CMAKE_C_COMPILER_TARGET})
    endif()
    if(CMAKE_SYSROOT)
        list(APPEND _snc_r_flags --sysroot=${CMAKE_SYSROOT})
    endif()
    set(SNC_COMBINED_OBJ ${CMAKE_CURRENT_BINARY_DIR}/snc_combined.o)
    set(SNC_LOCAL_OBJ ${CMAKE_CURRENT_BINARY_DIR}/snc_local.o)
    add_custom_command(OUTPUT ${SNC_LOCAL_OBJ}
        BYPRODUCTS ${SNC_COMBINED_OBJ}
        COMMAND ${CMAKE_C_COMPILER} ${_snc_r_flags} -fno-lto -r -nostdlib
                -Wl,--whole-archive $<TARGET_FILE:snc_core_archive> -Wl,--no-whole-archive
                -o ${SNC_COMBINED_OBJ}
        COMMAND ${CMAKE_OBJCOPY} --wildcard --keep-global-symbol=snc_*
                ${SNC_COMBINED_OBJ} ${SNC_LOCAL_OBJ}
        DEPENDS snc_core_archive
        VERBATIM)
    set_source_files_properties(${SNC_LOCAL_OBJ} PROPERTIES EXTERNAL_OBJECT TRUE GENERATED TRUE)
    add_library(shieldnet-client STATIC ${SNC_LOCAL_OBJ})
    set_target_properties(shieldnet-client PROPERTIES LINKER_LANGUAGE C)
else()
    if(NOT BUILD_SHARED_LIBS AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
        if(_snc_multi_config)
            message(STATUS "shieldnet-client: static archive not localized (multi-config generator)")
        else()
            message(STATUS "shieldnet-client: static archive not localized (-fsanitize in CMAKE_C_FLAGS)")
        endif()
    endif()
    add_library(shieldnet-client $<TARGET_OBJECTS:snc_core>)
endif()
unset(_snc_multi_config)
add_library(shieldnet-client::shieldnet-client ALIAS shieldnet-client)
set_target_properties(shieldnet-client PROPERTIES
    OUTPUT_NAME shieldnet-client
    VERSION ${PROJECT_VERSION}
    SOVERSION ${SNC_SOVERSION})
target_include_directories(shieldnet-client PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_LIST_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
# libsodium is a private dependency of the shared library. For a static library the
# installed package config adds it (see cmake/shieldnet-client-config.cmake.in), so
# the build-tree paths must not leak into the export.
target_link_libraries(shieldnet-client PRIVATE
    $<BUILD_INTERFACE:${SODIUM_LINK_LIBRARIES}> ${SNC_SYSTEM_LIBS})
target_link_directories(shieldnet-client PRIVATE ${SODIUM_LIBRARY_DIRS})
# On Windows the DLL exports only the __declspec(dllexport) functions, the SNC_API ones.
if(BUILD_SHARED_LIBS AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
    # The vendored LZ4 and KCP keep default visibility; export only snc_*.
    target_link_options(shieldnet-client PRIVATE
        "-Wl,--version-script=${CMAKE_CURRENT_LIST_DIR}/cmake/shieldnet-client.map")
    set_target_properties(shieldnet-client PROPERTIES
        LINK_DEPENDS ${CMAKE_CURRENT_LIST_DIR}/cmake/shieldnet-client.map)
    # By default the installed library looks for libsodium in its own directory and
    # nowhere else it names: never in the directory libsodium was linked from, which
    # may be the building user's (ci/run.sh check_install_runpath). A packager's
    # -DCMAKE_INSTALL_RPATH replaces it.
    if(NOT CMAKE_INSTALL_RPATH)
        set_target_properties(shieldnet-client PROPERTIES INSTALL_RPATH "$ORIGIN")
    endif()
endif()
if(NOT BUILD_SHARED_LIBS)
    target_compile_definitions(shieldnet-client INTERFACE SNC_STATIC)
endif()

# Packaging.
install(TARGETS shieldnet-client EXPORT shieldnet-client-targets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES include/shieldnet_client.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(EXPORT shieldnet-client-targets
    NAMESPACE shieldnet-client::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/shieldnet-client)

include(CMakePackageConfigHelpers)
configure_package_config_file(cmake/shieldnet-client-config.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/shieldnet-client-config.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/shieldnet-client)
write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/shieldnet-client-config-version.cmake
    VERSION ${PROJECT_VERSION} COMPATIBILITY ${SNC_CONFIG_COMPAT})
install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/shieldnet-client-config.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/shieldnet-client-config-version.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/shieldnet-client)

# shieldnet-client.pc for dynamic consumers; shieldnet-client-static.pc carries
# -DSNC_STATIC for static ones (pkg-config has no standard private cflags).
# Relocatable: the prefix is found relative to the .pc file, so cmake --install --prefix works.
file(RELATIVE_PATH SNC_PC_PREFIX_REL
    "${CMAKE_CURRENT_BINARY_DIR}/${CMAKE_INSTALL_LIBDIR}/pkgconfig" "${CMAKE_CURRENT_BINARY_DIR}")
set(SNC_PC_CFLAGS "")
configure_file(cmake/shieldnet-client.pc.in
    ${CMAKE_CURRENT_BINARY_DIR}/shieldnet-client.pc @ONLY)
set(SNC_PC_CFLAGS " -DSNC_STATIC")
configure_file(cmake/shieldnet-client.pc.in
    ${CMAKE_CURRENT_BINARY_DIR}/shieldnet-client-static.pc @ONLY)
install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/shieldnet-client.pc
    ${CMAKE_CURRENT_BINARY_DIR}/shieldnet-client-static.pc
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)

if(SNC_TESTING)
    enable_testing()
    # The fake device's libshieldnet OS port. On Windows the tests also use winpthreads
    # (the MinGW-w64 POSIX thread model) and Winsock (test/test_net.h).
    if(WIN32)
        set(SNC_TEST_PORT_SOURCES ${SHIELDNET_PORT_WIN32_SOURCES})
    else()
        set(SNC_TEST_PORT_SOURCES ${SHIELDNET_PORT_POSIX_SOURCES})
    endif()
    add_executable(test_smoke test/test_smoke.c)
    target_link_libraries(test_smoke PRIVATE snc_core ${SODIUM_LINK_LIBRARIES} Threads::Threads)
    target_link_directories(test_smoke PRIVATE ${SODIUM_LIBRARY_DIRS})
    add_test(NAME smoke_version_ctx COMMAND test_smoke smoke_version_ctx)
    set_tests_properties(smoke_version_ctx PROPERTIES SKIP_RETURN_CODE 77)
    add_test(NAME smoke_device_id_from_instance COMMAND test_smoke smoke_device_id_from_instance)
    set_tests_properties(smoke_device_id_from_instance PROPERTIES SKIP_RETURN_CODE 77)
endif()

if(SNC_TESTING)
    add_executable(test_plat test/test_plat.c)
    target_link_libraries(test_plat PRIVATE snc_core ${SODIUM_LINK_LIBRARIES} Threads::Threads)
    target_link_directories(test_plat PRIVATE ${SODIUM_LIBRARY_DIRS})
    target_include_directories(test_plat PRIVATE src ${SHIELDNET_INCLUDE_DIRS})
    set(_snc_plat_cases plat_wake_interrupts_poll plat_local_prefixes_contains_self
              plat_local_prefixes_all_ifaces plat_icmp_ignored
              plat_wake_filters_strangers plat_recv_hard_error_returns plat_recv_errno_policy
              plat_recv_retry_bounded plat_recv_oversize plat_send_errno_policy plat_send_retries_once
              plat_send_after_icmp
              plat_mdns_select_filter plat_mdns_ifaces_routed plat_cond_wait_clock_matches
              plat_onlink_prefixes plat_ifaddrs_prefixes plat_recv_from_sender
              plat_mdns_open_socket)
    if(NOT WIN32)
        list(APPEND _snc_plat_cases plat_udp_socket_options)
    endif()
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        list(APPEND _snc_plat_cases plat_poll_reports_pending_error)
    endif()
    foreach(c ${_snc_plat_cases})
        add_test(NAME ${c} COMMAND test_plat ${c})
        set_tests_properties(${c} PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 10)
    endforeach()
    unset(_snc_plat_cases)
endif()

if(SNC_TESTING)
    # The fake device is a real libshieldnet device: snc_core already holds the client
    # sources, so it adds only the device sources and the OS port.
    add_executable(test_conn test/test_conn.c test/fake_device.c
        ${SHIELDNET_DEVICE_SOURCES} ${SNC_TEST_PORT_SOURCES})
    target_link_libraries(test_conn PRIVATE snc_core ${SODIUM_LINK_LIBRARIES} Threads::Threads)
    target_link_directories(test_conn PRIVATE ${SODIUM_LIBRARY_DIRS})
    target_include_directories(test_conn PRIVATE src test ${SHIELDNET_INCLUDE_DIRS} ${SODIUM_INCLUDE_DIRS})
    target_link_options(test_conn PRIVATE -Wl,--wrap=shieldnet_command_dispatch)
    target_compile_definitions(test_conn PRIVATE SHIELDNET_MAX_RESPONSE_BODY=12288)
    foreach(c conn_ok conn_stale_ack_skipped conn_missing_device_info conn_wrong_psk
              conn_rejected_source conn_bad_geometry conn_device_info_32_fields conn_device_info_33_fields conn_caps_flags_default
              conn_caps_valued_capability conn_has_capability conn_device_info_raw
              conn_envelope_below_floor conn_dead_when_outstanding
              conn_idle_survives conn_reconnect_requeries conn_reconnect_no_stale_device_info
              conn_deadlk_in_callback
              conn_close_in_callback conn_close_concurrent conn_reconnect_slow_promotion conn_end_reason_mapping
              conn_ctx_free_in_callback conn_ctx_free_twice_in_callbacks conn_ctx_free_while_closed_cb_frees conn_dead_before_event_cb conn_zero_timeout conn_ctx_free_cross_ctx_callback conn_deadlk_cross_ctx conn_timeout_when_loop_stalled
              conn_reconnect_failure conn_sock_error_ends_session conn_wake_error_fails_calls conn_v6_refused
              conn_rejected_own_ip conn_same_host_flag conn_same_host_broadcast_refused conn_device_info_nonok_ack conn_drain_before_tick
              conn_oversize_datagram conn_source_check_injected conn_closed_is_last_event)
        add_test(NAME ${c} COMMAND test_conn ${c})
        set_tests_properties(${c} PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 60)
    endforeach()
endif()

if(SNC_TESTING)
    # It wraps the platform calls snc.c makes, to move the host's address.
    add_executable(test_reconnect test/test_reconnect.c test/fake_device.c
        ${SHIELDNET_DEVICE_SOURCES} ${SNC_TEST_PORT_SOURCES})
    target_link_libraries(test_reconnect PRIVATE snc_core ${SODIUM_LINK_LIBRARIES} Threads::Threads)
    target_link_directories(test_reconnect PRIVATE ${SODIUM_LIBRARY_DIRS})
    target_include_directories(test_reconnect PRIVATE src test ${SHIELDNET_INCLUDE_DIRS} ${SODIUM_INCLUDE_DIRS})
    target_link_options(test_reconnect PRIVATE -Wl,--wrap=shieldnet_command_dispatch
        -Wl,--wrap=plat_udp_open -Wl,--wrap=plat_sock_close -Wl,--wrap=plat_udp_connect4
        -Wl,--wrap=plat_udp_local4 -Wl,--wrap=plat_send -Wl,--wrap=plat_local_prefixes)
    target_compile_definitions(test_reconnect PRIVATE SHIELDNET_MAX_RESPONSE_BODY=12288)
    set(_snc_rec_cases rec_issue6_address_replaced rec_issue6_source_check_again
        rec_issue6_no_socket rec_issue6_same_host rec_issue6_address_unchanged
        rec_issue6_after_timeouts rec_issue6_close_during_check rec_issue6_concurrent
        rec_issue6_ended_context rec_issue6_deadline_covers_check)
    if(NOT WIN32)
        list(APPEND _snc_rec_cases rec_issue6_reused_number)
    endif()
    foreach(c IN LISTS _snc_rec_cases)
        add_test(NAME ${c} COMMAND test_reconnect ${c})
        set_tests_properties(${c} PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 60)
    endforeach()
    unset(_snc_rec_cases)
endif()

if(SNC_TESTING)
    # --wrap lets the fake device record what its agent decrypted, before the handler.
    add_executable(test_req test/test_req.c test/fake_device.c
        ${SHIELDNET_DEVICE_SOURCES} ${SNC_TEST_PORT_SOURCES})
    target_link_libraries(test_req PRIVATE snc_core ${SODIUM_LINK_LIBRARIES} Threads::Threads)
    target_link_directories(test_req PRIVATE ${SODIUM_LIBRARY_DIRS})
    target_include_directories(test_req PRIVATE src test ${SHIELDNET_INCLUDE_DIRS} ${SODIUM_INCLUDE_DIRS})
    target_link_options(test_req PRIVATE -Wl,--wrap=shieldnet_command_dispatch)
    target_compile_definitions(test_req PRIVATE SHIELDNET_MAX_RESPONSE_BODY=12288)
    foreach(c req_bytes_match_encoder req_empty_bodies req_typed_then_ack
              req_ack_nonok req_query_nonok_no_typed
              req_bulk_over_envelope req_retry_on_queue_full
              req_ack_stale_skipped req_typed_kept_across_skipped_ack req_typed_not_carried_over
              req_typed_latest_wins req_status_tier_over_1024 req_request_cut_reply_eproto
              req_unknown_kind_skipped req_control_padded_not_compressed req_pad_over_class_sent_unpadded
              req_ntp_without_pts req_ntp_with_pts req_struct_size_small req_struct_size_large
              req_slow_typed_callback_outlives_timeout req_close_in_typed_callback
              req_close_from_thread_during_delivery req_trailing_message_during_delivery
              req_request_arg_checks req_request_no_reply_ignores_reply_args req_ack_untouched_on_eproto req_oversize_behind_long_call
              req_padded_class_over_envelope_sent_unpadded req_pts_past_caps_cut
              req_frame_refused_without_pixel
              req_ungated_not_pinned_after_reconnect req_checks_stale_after_reconnect
              req_core_mode_brightness_without_vm req_status_ext_block_verbatim
              req_ack_detail_capped req_get_mode_short_detail req_status_undecodable
              req_connect_default_outlasts_init req_connect_port_zero
              req_reconnect_after_bad_device_info req_push_len_over_u32)
        add_test(NAME ${c} COMMAND test_req ${c})
        set_tests_properties(${c} PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 60)
    endforeach()
endif()

if(SNC_TESTING)
    add_executable(test_frame test/test_frame.c test/fake_device.c
        ${SHIELDNET_DEVICE_SOURCES} ${SNC_TEST_PORT_SOURCES})
    target_link_libraries(test_frame PRIVATE snc_core ${SODIUM_LINK_LIBRARIES} Threads::Threads)
    target_link_directories(test_frame PRIVATE ${SODIUM_LIBRARY_DIRS})
    target_include_directories(test_frame PRIVATE src test ${SHIELDNET_INCLUDE_DIRS} ${SODIUM_INCLUDE_DIRS})
    target_link_options(test_frame PRIVATE -Wl,--wrap=shieldnet_command_dispatch)
    target_compile_definitions(test_frame PRIVATE SHIELDNET_MAX_RESPONSE_BODY=12288)
    foreach(c frame_bytes frame_size_rules frame_too_large frame_too_large_envelope frame_busy
              frame_queued_not_replaced frame_compression frame_times
              frame_session_end_drops_queue frame_push_nonblocking_under_load
              frame_does_not_starve_requests
              frame_max_len_after_connect frame_max_len_bounds frame_max_len_rounds_down
              frame_max_len_session_end frame_max_len_args frame_max_len_nonblocking_under_load frame_busy_reports_slot)
        add_test(NAME ${c} COMMAND test_frame ${c})
        set_tests_properties(${c} PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 60)
    endforeach()
    add_test(NAME frame_4dev_60fps COMMAND test_frame frame_4dev_60fps)
    set_tests_properties(frame_4dev_60fps PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 120 RUN_SERIAL TRUE)
endif()

if(SNC_TESTING)
    # snc-fill's real main, compiled in through test/snc_fill_entry.c, against fake devices.
    add_executable(test_examples test/test_examples.c test/snc_fill_entry.c test/fake_device.c
        ${SHIELDNET_DEVICE_SOURCES} ${SNC_TEST_PORT_SOURCES})
    target_link_libraries(test_examples PRIVATE snc_core ${SODIUM_LINK_LIBRARIES} Threads::Threads)
    target_link_directories(test_examples PRIVATE ${SODIUM_LIBRARY_DIRS})
    target_include_directories(test_examples PRIVATE src test ${SHIELDNET_INCLUDE_DIRS} ${SODIUM_INCLUDE_DIRS})
    target_link_options(test_examples PRIVATE -Wl,--wrap=shieldnet_command_dispatch)
    target_compile_definitions(test_examples PRIVATE SHIELDNET_MAX_RESPONSE_BODY=12288)
    foreach(c ex_fill_switches_and_restores ex_fill_already_pixel ex_fill_output_disabled
              ex_fill_restores_on_error ex_fill_too_large ex_fill_fits_at_limit
              ex_fill_mixed_pts_zero ex_fill_all_pts_lead_then_zero ex_escape_controls)
        add_test(NAME ${c} COMMAND test_examples ${c})
        set_tests_properties(${c} PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 60)
    endforeach()
endif()

if(SNC_TESTING)
    add_executable(test_disc test/test_disc.c)
    target_link_libraries(test_disc PRIVATE snc_core ${SODIUM_LINK_LIBRARIES} Threads::Threads)
    target_link_directories(test_disc PRIVATE ${SODIUM_LIBRARY_DIRS})
    target_include_directories(test_disc PRIVATE src ${SHIELDNET_INCLUDE_DIRS})
    # The address list disc.c reads, replaced by a case's own while one is set.
    target_link_options(test_disc PRIVATE -Wl,--wrap=plat_ifaddrs)
    # The sockets it opens and closes for them.
    target_link_options(test_disc PRIVATE -Wl,--wrap=plat_mdns_open -Wl,--wrap=plat_mdns_member_open
                        -Wl,--wrap=plat_sock_close)
    set(_snc_disc_cases disc_parse_txt disc_instance_verbatim disc_service_filter disc_custom_services
              issue3_goodbye_not_reported issue3_goodbye_a_not_completing issue3_goodbye_srv_not_completing
              issue3_goodbye_txt_not_completing issue3_live_beside_goodbye
              disc_services_args disc_enum_family disc_enum_other_types disc_enum_bounded
              disc_enum_silent disc_per_interface
              disc_record_order disc_deadlk_in_callback disc_busy
              disc_compressed_single_packet disc_junk_a_records disc_many_devices
              disc_table_eviction disc_wrong_source_port disc_oversize_datagram
              disc_real_iface_roundtrip
              disc_flood_bounded disc_flood_other_iface disc_followup_shares
              disc_host_eviction_bounded disc_shared_target_bounded disc_collision_bounded
              disc_empty_srv_target disc_host_table_admits disc_reask_rotates
              disc_off_link_source disc_off_link_per_interface disc_off_link_by_index
              disc_off_link_by_name
              disc_addr_change disc_addr_unread disc_ports_exclusive
              disc_name_limits disc_name_limits_everywhere disc_queries_well_formed
              disc_sixteen_sockets
              disc_iface_up disc_iface_first_addr disc_iface_addr_replaced
              disc_iface_no_repeat disc_iface_renamed disc_iface_none disc_iface_no_churn
              disc_iface_open_retried disc_iface_sixteen disc_iface_lost_socket
              disc_iface_old_hosts disc_iface_queries disc_iface_up_in_loop)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        # The wrapped sendto sees the queries the browse sends.
        target_link_options(test_disc PRIVATE -Wl,--wrap=sendto)
        list(APPEND _snc_disc_cases disc_asks_for_missing_address disc_enum_queries
                    issue1_multicast_only_answer issue1_queries_from_5353 issue1_5353_backoff
                    issue1_5353_reopened issue1_own_socket_failed issue1_unicast_5353_untouched
                    issue1_followup_own_port issue1_enum_learnt_from_5353)
    endif()
    foreach(c ${_snc_disc_cases})
        add_test(NAME ${c} COMMAND test_disc ${c})
        set_tests_properties(${c} PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 30)
    endforeach()
    unset(_snc_disc_cases)
endif()

if(SNC_TESTING)
    # It defines the poll (WSAPoll) that the library objects linked into it call.
    add_executable(test_poll test/test_poll.c test/fake_device.c
        ${SHIELDNET_DEVICE_SOURCES} ${SNC_TEST_PORT_SOURCES})
    target_link_libraries(test_poll PRIVATE snc_core ${SODIUM_LINK_LIBRARIES} Threads::Threads)
    target_link_directories(test_poll PRIVATE ${SODIUM_LIBRARY_DIRS})
    target_include_directories(test_poll PRIVATE src test ${SHIELDNET_INCLUDE_DIRS} ${SODIUM_INCLUDE_DIRS})
    target_link_options(test_poll PRIVATE -Wl,--wrap=shieldnet_command_dispatch)
    target_compile_definitions(test_poll PRIVATE SHIELDNET_MAX_RESPONSE_BODY=12288)
    set(_snc_poll_cases poll_issue2_one_failure_keeps_context poll_issue2_one_failure_keeps_session
        poll_issue2_session_timers_run_during_failure
        poll_issue2_lasting_failure_does_not_spin poll_issue2_ended_context_does_not_spin
        poll_issue2_long_failure_recovers poll_issue2_fault_ends_context
        poll_issue2_plat_poll_failure poll_issue2_plat_poll_closed_socket
        poll_issue2_closed_wake_ends_context poll_issue2_closed_wake_ends_session
        poll_issue2_closed_discovery_socket_does_not_spin
        poll_issue2_discovery_drops_only_the_closed_socket
        poll_issue2_closed_device_socket_ends_its_session)
    if(WIN32)
        list(APPEND _snc_poll_cases poll_issue2_wsapoll_failure_finds_closed_socket
            poll_issue2_wsapoll_revents_readable)
    else()
        list(APPEND _snc_poll_cases poll_issue2_rlimit_recovers poll_issue2_wait_resumes_after_signal
            poll_issue2_wake_reused_by_pipe_ends_context poll_issue2_free_keeps_reused_wake_number
            poll_issue2_free_closes_wake poll_issue2_discovery_keeps_reused_number)
    endif()
    foreach(c IN LISTS _snc_poll_cases)
        add_test(NAME ${c} COMMAND test_poll ${c})
        set_tests_properties(${c} PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 60)
    endforeach()
    unset(_snc_poll_cases)
endif()

if(SNC_TESTING AND NOT WIN32)
    # It wraps plat_mutex_lock, sodium_memzero, recvfrom, if_nametoindex and setsockopt and defines
    # poll and getifaddrs, for the library objects linked into it.
    add_executable(test_seams test/test_seams.c test/fake_device.c
        ${SHIELDNET_DEVICE_SOURCES} ${SNC_TEST_PORT_SOURCES})
    target_link_libraries(test_seams PRIVATE snc_core ${SODIUM_LINK_LIBRARIES} Threads::Threads
        ${CMAKE_DL_LIBS})
    target_link_directories(test_seams PRIVATE ${SODIUM_LIBRARY_DIRS})
    target_include_directories(test_seams PRIVATE src test ${SHIELDNET_INCLUDE_DIRS} ${SODIUM_INCLUDE_DIRS})
    target_link_options(test_seams PRIVATE -Wl,--wrap=shieldnet_command_dispatch
        -Wl,--wrap=plat_mutex_lock -Wl,--wrap=sodium_memzero -Wl,--wrap=recvfrom
        -Wl,--wrap=if_nametoindex -Wl,--wrap=setsockopt)
    target_compile_definitions(test_seams PRIVATE SHIELDNET_MAX_RESPONSE_BODY=12288)
    foreach(c seam_close_waits_for_push seam_wipes_psk_copy seam_wipes_device
              seam_poll_eintr_keeps_data seam_push_wakes_loop seam_browse_ends_with_context
              seam_prefixes_skip_bad_mask seam_prefixes_skip_down seam_mdns_sockets_cloexec
              seam_ifaddrs_bad_mask seam_ifaddrs_peer seam_ifaddrs_no_record seam_ifaddrs_unreadable
              seam_ifaddrs_link seam_disc_index_denied
              seam_ifaddrs_answer_faults seam_ifaddrs_few_descriptors
              seam_ifaddrs_index_no_descriptor seam_mdns_open_needs_pktinfo)
        add_test(NAME ${c} COMMAND test_seams ${c})
        set_tests_properties(${c} PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 60)
    endforeach()
endif()

if(SNC_TESTING AND NOT WIN32)
    # It defines the poll that the library objects linked into it call.
    add_executable(test_signal test/test_signal.c test/fake_device.c
        ${SHIELDNET_DEVICE_SOURCES} ${SNC_TEST_PORT_SOURCES})
    target_link_libraries(test_signal PRIVATE snc_core ${SODIUM_LINK_LIBRARIES} Threads::Threads)
    target_link_directories(test_signal PRIVATE ${SODIUM_LIBRARY_DIRS})
    target_include_directories(test_signal PRIVATE src test ${SHIELDNET_INCLUDE_DIRS} ${SODIUM_INCLUDE_DIRS})
    target_link_options(test_signal PRIVATE -Wl,--wrap=shieldnet_command_dispatch)
    target_compile_definitions(test_signal PRIVATE SHIELDNET_MAX_RESPONSE_BODY=12288)
    foreach(c signal_issue9_poll_ends_on_time signal_issue9_poll_repeated_with_rest
              signal_issue9_wait_not_cut_short signal_issue9_readable_ends_wait
              signal_issue9_browse_ends_on_time signal_issue9_lost_datagram_resent
              signal_issue9_silent_session_ends signal_issue9_free_ended_context)
        add_test(NAME ${c} COMMAND test_signal ${c})
        set_tests_properties(${c} PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 60)
    endforeach()
endif()

# Examples: built with the library, linked against the public target only.
foreach(ex snc-discover snc-info snc-fill)
    add_executable(${ex} examples/${ex}.c)
    target_link_libraries(${ex} PRIVATE shieldnet-client)
    if(WIN32)
        target_link_libraries(${ex} PRIVATE ws2_32) # inet_pton in examples/common.h
    endif()
    target_compile_options(${ex} PRIVATE ${SNC_WARN})
endforeach()
