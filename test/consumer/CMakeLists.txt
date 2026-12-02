# Copyright (c) 2025-2026 BlackShield LDA
# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.16)
project(snc_consumer C)
find_package(shieldnet-client REQUIRED)
add_executable(consumer main.c)
target_link_libraries(consumer PRIVATE shieldnet-client::shieldnet-client)
