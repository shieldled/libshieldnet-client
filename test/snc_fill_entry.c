/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* snc-fill compiled as a function for test_examples: main is renamed, and snc_ctx_new
 * goes through a wrapper that lifts the loopback source check. Nothing else differs. */
#define main snc_fill_main
#define snc_ctx_new snc_fill_ctx_new
#include "../examples/snc-fill.c"
