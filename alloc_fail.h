/*
 * What to do when a per-call PSRAM work buffer cannot be allocated.
 *
 * Several functions allocate their work buffers per call instead of using
 * shared static contexts. Many of them return void, so a caller cannot tell
 * that the allocation failed. Returning without writing the output (or after
 * filling it with zeros) would let the caller continue with an undefined or
 * all-zero result.
 *
 * Instead, log the function name in one line and abort(). The output buffer
 * is not touched before the abort, so no partial result is left behind.
 * Functions that already return an error on allocation failure keep doing so
 * and do not use this macro.
 */
#ifndef TREZOR_ALLOC_FAIL_H
#define TREZOR_ALLOC_FAIL_H

#include <stdlib.h>

#ifdef ESP_PLATFORM
#include "esp_log.h"
#define TREZOR_ALLOC_FAIL_LOG(fn) \
	ESP_LOGE("trezor_crypto", "PSRAM alloc failed in %s, abort", (fn))
#else
#include <stdio.h>
#define TREZOR_ALLOC_FAIL_LOG(fn) \
	fprintf(stderr, "trezor_crypto: PSRAM alloc failed in %s, abort\n", (fn))
#endif

#define ALLOC_FAIL_ABORT() \
	do { TREZOR_ALLOC_FAIL_LOG(__func__); abort(); } while (0)

#endif
