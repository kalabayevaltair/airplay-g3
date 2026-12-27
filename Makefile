# airplay-g3 Makefile
# SPDX-License-Identifier: GPL-3.0-or-later

CC          ?= gcc
CROSS_CC    ?= aarch64-linux-gnu-gcc

INCLUDES     = -Iinclude -Isrc -Ithird_party/monocypher -Ithird_party/playfair
DEFS         = -D_DEFAULT_SOURCE -D_POSIX_C_SOURCE=200809L
CSTD         = -std=c99

WARN_STRICT  = -Wall -Wextra -Werror
WARN_3P      = -Wall -Wno-unused-function -Wno-unused-variable -Wno-unused-but-set-variable -Wno-pointer-sign

ASAN_FLAGS   = -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
REL_FLAGS    = -Os -flto -ffunction-sections -fdata-sections
REL_LDFLAGS  = -flto -Wl,--gc-sections -s

CORE_SRCS = \
	src/util.c \
	src/aes128_ctr.c \
	src/crypto.c \
	src/fairplay.c \
	src/bplist.c \
	src/mdns.c \
	src/mirror.c \
	src/rtsp.c \
	src/server.c \
	src/sink_file.c \
	src/sink_null.c

MONO_SRCS = \
	third_party/monocypher/monocypher.c \
	third_party/monocypher/monocypher-ed25519.c

PF_SRCS = \
	third_party/playfair/hand_garble.c \
	third_party/playfair/modified_md5.c \
	third_party/playfair/omg_hax.c \
	third_party/playfair/playfair.c \
	third_party/playfair/sap_hash.c

BUILD_ASAN = build/asan
BUILD_REL  = build/release
BUILD_ARM  = build/aarch64

ASAN_CORE_OBJS = $(patsubst %.c,$(BUILD_ASAN)/%.o,$(CORE_SRCS))
ASAN_MONO_OBJS = $(patsubst %.c,$(BUILD_ASAN)/%.o,$(MONO_SRCS))
ASAN_PF_OBJS   = $(patsubst %.c,$(BUILD_ASAN)/%.o,$(PF_SRCS))
ASAN_MAIN_OBJ  = $(BUILD_ASAN)/src/main.o

REL_CORE_OBJS  = $(patsubst %.c,$(BUILD_REL)/%.o,$(CORE_SRCS))
REL_MONO_OBJS  = $(patsubst %.c,$(BUILD_REL)/%.o,$(MONO_SRCS))
REL_PF_OBJS    = $(patsubst %.c,$(BUILD_REL)/%.o,$(PF_SRCS))
REL_MAIN_OBJ   = $(BUILD_REL)/src/main.o

ARM_CORE_OBJS  = $(patsubst %.c,$(BUILD_ARM)/%.o,$(CORE_SRCS))
ARM_MONO_OBJS  = $(patsubst %.c,$(BUILD_ARM)/%.o,$(MONO_SRCS))
ARM_PF_OBJS    = $(patsubst %.c,$(BUILD_ARM)/%.o,$(PF_SRCS))
ARM_MAIN_OBJ   = $(BUILD_ARM)/src/main.o

UNIT_TESTS = \
	$(BUILD_ASAN)/test_crypto \
	$(BUILD_ASAN)/test_bplist \
	$(BUILD_ASAN)/test_mdns \
	$(BUILD_ASAN)/test_mirror

E2E_CLIENT = $(BUILD_ASAN)/test_e2e_client

.PHONY: all host-asan host-release aarch64-release test clean

all: host-asan host-release

# --- ASan/UBSan host objects ---
$(BUILD_ASAN)/src/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CSTD) $(DEFS) $(INCLUDES) $(WARN_STRICT) $(ASAN_FLAGS) -c $< -o $@

$(BUILD_ASAN)/tests/%.o: tests/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CSTD) $(DEFS) $(INCLUDES) $(WARN_STRICT) $(ASAN_FLAGS) -c $< -o $@

$(BUILD_ASAN)/third_party/monocypher/%.o: third_party/monocypher/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CSTD) $(DEFS) $(INCLUDES) $(WARN_3P) $(ASAN_FLAGS) -c $< -o $@

$(BUILD_ASAN)/third_party/playfair/%.o: third_party/playfair/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CSTD) $(DEFS) $(INCLUDES) $(WARN_3P) $(ASAN_FLAGS) -c $< -o $@

host-asan: $(BUILD_ASAN)/airplay-g3 $(UNIT_TESTS) $(E2E_CLIENT)

LDLIBS       = -lm

$(BUILD_ASAN)/airplay-g3: $(ASAN_CORE_OBJS) $(ASAN_MONO_OBJS) $(ASAN_PF_OBJS) $(ASAN_MAIN_OBJ)
	$(CC) $(ASAN_FLAGS) $^ $(LDLIBS) -o $@

$(BUILD_ASAN)/test_crypto: $(BUILD_ASAN)/tests/test_crypto.o $(ASAN_CORE_OBJS) $(ASAN_MONO_OBJS) $(ASAN_PF_OBJS)
	$(CC) $(ASAN_FLAGS) $^ $(LDLIBS) -o $@

$(BUILD_ASAN)/test_bplist: $(BUILD_ASAN)/tests/test_bplist.o $(ASAN_CORE_OBJS) $(ASAN_MONO_OBJS) $(ASAN_PF_OBJS)
	$(CC) $(ASAN_FLAGS) $^ $(LDLIBS) -o $@

$(BUILD_ASAN)/test_mdns: $(BUILD_ASAN)/tests/test_mdns.o $(ASAN_CORE_OBJS) $(ASAN_MONO_OBJS) $(ASAN_PF_OBJS)
	$(CC) $(ASAN_FLAGS) $^ $(LDLIBS) -o $@

$(BUILD_ASAN)/test_mirror: $(BUILD_ASAN)/tests/test_mirror.o $(ASAN_CORE_OBJS) $(ASAN_MONO_OBJS) $(ASAN_PF_OBJS)
	$(CC) $(ASAN_FLAGS) $^ $(LDLIBS) -o $@

$(E2E_CLIENT): $(BUILD_ASAN)/tests/test_e2e_client.o $(ASAN_CORE_OBJS) $(ASAN_MONO_OBJS) $(ASAN_PF_OBJS)
	$(CC) $(ASAN_FLAGS) $^ $(LDLIBS) -o $@

# --- Release host objects ---
$(BUILD_REL)/src/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CSTD) $(DEFS) $(INCLUDES) $(WARN_STRICT) $(REL_FLAGS) -c $< -o $@

$(BUILD_REL)/third_party/monocypher/%.o: third_party/monocypher/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CSTD) $(DEFS) $(INCLUDES) $(WARN_3P) $(REL_FLAGS) -c $< -o $@

$(BUILD_REL)/third_party/playfair/%.o: third_party/playfair/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CSTD) $(DEFS) $(INCLUDES) $(WARN_3P) $(REL_FLAGS) -c $< -o $@

host-release: $(BUILD_REL)/airplay-g3

$(BUILD_REL)/airplay-g3: $(REL_CORE_OBJS) $(REL_MONO_OBJS) $(REL_PF_OBJS) $(REL_MAIN_OBJ)
	$(CC) $(REL_FLAGS) $(REL_LDFLAGS) $^ $(LDLIBS) -o $@

# --- Release aarch64 cross-compile ---
$(BUILD_ARM)/src/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CROSS_CC) $(CSTD) $(DEFS) $(INCLUDES) $(WARN_STRICT) $(REL_FLAGS) -c $< -o $@

$(BUILD_ARM)/third_party/monocypher/%.o: third_party/monocypher/%.c
	@mkdir -p $(dir $@)
	$(CROSS_CC) $(CSTD) $(DEFS) $(INCLUDES) $(WARN_3P) $(REL_FLAGS) -c $< -o $@

$(BUILD_ARM)/third_party/playfair/%.o: third_party/playfair/%.c
	@mkdir -p $(dir $@)
	$(CROSS_CC) $(CSTD) $(DEFS) $(INCLUDES) $(WARN_3P) $(REL_FLAGS) -c $< -o $@

aarch64-release: $(BUILD_ARM)/airplay-g3

$(BUILD_ARM)/airplay-g3: $(ARM_CORE_OBJS) $(ARM_MONO_OBJS) $(ARM_PF_OBJS) $(ARM_MAIN_OBJ)
	$(CROSS_CC) $(REL_FLAGS) $(REL_LDFLAGS) $^ $(LDLIBS) -o $@

test: host-asan
	@set -e; \
	export ASAN_OPTIONS=detect_leaks=1:abort_on_error=1; \
	export UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1; \
	for t in $(UNIT_TESTS); do \
		echo "=== Running $$t ==="; \
		$$t; \
	done

clean:
	rm -rf build
