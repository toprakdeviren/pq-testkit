# pq-testkit — Minimal, reproducible post-quantum cryptography CLI & verification toolkit
# Pure C11, zero external build frameworks.

CC            ?= cc
BACKEND       ?= pqclean
CUSTOM_SRCS   ?= backends/custom/custom_backend_template.c
CUSTOM_CFLAGS ?=
CUSTOM_LDFLAGS?=

BUILD_DIR     ?= build
SAN_DIR       := $(BUILD_DIR)/san

COMMON_WARN   := -Wall -Wextra
STRICT_WARN   := -Wall -Wextra -Werror
CSTD          := -std=c11
OPT_FLAGS     ?= -O2
SAN_FLAGS     := -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all

INCLUDES      := -Iinclude -Itests
CLI_INCLUDES  := -Isrc -Ibackends/pqclean

# Default mandatory policy:
#  - pqclean backend enforces all mandatory PQClean checks (fails if any mandatory test SKIPs/XFAILs/FAILs/ERRORs)
#  - custom backend defaults to --no-mandatory unless caller overrides RUNNER_ARGS
ifeq ($(BACKEND),pqclean)
  RUNNER_ARGS ?= --require-profile=pqclean
else
  RUNNER_ARGS ?= --no-mandatory
endif

CLI_BIN        := pqtk
SAN_CLI_BIN    := $(SAN_DIR)/pqtk

CLI_SRCS := \
	src/main.c \
	src/kem.c \
	src/sig.c \
	src/io.c \
	src/random.c

RUNNER_SRCS := \
	tests/pqtk_runner.c \
	tests/test_rng.c \
	tests/vec_reader.c \
	tests/ref_keccak.c

PQCLEAN_ADAPTER_SRCS := \
	backends/pqclean/pqclean_backend.c

PQCLEAN_UPSTREAM_SRCS := \
	backends/pqclean/upstream/common/fips202.c \
	$(sort $(wildcard backends/pqclean/upstream/ml-kem-512/*.c)) \
	$(sort $(wildcard backends/pqclean/upstream/ml-kem-768/*.c)) \
	$(sort $(wildcard backends/pqclean/upstream/ml-kem-1024/*.c)) \
	$(sort $(wildcard backends/pqclean/upstream/ml-dsa-44/*.c)) \
	$(sort $(wildcard backends/pqclean/upstream/ml-dsa-65/*.c)) \
	$(sort $(wildcard backends/pqclean/upstream/ml-dsa-87/*.c))

ifeq ($(BACKEND),pqclean)
  BACKEND_OWN_SRCS      := $(PQCLEAN_ADAPTER_SRCS)
  BACKEND_UPSTREAM_SRCS := $(PQCLEAN_UPSTREAM_SRCS)
  BACKEND_LDFLAGS       :=
else ifeq ($(BACKEND),custom)
  BACKEND_OWN_SRCS      := $(CUSTOM_SRCS)
  BACKEND_UPSTREAM_SRCS :=
  BACKEND_LDFLAGS       := $(CUSTOM_LDFLAGS)
else
  $(error Unsupported BACKEND='$(BACKEND)'. Expected 'pqclean' or 'custom')
endif

RUNNER_BIN     := $(BUILD_DIR)/pqtk-runner-$(BACKEND)
SAN_RUNNER_BIN := $(SAN_DIR)/pqtk-runner-$(BACKEND)

CLI_OBJS          := $(patsubst %.c,$(BUILD_DIR)/obj/%.o,$(CLI_SRCS))
PQCLEAN_OBJS      := $(patsubst %.c,$(BUILD_DIR)/obj/%.o,$(PQCLEAN_UPSTREAM_SRCS))
OWN_OBJS          := $(patsubst %.c,$(BUILD_DIR)/obj/%.o,$(RUNNER_SRCS) $(BACKEND_OWN_SRCS))
UPSTREAM_OBJS     := $(patsubst %.c,$(BUILD_DIR)/obj/%.o,$(BACKEND_UPSTREAM_SRCS))

SAN_CLI_OBJS      := $(patsubst %.c,$(SAN_DIR)/obj/%.o,$(CLI_SRCS))
SAN_PQCLEAN_OBJS  := $(patsubst %.c,$(SAN_DIR)/obj/%.o,$(PQCLEAN_UPSTREAM_SRCS))
SAN_OWN_OBJS      := $(patsubst %.c,$(SAN_DIR)/obj/%.o,$(RUNNER_SRCS) $(BACKEND_OWN_SRCS))
SAN_UPSTREAM_OBJS := $(patsubst %.c,$(SAN_DIR)/obj/%.o,$(BACKEND_UPSTREAM_SRCS))

EXP_SRCS       := $(sort $(wildcard experiments/exp*.c))
EXP_BINS       := $(patsubst experiments/%.c,$(BUILD_DIR)/experiments/%,$(EXP_SRCS))
SAN_EXP_BINS   := $(patsubst experiments/%.c,$(SAN_DIR)/experiments/%,$(EXP_SRCS))

REG_SRCS       := $(sort $(wildcard regressions/*.c))
REG_BINS       := $(patsubst regressions/%.c,$(BUILD_DIR)/regressions/%,$(REG_SRCS))
SAN_REG_BINS   := $(patsubst regressions/%.c,$(SAN_DIR)/regressions/%,$(REG_SRCS))

.PHONY: all cli test cli-test sanitizers experiments regressions clean help

all: $(CLI_BIN)

cli: $(CLI_BIN)

help:
	@echo "Targets:"
	@echo "  make              Build the ./pqtk CLI executable (uses OS CSPRNG)"
	@echo "  make test         Build and run pqtk-runner (BACKEND=$(BACKEND), RUNNER_ARGS='$(RUNNER_ARGS)')"
	@echo "  make cli-test     Run positive and negative CLI smoke tests on ./pqtk"
	@echo "  make sanitizers   Build and run runner, CLI smoke tests, regressions, and experiments with ASan+UBSan"
	@echo "  make experiments  Compile and run all 10 educational C11 experiments"
	@echo "  make regressions  Compile and run compiler/arithmetic regression tests"
	@echo "  make clean        Remove ./pqtk and build/ artifacts"
	@echo ""
	@echo "Overrides:"
	@echo "  CC=clang|gcc      Compiler (default: cc)"
	@echo "  BACKEND=pqclean|custom"
	@echo "  CUSTOM_SRCS=...   Custom backend C source(s) when BACKEND=custom"
	@echo "  RUNNER_ARGS=...   Flags passed to pqtk-runner (e.g. --strict-all, --no-mandatory)"

# ---- Normal build rules ----

$(BUILD_DIR)/obj/backends/pqclean/upstream/%.o: backends/pqclean/upstream/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CSTD) $(OPT_FLAGS) $(COMMON_WARN) -I$(dir $<) -Ibackends/pqclean/upstream/common -c $< -o $@

$(BUILD_DIR)/obj/src/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CSTD) $(OPT_FLAGS) $(STRICT_WARN) $(CLI_INCLUDES) -c $< -o $@

$(BUILD_DIR)/obj/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CSTD) $(OPT_FLAGS) $(STRICT_WARN) $(INCLUDES) $(CUSTOM_CFLAGS) -c $< -o $@

$(CLI_BIN): $(CLI_OBJS) $(PQCLEAN_OBJS)
	$(CC) $(CSTD) $(OPT_FLAGS) $(CLI_OBJS) $(PQCLEAN_OBJS) -o $@

$(RUNNER_BIN): $(OWN_OBJS) $(UPSTREAM_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CSTD) $(OPT_FLAGS) $(OWN_OBJS) $(UPSTREAM_OBJS) $(BACKEND_LDFLAGS) -o $@

test: $(RUNNER_BIN)
	./$(RUNNER_BIN) $(RUNNER_ARGS)

cli-test: $(CLI_BIN)
	sh tests/cli_smoke.sh ./$(CLI_BIN)

# ---- Experiments ----

$(BUILD_DIR)/experiments/%: experiments/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CSTD) $(OPT_FLAGS) $(STRICT_WARN) $< -o $@

experiments: $(EXP_BINS)
	@set -e; \
	for bin in $(EXP_BINS); do \
		echo "=== RUN $$bin ==="; \
		./$$bin; \
	done; \
	echo "=== ALL $(words $(EXP_BINS)) EXPERIMENTS PASSED ==="

# ---- Regressions ----

$(BUILD_DIR)/regressions/%: regressions/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CSTD) $(OPT_FLAGS) $(STRICT_WARN) $< -o $@

regressions: $(REG_BINS)
	@set -e; \
	for bin in $(REG_BINS); do \
		echo "=== RUN $$bin ==="; \
		./$$bin; \
	done; \
	echo "=== ALL $(words $(REG_BINS)) REGRESSIONS PASSED ==="

# ---- ASan + UBSan build & run ----

$(SAN_DIR)/obj/backends/pqclean/upstream/%.o: backends/pqclean/upstream/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CSTD) $(SAN_FLAGS) $(COMMON_WARN) -I$(dir $<) -Ibackends/pqclean/upstream/common -c $< -o $@

$(SAN_DIR)/obj/src/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CSTD) $(SAN_FLAGS) $(STRICT_WARN) $(CLI_INCLUDES) -c $< -o $@

$(SAN_DIR)/obj/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CSTD) $(SAN_FLAGS) $(STRICT_WARN) $(INCLUDES) $(CUSTOM_CFLAGS) -c $< -o $@

$(SAN_CLI_BIN): $(SAN_CLI_OBJS) $(SAN_PQCLEAN_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CSTD) $(SAN_FLAGS) $(SAN_CLI_OBJS) $(SAN_PQCLEAN_OBJS) -o $@

$(SAN_RUNNER_BIN): $(SAN_OWN_OBJS) $(SAN_UPSTREAM_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CSTD) $(SAN_FLAGS) $(SAN_OWN_OBJS) $(SAN_UPSTREAM_OBJS) $(BACKEND_LDFLAGS) -o $@

$(SAN_DIR)/experiments/%: experiments/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CSTD) $(SAN_FLAGS) $(STRICT_WARN) $< -o $@

$(SAN_DIR)/regressions/%: regressions/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CSTD) $(SAN_FLAGS) $(STRICT_WARN) $< -o $@

sanitizers: $(SAN_RUNNER_BIN) $(SAN_CLI_BIN) $(SAN_REG_BINS) $(SAN_EXP_BINS)
	./$(SAN_RUNNER_BIN) $(RUNNER_ARGS)
	sh tests/cli_smoke.sh ./$(SAN_CLI_BIN)
	@set -e; \
	for bin in $(SAN_REG_BINS); do \
		echo "=== ASan/UBSan RUN $$bin ==="; \
		./$$bin; \
	done; \
	for bin in $(SAN_EXP_BINS); do \
		echo "=== ASan/UBSan RUN $$bin ==="; \
		./$$bin > /dev/null; \
	done; \
	echo "=== SANITIZERS PASSED (runner + CLI + $(words $(SAN_REG_BINS)) regressions + $(words $(SAN_EXP_BINS)) experiments) ==="

clean:
	rm -rf $(BUILD_DIR) $(CLI_BIN)
