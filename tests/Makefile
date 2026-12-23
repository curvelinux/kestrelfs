# SPDX-License-Identifier: 0BSD
# KestrelFS self-contained test suite Makefile

CC       ?= gcc
AR       ?= ar
CFLAGS   ?= -O2 -Wall -Wextra -Werror
C11FLAGS := $(CFLAGS) -std=c11
GNUFLAGS := $(CFLAGS) -std=gnu11
CPPFLAGS += -I../include -D_FILE_OFFSET_BITS=64
LDFLAGS  ?=

LIBKESTREL_DIR := ../libkestrel
LIBKESTREL_A   := $(LIBKESTREL_DIR)/libkestrel.a

BINS := abi_audit corrupt_fuzzer rfr_nid_gen_test ext_validate_test rfr_node_hop_test \
	userspace_hardening_test posix_torture fsx_kestrel \
	fsstress_kestrel crash_workload powerfail_sim protocol_model_check \
	inode_unpack_validate nid_index_bounds

.PHONY: all check clean

all: $(BINS) ext_sibling_walk_test

$(LIBKESTREL_A):
	$(MAKE) -C $(LIBKESTREL_DIR) CC="$(CC)" AR="$(AR)" CFLAGS="$(C11FLAGS)"

abi_audit: abi_audit.c ../include/kfs_format.h
	$(CC) $(CPPFLAGS) $(C11FLAGS) -pedantic $(LDFLAGS) -o $@ abi_audit.c

nid_index_bounds: nid_index_bounds.c ../include/kfs_format.h
	$(CC) $(CPPFLAGS) $(C11FLAGS) -pedantic $(LDFLAGS) -o $@ nid_index_bounds.c

inode_unpack_validate: inode_unpack_validate.c ../include/kfs_format.h
	$(CC) $(CPPFLAGS) $(C11FLAGS) -pedantic $(LDFLAGS) -o $@ inode_unpack_validate.c

corrupt_fuzzer: corrupt_fuzzer.c $(LIBKESTREL_A) ../include/kfs_format.h
	$(CC) $(CPPFLAGS) -I$(LIBKESTREL_DIR) $(C11FLAGS) $(LDFLAGS) -o $@ corrupt_fuzzer.c $(LIBKESTREL_A)

rfr_nid_gen_test: rfr_nid_gen_test.c $(LIBKESTREL_A) ../include/kfs_format.h
	$(CC) $(CPPFLAGS) -I$(LIBKESTREL_DIR) $(C11FLAGS) $(LDFLAGS) -o $@ rfr_nid_gen_test.c $(LIBKESTREL_A)

ext_validate_test: ext_validate_test.c ../include/kfs_format.h
	$(CC) $(CPPFLAGS) $(C11FLAGS) -pedantic $(LDFLAGS) -o $@ ext_validate_test.c

rfr_node_hop_test: rfr_node_hop_test.c ../include/kfs_format.h
	$(CC) $(CPPFLAGS) $(C11FLAGS) -pedantic $(LDFLAGS) -o $@ rfr_node_hop_test.c

userspace_hardening_test: userspace_hardening_test.c $(LIBKESTREL_A) ../include/kfs_format.h
	$(CC) $(CPPFLAGS) -I$(LIBKESTREL_DIR) $(C11FLAGS) $(LDFLAGS) -o $@ userspace_hardening_test.c $(LIBKESTREL_A)

posix_torture: posix_torture.c ../include/kfs_format.h
	$(CC) $(CPPFLAGS) $(GNUFLAGS) $(LDFLAGS) -o $@ posix_torture.c

fsx_kestrel: fsx_kestrel.c
	$(CC) $(CPPFLAGS) $(GNUFLAGS) $(LDFLAGS) -o $@ fsx_kestrel.c

fsstress_kestrel: fsstress_kestrel.c
	$(CC) $(CPPFLAGS) $(GNUFLAGS) $(LDFLAGS) -o $@ fsstress_kestrel.c

crash_workload: crash_workload.c ../include/kfs_format.h
	$(CC) $(CPPFLAGS) $(GNUFLAGS) $(LDFLAGS) -o $@ crash_workload.c

powerfail_sim: powerfail_sim.c
	$(CC) $(CPPFLAGS) $(C11FLAGS) $(LDFLAGS) -o $@ powerfail_sim.c

protocol_model_check: model/protocol_model_check.c ../include/kfs_format.h
	$(CC) $(CPPFLAGS) $(C11FLAGS) -pedantic $(LDFLAGS) -o $@ model/protocol_model_check.c

ext_sibling_walk_test: ext_sibling_walk_test.c ../include/kfs_format.h
	$(CC) $(CPPFLAGS) $(C11FLAGS) -pedantic $(LDFLAGS) -o $@ ext_sibling_walk_test.c

check: all
	sh ./run_userspace_suite.sh
	./ext_sibling_walk_test

clean:
	rm -f $(BINS) ext_sibling_walk_test
