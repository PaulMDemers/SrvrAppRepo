# Loaded after the SrvrOS Makefile. The executable stays out of the base image.
SRVR_TREE_SRC := $(dir $(lastword $(MAKEFILE_LIST)))tree.c
SRVR_TREE_BUILD := build/srvrapprepo

$(SRVR_TREE_BUILD)/tree.o: $(SRVR_TREE_SRC) $(ZIG) $(USER_SYSROOT_HEADERS)
	@mkdir -p $(@D)
	$(CC) $(USER_CFLAGS) -c $< -o $@

$(SRVR_TREE_BUILD)/tree.elf: $(ZIG) $(USER_CRT0_OBJ) $(SRVR_TREE_BUILD)/tree.o $(USER_LIB_OBJ) userspace/app.ld
	$(LD) $(USER_APP_LDFLAGS) $(filter %.o,$^) -o $@

-include $(SRVR_TREE_BUILD)/tree.d
