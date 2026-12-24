# Loaded after the SrvrOS Makefile to share its target ABI, SDK and runtime.
UNITS_SRC := $(dir $(lastword $(MAKEFILE_LIST)))units.c
UNITS_BUILD := build/srvrapprepo
$(UNITS_BUILD)/units.o: $(UNITS_SRC) $(ZIG) $(USER_SYSROOT_HEADERS)
	@mkdir -p $(@D)
	$(CC) $(USER_CFLAGS) -I $(DESK_WIDGETS_INCLUDE) -c $< -o $@

$(UNITS_BUILD)/units.elf: $(ZIG) $(USER_CRT0_OBJ) $(UNITS_BUILD)/units.o $(DESK_WIDGETS_A) $(USER_LIB_OBJ) userspace/app.ld
	$(LD) $(USER_APP_LDFLAGS) $(filter %.o %.a,$^) -o $@
-include $(UNITS_BUILD)/units.d
