# Loaded after the SrvrOS Makefile to share its target ABI, SDK and runtime.
POSTCARD_SRC := $(dir $(lastword $(MAKEFILE_LIST)))postcard.c
POSTCARD_BUILD := build/srvrapprepo
$(POSTCARD_BUILD)/postcard.o: $(POSTCARD_SRC) $(ZIG) $(USER_SYSROOT_HEADERS)
	@mkdir -p $(@D)
	$(CC) $(USER_CFLAGS) -I $(DESK_WIDGETS_INCLUDE) -c $< -o $@

$(POSTCARD_BUILD)/postcard.elf: $(ZIG) $(USER_CRT0_OBJ) $(POSTCARD_BUILD)/postcard.o $(DESK_WIDGETS_A) $(USER_LIB_OBJ) userspace/app.ld
	$(LD) $(USER_APP_LDFLAGS) $(filter %.o %.a,$^) -o $@
-include $(POSTCARD_BUILD)/postcard.d
