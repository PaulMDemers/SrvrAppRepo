# Link the disposable crash fixture against the same guest runtime as Hello.
CRASH_SOURCE := $(dir $(lastword $(MAKEFILE_LIST)))crash_app.c
build/srvrapprepo/crash.o: $(CRASH_SOURCE) $(ZIG) $(USER_SYSROOT_HEADERS)
	@mkdir -p $(@D)
	$(CC) $(USER_CFLAGS) -c $< -o $@

build/srvrapprepo/crash.elf: $(ZIG) $(USER_CRT0_OBJ) build/srvrapprepo/crash.o $(USER_LIB_OBJ) userspace/app.ld
	$(LD) $(USER_APP_LDFLAGS) $(filter %.o %.a,$^) -o $@
-include build/srvrapprepo/crash.d

# Use the real installer objects, with a private stop point around publication.
POWER_SOURCE := $(dir $(CRASH_SOURCE))power_cut.c
build/srvrapprepo/power_cut.o: $(POWER_SOURCE) $(ZIG) $(USER_SYSROOT_HEADERS)
	@mkdir -p $(@D)
	$(CC) $(USER_CFLAGS) -c $< -o $@

build/srvrapprepo/cut.elf: $(ZIG) $(USER_CRT0_OBJ) build/srvrapprepo/power_cut.o $(SRVPKG_OBJ) build/userspace/localauth/vendor/monocypher.c.o $(SRVPKG_TLS_GUEST) $(ZLIB_OBJ) $(DESK_WIDGETS_A) $(USER_LIB_OBJ) userspace/app.ld
	$(LD) $(USER_APP_LDFLAGS) --wrap=main --wrap=renameat --strip-all $(filter %.o %.a,$^) -o $@
-include build/srvrapprepo/power_cut.d
