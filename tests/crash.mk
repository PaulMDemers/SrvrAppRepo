# Link the disposable crash fixture against the same guest runtime as Hello.
CRASH_SOURCE := $(dir $(lastword $(MAKEFILE_LIST)))crash_app.c
build/srvrapprepo/crash.o: $(CRASH_SOURCE) $(ZIG) $(USER_SYSROOT_HEADERS)
	@mkdir -p $(@D)
	$(CC) $(USER_CFLAGS) -c $< -o $@

build/srvrapprepo/crash.elf: $(ZIG) $(USER_CRT0_OBJ) build/srvrapprepo/crash.o $(USER_LIB_OBJ) userspace/app.ld
	$(LD) $(USER_APP_LDFLAGS) $(filter %.o %.a,$^) -o $@
-include build/srvrapprepo/crash.d
