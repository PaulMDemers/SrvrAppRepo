PYTHON ?= .venv/bin/python
SRVROS ?= ../SrvrOS
export SRVROS

CRASH_TESTS := vm-crash-rollback vm-coordinated-rollback vm-new-dependency-rollback \
               vm-rollback-auto-remove vm-rollback-auto-clean vm-auto-resume
VM_TESTS := vm vm-system-ca vm-auto-ca vm-background-ca vm-catalog vm-app-updates \
            vm-dependency-updates vm-missing-dependencies vm-auto-remove vm-auto-clean \
            vm-auto-rollback $(CRASH_TESTS)

.PHONY: build test $(VM_TESTS)
build:
	$(MAKE) -C $(SRVROS) -f Makefile -f $(CURDIR)/packages/postcard/build.mk \
		build/srvrapprepo/postcard.elf build/examples/hello-bundle/hello.elf build/tools/srvapp-host build/tools/srvpkg-host

test: build
	$(PYTHON) -m unittest discover -s tests -v

$(VM_TESTS): build
	$(MAKE) -C $(SRVROS) -f Makefile -f $(CURDIR)/tests/crash.mk all build/srvros.exfat \
		$(if $(filter $(CRASH_TESTS),$@),build/srvrapprepo/crash.elf)
	$(PYTHON) vm_smoke.py $(patsubst vm-%,--%,$(filter vm-%,$@))
