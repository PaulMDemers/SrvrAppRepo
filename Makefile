PYTHON ?= .venv/bin/python
SRVROS ?= ../SrvrOS
export SRVROS

CRASH_TESTS := vm-crash-rollback vm-coordinated-rollback vm-new-dependency-rollback \
               vm-rollback-auto-remove vm-rollback-auto-clean vm-auto-resume
VM_TESTS := vm vm-package-browser vm-live-repository vm-live-system vm-power-recovery vm-system-packages vm-system-ca vm-auto-ca vm-background-ca vm-catalog vm-app-updates \
            vm-dependency-updates vm-missing-dependencies vm-auto-remove vm-auto-clean \
            vm-auto-rollback $(CRASH_TESTS)

.PHONY: build test vm-all $(VM_TESTS)
build:
	$(MAKE) -C $(SRVROS) -f Makefile -f $(CURDIR)/packages/postcard/build.mk \
		build/srvrapprepo/postcard.elf build/examples/hello-bundle/hello.elf build/tools/srvapp-host build/tools/srvpkg-host build/tests/package-browser-host

test: build
	$(PYTHON) -m unittest discover -s tests -v

# Build the matched image once. Run the guests in a single recipe so -j
# can accelerate compilation without starting concurrent VM harnesses.
$(VM_TESTS) vm-all: build
	$(MAKE) -C $(SRVROS) -f Makefile -f $(CURDIR)/tests/crash.mk all build/srvros.exfat \
		$(if $(filter $(CRASH_TESTS) vm-all,$@),build/srvrapprepo/crash.elf) \
		$(if $(filter vm-power-recovery vm-all,$@),build/srvrapprepo/cut.elf)
	@set -e; for scenario in $(if $(filter vm-all,$@),$(VM_TESTS),$@); do \
		echo "Running $$scenario"; \
		if [ "$$scenario" = vm ]; then \
			$(PYTHON) vm_smoke.py; \
		else \
			$(PYTHON) vm_smoke.py "--$${scenario#vm-}"; \
		fi; \
	done
