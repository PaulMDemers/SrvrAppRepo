PYTHON ?= .venv/bin/python
SRVROS ?= ../SrvrOS
export SRVROS

CRASH_TESTS := vm-crash-rollback vm-coordinated-rollback vm-new-dependency-rollback \
               vm-rollback-auto-remove vm-rollback-auto-clean vm-auto-resume
VM_TESTS := vm vm-reference vm-tree vm-units vm-delegations vm-package-browser vm-system-browser \
            vm-live-repository vm-automatic-system vm-live-system vm-power-recovery vm-system-packages \
            vm-system-ca vm-auto-ca vm-background-ca vm-catalog vm-app-updates \
            vm-dependency-updates vm-missing-dependencies vm-auto-remove vm-auto-clean \
            vm-auto-rollback $(CRASH_TESTS)

.PHONY: build reference test test-power-media vm-all $(VM_TESTS)
build:
	$(MAKE) -C $(SRVROS) -f Makefile -f $(CURDIR)/packages/postcard/build.mk \
		-f $(CURDIR)/packages/units/build.mk -f $(CURDIR)/packages/tree/build.mk \
		build/srvrapprepo/postcard.elf build/srvrapprepo/units.elf build/srvrapprepo/tree.elf \
		build/examples/hello-bundle/hello.elf build/tools/srvapp-host build/tools/srvpkg-host \
		build/tests/package-browser-host

REFERENCE ?= build/reference
reference: build
	$(PYTHON) reference.py "$(REFERENCE)"

test-power-media: build
	$(MAKE) -C $(SRVROS) build/tests/exfat-driver
	$(PYTHON) -m unittest discover -s tests -p power_media.py -v

test: test-power-media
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
		elif [ "$$scenario" = vm-reference ]; then \
			$(PYTHON) vm_reference.py; \
		else \
			$(PYTHON) vm_smoke.py "--$${scenario#vm-}"; \
		fi; \
	done
