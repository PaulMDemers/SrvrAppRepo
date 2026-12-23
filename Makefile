PYTHON ?= .venv/bin/python
SRVROS ?= ../SrvrOS
export SRVROS

.PHONY: build test vm vm-system-ca vm-auto-ca vm-background-ca vm-catalog vm-app-updates vm-dependency-updates vm-missing-dependencies vm-auto-remove vm-auto-clean vm-auto-rollback vm-crash-rollback vm-coordinated-rollback vm-new-dependency-rollback vm-rollback-auto-remove
build:
	$(MAKE) -C $(SRVROS) -f Makefile -f $(CURDIR)/packages/postcard/build.mk \
		build/srvrapprepo/postcard.elf build/examples/hello-bundle/hello.elf build/tools/srvapp-host build/tools/srvpkg-host

test: build
	$(PYTHON) -m unittest discover -s tests -v

vm vm-system-ca vm-auto-ca vm-background-ca vm-catalog vm-app-updates vm-dependency-updates vm-missing-dependencies vm-auto-remove vm-auto-clean vm-auto-rollback vm-crash-rollback vm-coordinated-rollback vm-new-dependency-rollback vm-rollback-auto-remove: build
	$(MAKE) -C $(SRVROS) -f Makefile -f $(CURDIR)/tests/crash.mk all build/srvros.exfat \
		$(if $(filter vm-crash-rollback vm-coordinated-rollback vm-new-dependency-rollback vm-rollback-auto-remove,$@),build/srvrapprepo/crash.elf)
	$(PYTHON) vm_smoke.py $(if $(filter vm-system-ca,$@),--system-ca) $(if $(filter vm-auto-ca,$@),--auto-ca) \
		$(if $(filter vm-background-ca,$@),--background-ca) $(if $(filter vm-catalog,$@),--catalog) $(if $(filter vm-app-updates,$@),--app-updates) \
		$(if $(filter vm-dependency-updates,$@),--dependency-updates) $(if $(filter vm-missing-dependencies,$@),--missing-dependencies) \
		$(if $(filter vm-auto-remove,$@),--auto-remove) $(if $(filter vm-auto-clean,$@),--auto-clean) \
		$(if $(filter vm-auto-rollback,$@),--auto-rollback) $(if $(filter vm-crash-rollback,$@),--crash-rollback) \
		$(if $(filter vm-coordinated-rollback,$@),--coordinated-rollback) \
		$(if $(filter vm-new-dependency-rollback,$@),--new-dependency-rollback) \
		$(if $(filter vm-rollback-auto-remove,$@),--rollback-auto-remove)
