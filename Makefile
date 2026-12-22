PYTHON ?= .venv/bin/python
SRVROS ?= ../SrvrOS
export SRVROS

.PHONY: build test vm
build:
	$(MAKE) -C $(SRVROS) -f Makefile -f $(CURDIR)/packages/postcard/build.mk \
		build/srvrapprepo/postcard.elf build/examples/hello-bundle/hello.elf build/tools/srvapp-host build/tools/srvpkg-host

test: build
	$(PYTHON) -m unittest discover -s tests -v

vm: build
	$(MAKE) -C $(SRVROS) all build/srvros.exfat
	$(PYTHON) vm_smoke.py
