# Top-level entry point; delegates to each component as they are added.
COMPONENTS := pqc-scanner
.DEFAULT_GOAL := help
.PHONY: help build install test check clean

help:
	@echo "targets: build install test check clean  (run in $(COMPONENTS))"

build install test check clean:
	@for c in $(COMPONENTS); do $(MAKE) -C $$c $@ || exit 1; done
