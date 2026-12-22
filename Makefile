.DEFAULT_GOAL := lint

GOLANGCI_LINT ?= golangci-lint

.PHONY: lint lint-fix lint-config fmt

lint:
	$(GOLANGCI_LINT) run --config=.golangci.yml ./...

lint-fix:
	$(GOLANGCI_LINT) run --config=.golangci.yml --fix ./...

lint-config:
	$(GOLANGCI_LINT) config verify --config=.golangci.yml

fmt:
	$(GOLANGCI_LINT) fmt --config=.golangci.yml ./...
