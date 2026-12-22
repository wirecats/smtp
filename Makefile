.DEFAULT_GOAL := lint

GOLANGCI_LINT ?= golangci-lint

.PHONY: test bench lint lint-fix lint-config fmt

test:
	go test -count=1 ./...

bench:
	go test -run '^$$' -bench . -benchmem ./...

lint:
	$(GOLANGCI_LINT) run --config=.golangci.yml ./...

lint-fix:
	$(GOLANGCI_LINT) run --config=.golangci.yml --fix ./...

lint-config:
	$(GOLANGCI_LINT) config verify --config=.golangci.yml

fmt:
	$(GOLANGCI_LINT) fmt --config=.golangci.yml ./...
