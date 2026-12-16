.PHONY: build test test-linux test-isolated release
build:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -o bin/canary ./cmd/canary

test:
	go test -race ./...
	go vet ./...
	python3 -B -m unittest discover -s tests -p test_package.py

test-linux:
	./tests/linux.sh
	./tests/e2e.sh

test-isolated:
	./tests/offline.sh

release:
	python3 scripts/package.py
