# File: Makefile
build:
	go build -ldflags="-X main.CommitSHA=$(shell git rev-parse --short HEAD 2>/dev/null || echo dev) -X main.BuildDate=$(shell date -u +%Y-%m-%dT%H:%M:%SZ)" -o bin/fortress-trace ./

test:
	go test -race -count=1 -timeout=120s ./...

lint:
	go vet ./...

clean:
	rm -rf bin/

cross:
	GOOS=linux   GOARCH=amd64 go build -o bin/fortress-trace-linux-amd64 ./
	GOOS=windows GOARCH=amd64 go build -o bin/fortress-trace-windows-amd64.exe ./
	GOOS=darwin  GOARCH=amd64 go build -o bin/fortress-trace-darwin-amd64 ./
	GOOS=darwin  GOARCH=arm64 go build -o bin/fortress-trace-darwin-arm64 ./

.PHONY: build test lint clean cross
