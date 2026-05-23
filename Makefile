.PHONY: build lint vet test clean

build:
	go build ./cmd/forkguard

lint:
	golangci-lint run ./...

vet:
	go vet ./...

test:
	go test ./... -race -coverprofile=coverage.out

clean:
	rm -f forkguard coverage.out
	rm -rf bin/ dist/ build/ coverage/ reports/
