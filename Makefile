.PHONY: build generate lint vet test clean

build:
	go build ./cmd/forkguard

generate:
	go run github.com/sqlc-dev/sqlc/cmd/sqlc@v1.30.0 generate
	./scripts/add-go-license-headers.sh internal/store/gen/*.go
	gofmt -w internal/store/gen/*.go

lint:
	golangci-lint run ./...

vet:
	go vet ./...

test:
	go test ./... -race -coverprofile=coverage.out

clean:
	rm -f forkguard coverage.out
	rm -rf bin/ dist/ build/ coverage/ reports/
