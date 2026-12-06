.PHONY: test build-oci build-arm64 build-amd64 clean

DIST_DIR := dist
LDFLAGS  := -s -w

test:
	go test -race -count=1 ./...

build-oci: build-arm64 build-amd64

build-arm64:
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/pqpayd-linux-arm64 ./cmd/pqpayd
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/pqpay-linux-arm64 ./cmd/pqpay

build-amd64:
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/pqpayd-linux-amd64 ./cmd/pqpayd
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/pqpay-linux-amd64 ./cmd/pqpay

clean:
	rm -rf $(DIST_DIR)
