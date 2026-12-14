.PHONY: test audit-verify visual-audit build-oci build-arm64 build-amd64 build-darwin build-wasm build-desktop release clean

DIST_DIR := dist
VERSION  ?= $(shell git describe --tags --exact-match 2>/dev/null || echo dev)
GOFLAGS  := -trimpath -buildvcs=false
LDFLAGS  := -s -w -buildid= -X pqpay/pkg/buildinfo.Version=$(VERSION)

test:
	go test -race -count=1 ./...

audit-verify:
	python3 audit/verifier_py/verify_stark.py --mode supply
	go test -race -v ./pkg/stark -run TestIndependentPythonSecondImplementationVerifier
	go test -race -v ./pkg/node -run TestBFTNetworkPartitionSafetyPacketLossAndCrashRecovery
	GOMAXPROCS=2 go test -p 1 -race -count=1 ./...

visual-audit:
	python3 scripts/visual_audit.py

build-oci: build-arm64 build-amd64

build-arm64:
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build $(GOFLAGS) -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/pqpayd-linux-arm64 ./cmd/pqpayd
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build $(GOFLAGS) -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/pqpay-linux-arm64 ./cmd/pqpay
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build $(GOFLAGS) -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/pqpay-visor-linux-arm64 ./cmd/pqpay-visor

build-amd64:
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOFLAGS) -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/pqpayd-linux-amd64 ./cmd/pqpayd
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOFLAGS) -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/pqpay-linux-amd64 ./cmd/pqpay
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOFLAGS) -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/pqpay-visor-linux-amd64 ./cmd/pqpay-visor

build-darwin:
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build $(GOFLAGS) -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/pqpay-darwin-arm64 ./cmd/pqpay
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build $(GOFLAGS) -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/pqpay-darwin-amd64 ./cmd/pqpay

build-wasm:
	bash ./scripts/build-wallet-web.sh

build-desktop: build-wasm
	VERSION=$(VERSION) DIST_DIR=$(DIST_DIR) bash ./scripts/build-desktop.sh

release: build-oci build-darwin build-wasm build-desktop
	cp wallet-web/quantapay-wallet.wasm wallet-web/quantapay-wallet-offline.html $(DIST_DIR)/
	(cd $(DIST_DIR) && LC_ALL=C sha256sum pqpay* quantapay-wallet* > SHA256SUMS.txt)
	cat $(DIST_DIR)/SHA256SUMS.txt

clean:
	rm -rf $(DIST_DIR)
