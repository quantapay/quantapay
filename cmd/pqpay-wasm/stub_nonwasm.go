//go:build !(js && wasm)

package main

import "fmt"

func main() {
	fmt.Println("pqpay-wasm must be compiled with: GOOS=js GOARCH=wasm go build -ldflags=\"-s -w\" -o wallet-web/quantapay-wallet.wasm ./cmd/pqpay-wasm")
}
