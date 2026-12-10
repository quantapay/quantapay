package desktop

import (
	"embed"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

//go:embed webassets/*
var embeddedFS embed.FS

func hasWalletEntrypoints(fsys fs.FS) bool {
	if fsys == nil {
		return false
	}
	if _, err := fs.Stat(fsys, "index.html"); err != nil {
		return false
	}
	if _, err := fs.Stat(fsys, "app.js"); err != nil {
		return false
	}
	if _, err := fs.Stat(fsys, "quantapay-wallet.wasm"); err != nil {
		return false
	}
	return true
}

// ResolveWalletFS returns an embedded fs.FS when compiled via scripts/build-desktop.sh,
// or falls back to overrideDir / local wallet-web during development and unit tests.
func ResolveWalletFS(overrideDir string) (fs.FS, bool, error) {
	if sub, err := fs.Sub(embeddedFS, "webassets"); err == nil && hasWalletEntrypoints(sub) {
		return sub, true, nil
	}
	candidates := []string{}
	if overrideDir != "" {
		candidates = append(candidates, overrideDir)
	}
	candidates = append(candidates, "wallet-web", filepath.Join("..", "wallet-web"), filepath.Join("..", "..", "wallet-web"))
	for _, dir := range candidates {
		dirFS := os.DirFS(dir)
		if _, err := fs.Stat(dirFS, "index.html"); err == nil {
			if _, err2 := fs.Stat(dirFS, "app.js"); err2 == nil {
				return dirFS, false, nil
			}
		}
	}
	return nil, false, errors.New("wallet web assets not embedded and --wallet-dir not found (run ./scripts/build-desktop.sh)")
}
