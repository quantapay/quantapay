// Package buildinfo holds deterministic build-time version metadata injected via -ldflags.
// Contains zero workstation paths, timestamps, or PII to preserve bit-for-bit reproducibility.
package buildinfo

// Version is set at build time via -ldflags="-X pqpay/pkg/buildinfo.Version=vX.Y.Z-...".
var Version = "dev"
