//go:build !unix

package storage

// SyncDir is a no-op on non-Unix filesystems where directory handles cannot be fsynced.
func SyncDir(dir string) error {
	return nil
}
