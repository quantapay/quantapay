//go:build unix

package storage

import "os"

// SyncDir fsyncs a directory entry so preceding atomic renames and truncations are crash-durable.
func SyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}
