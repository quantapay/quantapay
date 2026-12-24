package storage

import (
	"os"
	"path/filepath"
	"testing"

	"pqpay/pkg/monetary"
	"pqpay/pkg/zkpool"
)

func FuzzWALAndCheckpointRecovery(f *testing.F) {
	// Generate one real valid checkpoint + WAL seed pair.
	seedDir := f.TempDir()
	st, err := Open(seedDir)
	if err == nil {
		pool := zkpool.NewZKPool(monetary.DevnetPolicy(), nil)
		_ = st.SaveCheckpoint(&DiskState{Pool: pool.Snapshot()})
		_ = st.AppendBlock(&zkpool.ZKBlock{Height: 1})
		_ = st.AppendMeta(&MetaState{Height: 1})
		_ = st.Close()
		chkSeed, _ := os.ReadFile(filepath.Join(seedDir, checkpointFileName))
		walSeed, _ := os.ReadFile(filepath.Join(seedDir, walFileName))
		f.Add(chkSeed, walSeed)
		if len(walSeed) > 5 {
			f.Add(chkSeed, walSeed[:len(walSeed)-5])
		}
		if len(chkSeed) > 10 {
			f.Add(chkSeed[:len(chkSeed)-10], walSeed)
		}
	}
	f.Add([]byte(checkpointMagic), []byte(walMagic))
	f.Add([]byte("corrupt"), []byte("corrupt"))
	f.Add([]byte{}, []byte{})

	workDir := f.TempDir()
	chkPath := filepath.Join(workDir, checkpointFileName)
	walPath := filepath.Join(workDir, walFileName)

	f.Fuzz(func(t *testing.T, chkBytes, walBytes []byte) {
		if len(chkBytes) > 256<<10 || len(walBytes) > 256<<10 {
			return
		}
		_ = os.Remove(filepath.Join(workDir, legacyStateFileName))
		_ = os.WriteFile(chkPath, chkBytes, 0o600)
		_ = os.WriteFile(walPath, walBytes, 0o600)

		_, _, _ = decodeCheckpointFile(chkPath)

		s, err := Open(workDir)
		if err != nil {
			return
		}
		_, _ = s.LoadStateWithWAL()
		_ = s.Close()
	})
}
