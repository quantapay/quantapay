package visor

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestVisorRejectsDowngradeAndPathTraversal verifies P6-02 and P6-03.
func TestVisorRejectsDowngradeAndPathTraversal(t *testing.T) {
	for _, tc := range []struct {
		name      string
		tag       string
		wantErr   bool
		wantAct   string
	}{
		{name: "path traversal", tag: "../escape-testnet", wantErr: true},
		{name: "slash traversal", tag: "v0.23.15/../../evil", wantErr: true},
		{name: "semver downgrade", tag: "v0.23.11-testnet", wantAct: "skipped_downgrade"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			relSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(ReleaseFeed{TagName: tc.tag})
			}))
			defer relSrv.Close()

			rpcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(NodeStatus{Height: 100, PeerCount: 3})
			}))
			defer rpcSrv.Close()

			v, err := New(Config{
				StateDir:    t.TempDir(),
				BinDir:      t.TempDir(),
				NodeRPC:     rpcSrv.URL,
				ReleaseURL:  relSrv.URL,
				Channel:     "testnet",
				InitVersion: "v0.23.14-testnet",
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			res, err := v.CheckAndApplyOnce(context.Background())
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "unsafe release tag") {
					t.Fatalf("expected unsafe release tag error, got res=%+v err=%v", res, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if res.Action != tc.wantAct {
				t.Fatalf("got action %q (%s), want %q", res.Action, res.Reason, tc.wantAct)
			}
		})
	}
}
