package pg

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDsnNamesTheTlsMode(t *testing.T) {
	base := Params{User: "u", Password: "p", Host: "h", Port: 5432, Database: "d", Timeout: time.Second}
	with := func(mode, ca string) string {
		p := base
		p.SSLMode, p.SSLRootCert = mode, ca
		return dsn(p)
	}
	for _, c := range []struct {
		mode, ca, want string
		root           bool
	}{
		{"", "", "sslmode=disable", false},
		{"disable", "/ca.crt", "sslmode=disable", false},
		{"require", "", "sslmode=require", false},
		{"verify-full", "/ca.crt", "sslmode=verify-full", true},
	} {
		got := with(c.mode, c.ca)
		if !strings.Contains(got, c.want) || strings.Contains(got, "sslrootcert=") != c.root {
			t.Errorf("mode %q, CA %q: %s", c.mode, c.ca, got)
		}
		if p := (Params{SSLMode: c.mode}); p.Encrypted() == strings.Contains(got, "sslmode=disable") {
			t.Errorf("mode %q: Encrypted() = %v", c.mode, p.Encrypted())
		}
	}
}

// TestDatabaseThatAcceptsOnlyTls needs the server hack/test-db-tls.sh starts: its certificate is made out
// for "localhost", so 127.0.0.1 is the wrong name for it.
func TestDatabaseThatAcceptsOnlyTls(t *testing.T) {
	dir := os.Getenv("PG_TLS_TEST_DIR")
	if dir == "" {
		t.Skip("PG_TLS_TEST_DIR is not set; hack/test-db-tls.sh runs this")
	}
	ca, other := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "other-ca.crt")
	for _, c := range []struct {
		name, host, mode, ca, want string // want: part of the error, "" = connects
	}{
		{"no TLS is refused by the server", "localhost", "disable", "", "no encryption"},
		{"require", "localhost", "require", "", ""},
		{"require with a CA file checks the CA, not the name", "127.0.0.1", "require", ca, ""},
		{"require with another CA", "localhost", "require", other, "unknown authority"},
		{"verify-ca", "127.0.0.1", "verify-ca", ca, ""},
		{"verify-full, the CA was renewed with its key and the file is the old one", "localhost", "verify-full", ca, ""},
		{"verify-full, the renewed CA", "localhost", "verify-full", filepath.Join(dir, "renewed-ca.crt"), ""},
		{"verify-full, a CA of the same name with another key", "localhost", "verify-full", filepath.Join(dir, "replaced-ca.crt"), "unknown authority"},
		{"verify-full, the certificate is for another name", "127.0.0.1", "verify-full", ca, "127.0.0.1"},
		{"verify-full, another CA", "localhost", "verify-full", other, "unknown authority"},
		{"verify-full, the CA file is not there", "localhost", "verify-full", filepath.Join(dir, "none.crt"), "none.crt"},
	} {
		t.Run(c.name, func(t *testing.T) {
			conn, err := Connect(context.Background(), Params{User: "postgres", Password: "e2e-only", Host: c.host, Port: 55432,
				Database: "postgres", Timeout: 10 * time.Second, SSLMode: c.mode, SSLRootCert: c.ca})
			if c.want != "" {
				if err == nil {
					_ = conn.Close()
					t.Fatal("connected")
				}
				if !strings.Contains(err.Error(), c.want) {
					t.Fatalf("got %q, want %q in it", err, c.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			rows, err := conn.Run(context.Background(), "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()", map[string]any{})
			if err != nil || len(rows) != 1 || rows[0][0] != true {
				t.Fatalf("the server does not see TLS: %v %v", rows, err)
			}
		})
	}
}
