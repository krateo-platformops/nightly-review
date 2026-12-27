package evidence

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/krateo-platformops/nightly-review/internal/prompt"
	"github.com/krateo-platformops/nightly-review/internal/testutil"
)

// The schema of ReviewRun is structural: a field it does not declare is dropped when the run is written.
func TestTheRecordKeepsWhetherTheConnectionWasEncrypted(t *testing.T) {
	crd := testutil.Read(t, "helm/nightly-review-crds/templates/reviewrun.crd.yaml")
	if !strings.Contains(crd, "                      encrypted:\n                        type: boolean\n") {
		t.Fatal("status.evidence.*.encrypted is not declared in the CRD")
	}
}

// A Secret that is missing, empty or half filled reaches the service as empty values.
func TestTheRunSaysThatTheLoginIsNotFilledYet(t *testing.T) {
	user, password, secret := KagentDBUser, KagentDBPassword, KagentDBSecret
	defer func() { KagentDBUser, KagentDBPassword, KagentDBSecret = user, password, secret }()
	for _, c := range []struct{ user, password, secret, want string }{
		{"", "", "", "kagent DB credentials not configured (KAGENT_DB_USER/PASSWORD)"},
		{"", "", "db-login", "kagent DB login not filled yet: Secret db-login has no user name and no password"},
		{"reader", "", "db-login", "kagent DB login not filled yet: Secret db-login has no password"},
		{"", "p", "db-login", "kagent DB login not filled yet: Secret db-login has no user name"},
	} {
		KagentDBUser, KagentDBPassword, KagentDBSecret = c.user, c.password, c.secret
		body, stats := KagentSessions(context.Background(), nil, prompt.Window{}, 1)
		if body != nil || stats["ok"] != false || stats["error"] != c.want {
			t.Errorf("%+v: %v", c, stats)
		}
	}
	KagentDBUser, KagentDBPassword, KagentDBSecret = "reader", "p", "db-login"
	if got := KagentDBLoginProblem(); got != "" {
		t.Errorf("a filled login: %q", got)
	}
	mode, ca := KagentDBSSLMode, KagentDBSSLRootCert
	defer func() { KagentDBSSLMode, KagentDBSSLRootCert = mode, ca }()
	KagentDBSSLRootCert = filepath.Join(t.TempDir(), "ca.crt")
	for _, c := range []struct {
		mode    string
		problem bool
	}{{"disable", false}, {"verify-full", true}} {
		KagentDBSSLMode = c.mode
		if got := KagentDBLoginProblem(); strings.Contains(got, "CA certificate") != c.problem {
			t.Errorf("mode %s without the CA file: %q", c.mode, got)
		}
	}
	if err := os.WriteFile(KagentDBSSLRootCert, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := KagentDBLoginProblem(); got != "" {
		t.Errorf("the CA file is there: %q", got)
	}
}
