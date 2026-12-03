package isolation

import "testing"

func TestLocalSelfCheck(t *testing.T) {
	root := t.TempDir()
	t.Setenv("TMPDIR", root)
	checks, err := LocalSelfCheck(t.Context())
	if err != nil || len(checks) != 8 {
		t.Fatalf("self-check returned %d checks and error %v", len(checks), err)
	}
	for _, check := range checks {
		if !check.Passed {
			t.Errorf("%s: %s", check.Name, check.Detail)
		}
	}
}
