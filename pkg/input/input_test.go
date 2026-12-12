package input

import (
	"os"
	"path/filepath"
	"testing"
)

const testdata = "../../testdata"

func TestLoadRealRuleTypes(t *testing.T) {
	t.Parallel()
	rts, err := LoadRuleTypesDir(filepath.Join(testdata, "rule-types"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"secret_scanning":       "rest",
		"dependabot_configured": "pull_request",
		"output_driven_rest":    "rest",
	}
	for name, typ := range want {
		rt, ok := rts[name]
		if !ok {
			t.Errorf("rule type %s not loaded", name)
			continue
		}
		if got := rt.GetDef().GetRemediate().GetType(); got != typ {
			t.Errorf("%s: remediate type %q, want %q", name, got, typ)
		}
	}
}

func TestLoadProfileAndFindRule(t *testing.T) {
	t.Parallel()
	p, err := LoadProfile(filepath.Join(testdata, "profile.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := FindRule(p, "dependabot_configured", "")
	if err != nil {
		t.Fatal(err)
	}
	def, _ := RuleMaps(r)
	if def["package_ecosystem"] != "gomod" {
		t.Fatalf("def %v", def)
	}
	if _, err := FindRule(p, "nope", ""); err == nil {
		t.Fatal("want an error for a missing rule")
	}
}

func TestFindRuleAmbiguous(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "p.yaml")
	data := `version: v1
type: profile
name: two
context: {provider: github}
repository:
  - {type: secret_scanning, name: a, def: {}}
  - {type: secret_scanning, name: b, def: {}}
`
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := LoadProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := FindRule(p, "secret_scanning", ""); err == nil {
		t.Fatal("want an error when two rules match")
	}
	if r, err := FindRule(p, "secret_scanning", "b"); err != nil || r.GetName() != "b" {
		t.Fatalf("got %v, %v", r, err)
	}
}

func TestLoadRepository(t *testing.T) {
	t.Parallel()
	repo, err := LoadRepository(filepath.Join(testdata, "repo.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if repo.GetOwner() != "example-org" || repo.GetName() != "example-repo" {
		t.Fatalf("repo %v", repo)
	}
	bad := filepath.Join(t.TempDir(), "r.yaml")
	if err := os.WriteFile(bad, []byte("name: only-name\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRepository(bad); err == nil {
		t.Fatal("want an error without an owner")
	}
}

func TestEvalResults(t *testing.T) {
	t.Parallel()
	res, err := LoadEvalResults(filepath.Join(testdata, "results.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 3 || !res[0].NeedsRemediation() || res[2].NeedsRemediation() {
		t.Fatalf("results %+v", res)
	}
	dir := t.TempDir()
	typo := filepath.Join(dir, "typo.yaml")
	if err := os.WriteFile(typo, []byte("status: failed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEvalResult(typo); err == nil {
		t.Fatal(`want an error for the status typo "failed"`)
	}
	var none *EvalResult
	if !none.NeedsRemediation() {
		t.Fatal("no result means remediate (the user asked for it)")
	}
}

func TestParseKeyValues(t *testing.T) {
	t.Parallel()
	m, err := ParseKeyValues([]string{"n=3", "s=text", "b=true", "e="})
	if err != nil {
		t.Fatal(err)
	}
	if m["n"] != float64(3) || m["s"] != "text" || m["b"] != true || m["e"] != "" {
		t.Fatalf("got %#v", m)
	}
	if _, err := ParseKeyValues([]string{"novalue"}); err == nil {
		t.Fatal("want an error")
	}
}
