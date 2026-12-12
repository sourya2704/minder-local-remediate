package cli

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const td = "../../testdata"

func run(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	cmd := NewRootCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetIn(strings.NewReader(stdin))
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(context.Background())
	return out.String(), err
}

func gitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, args := range [][]string{
		{"init", "-q", "-b", "main"},
		{"config", "user.name", "Test"},
		{"config", "user.email", "test@example.com"},
		{"config", "commit.gpgsign", "false"},
	} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"add", "-A"}, {"commit", "-q", "-m", "init"}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	return dir
}

func noToken(t *testing.T) {
	t.Helper()
	old := TokenFunc
	TokenFunc = func(context.Context) (string, error) {
		t.Fatal("preview must not ask for a token")
		return "", nil
	}
	t.Cleanup(func() { TokenFunc = old })
}

func TestRulePreviewREST(t *testing.T) {
	noToken(t)
	out, err := run(t, "", "rule",
		"--rule-type", td+"/rule-types/secret_scanning.yaml",
		"--entity", td+"/repo.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"PATCH /repos/example-org/example-repo", `"secret_scanning"`, "Preview only"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
}

func TestRulePreviewPullRequestFromProfile(t *testing.T) {
	noToken(t)
	repo := gitRepo(t)
	out, err := run(t, "", "rule",
		"--rule-type", td+"/rule-types/dependabot_configured.yaml",
		"--entity", td+"/repo.yaml",
		"--profile", td+"/profile.yaml",
		"--repo-dir", repo)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"dependabot-gomod", "+++ b/.github/dependabot.yml", `+  - package-ecosystem: "gomod"`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	if _, err := os.Stat(filepath.Join(repo, ".github")); !os.IsNotExist(err) {
		t.Fatal("preview must not write files")
	}
}

func TestRuleDefFlagOverridesProfile(t *testing.T) {
	noToken(t)
	out, err := run(t, "", "rule",
		"--rule-type", td+"/rule-types/dependabot_configured.yaml",
		"--entity", td+"/repo.yaml",
		"--profile", td+"/profile.yaml",
		"--def", "package_ecosystem=npm",
		"--repo-dir", gitRepo(t))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `package-ecosystem: "npm"`) {
		t.Errorf("--def not applied:\n%s", out)
	}
}

func TestRuleSkipsPassingEvaluation(t *testing.T) {
	noToken(t)
	res := filepath.Join(t.TempDir(), "res.yaml")
	if err := os.WriteFile(res, []byte("status: success\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := run(t, "", "rule",
		"--rule-type", td+"/rule-types/secret_scanning.yaml",
		"--entity", td+"/repo.yaml", "--eval-result", res, "--apply", "--yes")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "nothing to remediate") {
		t.Errorf("want a skip:\n%s", out)
	}
}

func TestRuleApplyREST(t *testing.T) {
	var method, path, auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method, path, auth = r.Method, r.URL.Path, r.Header.Get("Authorization")
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	defer srv.Close()
	old := TokenFunc
	TokenFunc = func(context.Context) (string, error) { return "user-token", nil }
	defer func() { TokenFunc = old }()

	out, err := run(t, "y\n", "rule",
		"--rule-type", td+"/rule-types/secret_scanning.yaml",
		"--entity", td+"/repo.yaml", "--apply", "--api-url", srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if method != "PATCH" || path != "/repos/example-org/example-repo" || auth != "Bearer user-token" {
		t.Fatalf("request %s %s %q", method, path, auth)
	}
	if !strings.Contains(out, "Applied: PATCH") {
		t.Errorf("output:\n%s", out)
	}
}

func TestRuleApplyDeclined(t *testing.T) {
	noToken(t)
	out, err := run(t, "n\n", "rule",
		"--rule-type", td+"/rule-types/secret_scanning.yaml",
		"--entity", td+"/repo.yaml", "--apply")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Not applied") {
		t.Errorf("output:\n%s", out)
	}
}

func TestRuleApplyPullRequestLocally(t *testing.T) {
	noToken(t)
	repo := gitRepo(t)
	out, err := run(t, "", "rule",
		"--rule-type", td+"/rule-types/dependabot_configured.yaml",
		"--entity", td+"/repo.yaml",
		"--profile", td+"/profile.yaml",
		"--repo-dir", repo, "--apply", "--yes")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "on branch minder-remediate/dependabot-gomod") {
		t.Errorf("output:\n%s", out)
	}
	show, err := exec.Command("git", "-C", repo, "show", "minder-remediate/dependabot-gomod:.github/dependabot.yml").CombinedOutput()
	if err != nil || !strings.Contains(string(show), `package-ecosystem: "gomod"`) {
		t.Fatalf("committed file: %v %s", err, show)
	}
	head, _ := exec.Command("git", "-C", repo, "rev-parse", "--abbrev-ref", "HEAD").Output()
	if strings.TrimSpace(string(head)) != "main" {
		t.Fatalf("checkout should be back on main, is on %s", head)
	}
}

func TestProfilePreview(t *testing.T) {
	noToken(t)
	out, err := run(t, "", "profile",
		"--profile", td+"/profile.yaml",
		"--rule-types-dir", td+"/rule-types",
		"--entity", td+"/repo.yaml",
		"--eval-results", td+"/results.yaml",
		"--repo-dir", gitRepo(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"== secret_scanning on example-org/example-repo",
		"PATCH /repos/example-org/example-repo",
		"== dependabot-gomod (dependabot_configured)",
		"+++ b/.github/dependabot.yml",
		`== output_driven_rest on example-org/example-repo`,
		`evaluation status is "success": nothing to remediate`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
}

func TestRequiredFlags(t *testing.T) {
	if _, err := run(t, "", "rule", "--entity", td+"/repo.yaml"); err == nil {
		t.Fatal("want an error without --rule-type")
	}
}

func TestSanitizeBranch(t *testing.T) {
	if got := sanitizeBranch("My Rule/Name!"); got != "my-rule-name" {
		t.Fatalf("got %q", got)
	}
}
