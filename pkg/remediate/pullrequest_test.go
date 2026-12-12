package remediate

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	minderv1 "github.com/mindersec/minder/pkg/api/protobuf/go/minder/v1"
)

type prContent = minderv1.RuleType_Definition_Remediate_PullRequestRemediation_Content

func prCfg(contents ...*prContent) *minderv1.RuleType_Definition_Remediate_PullRequestRemediation {
	return &minderv1.RuleType_Definition_Remediate_PullRequestRemediation{
		Title:    "Add {{ .Profile.file }}",
		Body:     "Adds {{ .Profile.file }} to {{ .Entity.Name }}",
		Contents: contents,
	}
}

func prParams() *TemplateParams {
	p := repoParams(nil)
	p.Profile = map[string]any{"file": "SECURITY.md", "contact": "security@acme.test"}
	return p
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// newRepo makes a git repository with one commit on main.
func newRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	runGit(t, dir, "init", "-q", "-b", "main")
	runGit(t, dir, "config", "user.name", "Test")
	runGit(t, dir, "config", "user.email", "test@example.com")
	runGit(t, dir, "config", "commit.gpgsign", "false")
	files["README.md"] = "hello\n"
	for p, c := range files {
		full := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGit(t, dir, "add", "-A")
	runGit(t, dir, "commit", "-q", "-m", "initial")
	return dir
}

func TestRenderPullRequestNewFile(t *testing.T) {
	t.Parallel()
	dir := newRepo(t, map[string]string{})
	p, err := RenderPullRequest(prCfg(&prContent{
		Path:    "{{ .Profile.file }}",
		Content: "Report issues to {{ .Profile.contact }}\n",
	}), prParams(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if p.Title != "Add SECURITY.md" || p.Body != "Adds SECURITY.md to widgets" {
		t.Fatalf("title %q body %q", p.Title, p.Body)
	}
	if len(p.Changes) != 1 || p.Changes[0].Exists || p.Changes[0].Path != "SECURITY.md" {
		t.Fatalf("changes %+v", p.Changes)
	}
	var sb strings.Builder
	if err := p.Preview(&sb); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"--- /dev/null", "+++ b/SECURITY.md", "+Report issues to security@acme.test"} {
		if !strings.Contains(sb.String(), want) {
			t.Errorf("preview missing %q:\n%s", want, sb.String())
		}
	}
}

func TestRenderPullRequestAlreadyCompliantSkips(t *testing.T) {
	t.Parallel()
	dir := newRepo(t, map[string]string{"SECURITY.md": "Report issues to security@acme.test\n"})
	_, err := RenderPullRequest(prCfg(&prContent{
		Path:    "SECURITY.md",
		Content: "Report issues to {{ .Profile.contact }}\n",
	}), prParams(), dir)
	if !errors.Is(err, ErrSkipped) {
		t.Fatalf("got %v, want ErrSkipped", err)
	}
}

// A file with the right content but the wrong mode still needs a change,
// and an existing file shows a real diff (mindersec/minder#7362).
func TestRenderPullRequestExistingFileAndMode(t *testing.T) {
	t.Parallel()
	dir := newRepo(t, map[string]string{"run.sh": "echo hi\n", "SECURITY.md": "old\n"})
	p, err := RenderPullRequest(prCfg(
		&prContent{Path: "run.sh", Content: "echo hi\n", Mode: proto.String(ModeExec)},
		&prContent{Path: "SECURITY.md", Content: "new\n"},
	), prParams(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Changes) != 2 {
		t.Fatalf("changes %+v", p.Changes)
	}
	var sb strings.Builder
	if err := p.Preview(&sb); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"mode change 100644 => 100755 run.sh", "-old", "+new", "--- a/SECURITY.md"} {
		if !strings.Contains(sb.String(), want) {
			t.Errorf("preview missing %q:\n%s", want, sb.String())
		}
	}
}

func TestRenderPullRequestRejectsUnsafePaths(t *testing.T) {
	t.Parallel()
	dir := newRepo(t, map[string]string{})
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/etc/passwd", "../escape", "a/../../escape", ".git/hooks/pre-commit", "link/file", "  "} {
		_, err := RenderPullRequest(prCfg(&prContent{Path: path, Content: "x"}), prParams(), dir)
		if err == nil {
			t.Errorf("path %q: want an error", path)
		}
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Fatal("nothing may be written through the symlink")
	}
}

func TestRenderPullRequestErrors(t *testing.T) {
	t.Parallel()
	dir := newRepo(t, map[string]string{})
	ok := &prContent{Path: "a", Content: "b"}
	cases := map[string]func() error{
		"nil config":  func() error { _, err := RenderPullRequest(nil, prParams(), dir); return err },
		"no contents": func() error { _, err := RenderPullRequest(prCfg(), prParams(), dir); return err },
		"no repo dir": func() error { _, err := RenderPullRequest(prCfg(ok), prParams(), ""); return err },
		"bad mode": func() error {
			_, err := RenderPullRequest(prCfg(&prContent{Path: "a", Content: "b", Mode: proto.String("120000")}), prParams(), dir)
			return err
		},
		"duplicate path": func() error { _, err := RenderPullRequest(prCfg(ok, ok), prParams(), dir); return err },
		"unsupported method": func() error {
			c := prCfg(ok)
			c.Method = "minder.yq.evaluate"
			_, err := RenderPullRequest(c, prParams(), dir)
			if !errors.Is(err, ErrUnsupported) {
				return nil
			}
			return err
		},
	}
	for name, f := range cases {
		if err := f(); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestApplyCommitsOnNewBranch(t *testing.T) {
	t.Parallel()
	dir := newRepo(t, map[string]string{"SECURITY.md": "old\n"})
	p, err := RenderPullRequest(prCfg(
		&prContent{Path: "SECURITY.md", Content: "new\n"},
		&prContent{Path: "scripts/check.sh", Content: "#!/bin/sh\n", Mode: proto.String(ModeExec)},
	), prParams(), dir)
	if err != nil {
		t.Fatal(err)
	}
	res, err := p.Apply(context.Background(), "minder-remediate/security-md")
	if err != nil {
		t.Fatal(err)
	}
	if res.BaseBranch != "main" || res.Branch != "minder-remediate/security-md" || len(res.Commit) != 40 {
		t.Fatalf("result %+v", res)
	}
	if got := runGit(t, dir, "log", "-1", "--format=%s"); got != "Add SECURITY.md" {
		t.Fatalf("commit subject %q", got)
	}
	if got := runGit(t, dir, "show", "HEAD:SECURITY.md"); got != "new" {
		t.Fatalf("committed content %q", got)
	}
	if got := runGit(t, dir, "ls-files", "-s", "scripts/check.sh"); !strings.HasPrefix(got, "100755") {
		t.Fatalf("mode %q", got)
	}
	if got := runGit(t, dir, "show", "main:SECURITY.md"); got != "old" {
		t.Fatalf("main must be unchanged, got %q", got)
	}
	if err := Checkout(context.Background(), dir, res.BaseBranch); err != nil {
		t.Fatal(err)
	}
}

func TestApplyRefusesDirtyTree(t *testing.T) {
	t.Parallel()
	dir := newRepo(t, map[string]string{})
	p, err := RenderPullRequest(prCfg(&prContent{Path: "SECURITY.md", Content: "x\n"}), prParams(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("local edit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Apply(context.Background(), "b"); err == nil || !strings.Contains(err.Error(), "uncommitted") {
		t.Fatalf("got %v, want an uncommitted-changes error", err)
	}
	if got := runGit(t, dir, "rev-parse", "--abbrev-ref", "HEAD"); got != "main" {
		t.Fatalf("branch changed to %q", got)
	}
}

func TestOpenPullRequest(t *testing.T) {
	t.Parallel()
	remote := t.TempDir()
	runGit(t, remote, "init", "-q", "--bare")
	dir := newRepo(t, map[string]string{})
	runGit(t, dir, "remote", "add", "origin", remote)

	var got map[string]string
	var auth, path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, path = r.Header.Get("Authorization"), r.URL.Path
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"html_url":"https://github.com/acme/widgets/pull/7"}`))
	}))
	t.Cleanup(srv.Close)

	p, err := RenderPullRequest(prCfg(&prContent{Path: "SECURITY.md", Content: "x\n"}), prParams(), dir)
	if err != nil {
		t.Fatal(err)
	}
	res, err := p.Apply(context.Background(), "fix-security")
	if err != nil {
		t.Fatal(err)
	}
	url, err := p.OpenPullRequest(context.Background(), &Client{BaseURL: srv.URL, Token: "user-token"}, "origin", "acme", "widgets", res)
	if err != nil {
		t.Fatal(err)
	}
	if url != "https://github.com/acme/widgets/pull/7" {
		t.Fatalf("url %q", url)
	}
	if path != "/repos/acme/widgets/pulls" || auth != "Bearer user-token" {
		t.Fatalf("path %q auth %q", path, auth)
	}
	if got["head"] != "fix-security" || got["base"] != "main" || got["title"] != "Add SECURITY.md" {
		t.Fatalf("payload %v", got)
	}
	if pushed := runGit(t, remote, "rev-parse", "fix-security"); pushed != res.Commit {
		t.Fatalf("remote has %q, want %q", pushed, res.Commit)
	}
}
