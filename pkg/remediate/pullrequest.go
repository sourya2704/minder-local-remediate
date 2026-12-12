package remediate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/pmezard/go-difflib/difflib"

	minderv1 "github.com/mindersec/minder/pkg/api/protobuf/go/minder/v1"
)

// Git file modes a content remediation may set, as in the Minder server.
const (
	ModeFile = "100644"
	ModeExec = "100755"
)

// methodContent is the pull_request method this prototype implements.
// An empty method means the same thing.
const methodContent = "minder.content"

// FileChange is one file a pull_request remediation writes.
type FileChange struct {
	Path    string // slash-separated, relative to the repository root
	Mode    string // ModeFile or ModeExec
	Exists  bool
	OldMode string
	Old     []byte
	New     []byte
}

// PullRequestPlan is a rendered pull_request remediation: a title, a body
// and the file changes, compared against a local checkout.
type PullRequestPlan struct {
	Title   string
	Body    string
	Changes []FileChange
	RepoDir string
}

var _ Plan = (*PullRequestPlan)(nil)

// Kind implements Plan.
func (*PullRequestPlan) Kind() string { return TypePullRequest }

// RenderPullRequest renders a pull_request remediation against the
// checkout in repoDir. Files whose content and mode already match are
// dropped; if none are left, it returns ErrSkipped.
func RenderPullRequest(
	cfg *minderv1.RuleType_Definition_Remediate_PullRequestRemediation,
	params *TemplateParams,
	repoDir string,
) (*PullRequestPlan, error) {
	if cfg == nil {
		return nil, errors.New("pull_request remediation has no pull_request block")
	}
	if m := cfg.GetMethod(); m != "" && m != methodContent {
		return nil, fmt.Errorf("%w: pull_request method %q", ErrUnsupported, m)
	}
	if len(cfg.GetContents()) == 0 {
		return nil, errors.New("pull_request remediation has no contents")
	}
	if repoDir == "" {
		return nil, errors.New("pull_request remediation needs a local checkout (--repo-dir)")
	}

	title, err := renderString("title", cfg.GetTitle(), TitleLimit, params)
	if err != nil {
		return nil, err
	}
	body, err := renderString("body", cfg.GetBody(), PRBodyLimit, params)
	if err != nil {
		return nil, err
	}

	plan := &PullRequestPlan{
		Title:   strings.TrimSpace(title),
		Body:    strings.TrimSpace(body),
		RepoDir: repoDir,
	}
	seen := map[string]bool{}
	for i, cnt := range cfg.GetContents() {
		if a := cnt.GetAction(); a != "" && a != "replace" {
			return nil, fmt.Errorf("%w: content action %q", ErrUnsupported, a)
		}
		path, err := renderString(fmt.Sprintf("path[%d]", i), cnt.GetPath(), PathLimit, params)
		if err != nil {
			return nil, err
		}
		path, err = cleanRepoPath(path)
		if err != nil {
			return nil, err
		}
		if seen[path] {
			return nil, fmt.Errorf("path %q appears more than once", path)
		}
		seen[path] = true

		content, err := renderString(fmt.Sprintf("content[%d]", i), cnt.GetContent(), ContentLimit, params)
		if err != nil {
			return nil, err
		}
		mode := cnt.GetMode()
		if mode == "" {
			mode = ModeFile
		}
		if mode != ModeFile && mode != ModeExec {
			return nil, fmt.Errorf("path %q: unsupported mode %q (want %s or %s)", path, mode, ModeFile, ModeExec)
		}

		fc := FileChange{Path: path, Mode: mode, New: []byte(content)}
		if err := readCurrent(repoDir, &fc); err != nil {
			return nil, err
		}
		if fc.Exists && bytes.Equal(fc.Old, fc.New) && fc.OldMode == fc.Mode {
			continue
		}
		plan.Changes = append(plan.Changes, fc)
	}
	if len(plan.Changes) == 0 {
		return nil, ErrSkipped
	}
	return plan, nil
}

// cleanRepoPath rejects paths that would leave the repository or write
// into .git.
func cleanRepoPath(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", errors.New("rendered path is empty")
	}
	if filepath.IsAbs(p) || strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("path %q must be relative to the repository", p)
	}
	clean := filepath.ToSlash(filepath.Clean(p))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("path %q leaves the repository", p)
	}
	if clean == ".git" || strings.HasPrefix(clean, ".git/") {
		return "", fmt.Errorf("path %q is inside .git", p)
	}
	return clean, nil
}

// readCurrent fills in the current state of fc.Path. It refuses to follow
// symlinks anywhere on the path, so a remediation can never write outside
// the checkout.
func readCurrent(repoDir string, fc *FileChange) error {
	parts := strings.Split(fc.Path, "/")
	cur := repoDir
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("stat %s: %w", fc.Path, err)
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("path %q goes through a symlink (%s); refusing to follow it",
				fc.Path, strings.Join(parts[:i+1], "/"))
		}
		last := i == len(parts)-1
		if !last && !fi.IsDir() {
			return fmt.Errorf("path %q: %s is not a directory", fc.Path, strings.Join(parts[:i+1], "/"))
		}
		if last {
			if !fi.Mode().IsRegular() {
				return fmt.Errorf("path %q exists and is not a regular file", fc.Path)
			}
			old, err := os.ReadFile(cur)
			if err != nil {
				return fmt.Errorf("read %s: %w", fc.Path, err)
			}
			fc.Exists = true
			fc.Old = old
			fc.OldMode = ModeFile
			if fi.Mode().Perm()&0o111 != 0 {
				fc.OldMode = ModeExec
			}
		}
	}
	return nil
}

// Preview implements Plan. It prints the pull request and a unified diff
// of every file it changes.
func (p *PullRequestPlan) Preview(w io.Writer) error {
	if _, err := fmt.Fprintf(w, "Pull request remediation\n  title: %s\n", p.Title); err != nil {
		return err
	}
	if p.Body != "" {
		if _, err := fmt.Fprintf(w, "  body:\n    %s\n", strings.ReplaceAll(p.Body, "\n", "\n    ")); err != nil {
			return err
		}
	}
	for _, c := range p.Changes {
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}
		if c.Exists && c.OldMode != c.Mode {
			if _, err := fmt.Fprintf(w, "mode change %s => %s %s\n", c.OldMode, c.Mode, c.Path); err != nil {
				return err
			}
		}
		from := "a/" + c.Path
		if !c.Exists {
			from = "/dev/null"
		}
		diff, err := difflib.GetUnifiedDiffString(difflib.UnifiedDiff{
			A:        splitLines(c.Old),
			B:        splitLines(c.New),
			FromFile: from,
			ToFile:   "b/" + c.Path,
			Context:  3,
		})
		if err != nil {
			return fmt.Errorf("diff %s: %w", c.Path, err)
		}
		if _, err := io.WriteString(w, diff); err != nil {
			return err
		}
	}
	return nil
}

func splitLines(b []byte) []string {
	if len(b) == 0 {
		return nil
	}
	return difflib.SplitLines(string(b))
}

// ApplyResult describes the commit Apply made.
type ApplyResult struct {
	BaseBranch string
	Branch     string
	Commit     string
}

// Apply writes the changes to a new branch of the local checkout and
// commits them with the user's git identity. The working tree must be
// clean, so no unrelated changes end up in the commit.
func (p *PullRequestPlan) Apply(ctx context.Context, branch string) (*ApplyResult, error) {
	if branch == "" {
		return nil, errors.New("branch name is empty")
	}
	status, err := git(ctx, p.RepoDir, "status", "--porcelain")
	if err != nil {
		return nil, err
	}
	if status != "" {
		return nil, fmt.Errorf("working tree in %s has uncommitted changes; commit or stash them first", p.RepoDir)
	}
	base, err := git(ctx, p.RepoDir, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil {
		return nil, err
	}
	if _, err := git(ctx, p.RepoDir, "checkout", "-b", branch); err != nil {
		return nil, err
	}

	paths := make([]string, 0, len(p.Changes))
	for _, c := range p.Changes {
		// Check again right before writing: the tree may have changed
		// since the plan was rendered.
		again := FileChange{Path: c.Path}
		if err := readCurrent(p.RepoDir, &again); err != nil {
			return nil, err
		}
		full := filepath.Join(p.RepoDir, filepath.FromSlash(c.Path))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return nil, fmt.Errorf("create directory for %s: %w", c.Path, err)
		}
		perm := os.FileMode(0o644)
		if c.Mode == ModeExec {
			perm = 0o755
		}
		if err := os.WriteFile(full, c.New, perm); err != nil {
			return nil, fmt.Errorf("write %s: %w", c.Path, err)
		}
		if err := os.Chmod(full, perm); err != nil {
			return nil, fmt.Errorf("chmod %s: %w", c.Path, err)
		}
		paths = append(paths, c.Path)
	}

	if _, err := git(ctx, p.RepoDir, append([]string{"add", "--"}, paths...)...); err != nil {
		return nil, err
	}
	args := []string{"commit", "-m", p.Title}
	if p.Body != "" {
		args = append(args, "-m", p.Body)
	}
	if _, err := git(ctx, p.RepoDir, args...); err != nil {
		return nil, err
	}
	sha, err := git(ctx, p.RepoDir, "rev-parse", "HEAD")
	if err != nil {
		return nil, err
	}
	return &ApplyResult{BaseBranch: base, Branch: branch, Commit: sha}, nil
}

// OpenPullRequest pushes the branch with the user's own git credentials
// and opens a pull request against the base branch.
func (p *PullRequestPlan) OpenPullRequest(
	ctx context.Context, c *Client, remote, owner, repo string, res *ApplyResult,
) (string, error) {
	if c == nil || c.Token == "" {
		return "", errors.New("no token: set GITHUB_TOKEN or log in with `gh auth login`")
	}
	if _, err := git(ctx, p.RepoDir, "push", "-u", remote, res.Branch); err != nil {
		return "", err
	}
	payload, err := json.Marshal(map[string]string{
		"title": p.Title,
		"body":  p.Body,
		"head":  res.Branch,
		"base":  res.BaseBranch,
	})
	if err != nil {
		return "", err
	}
	endpoint := joinURL(c.BaseURL, fmt.Sprintf("/repos/%s/%s/pulls", owner, repo))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("open pull request: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("open pull request: %s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	var pr struct {
		HTMLURL string `json:"html_url"`
	}
	if err := json.Unmarshal(data, &pr); err != nil {
		return "", fmt.Errorf("decode pull request response: %w", err)
	}
	return pr.HTMLURL, nil
}

// Checkout switches the checkout in repoDir back to branch, e.g. the base
// branch after Apply.
func Checkout(ctx context.Context, repoDir, branch string) error {
	_, err := git(ctx, repoDir, "checkout", branch)
	return err
}

func git(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(stdout.String()), nil
}
