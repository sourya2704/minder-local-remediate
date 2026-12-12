// Package cli is the minder-remediate command line.
package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/spf13/cobra"

	minderv1 "github.com/mindersec/minder/pkg/api/protobuf/go/minder/v1"

	"github.com/sourya2704/minder-local-remediate/pkg/input"
	"github.com/sourya2704/minder-local-remediate/pkg/remediate"
)

// TokenFunc returns the user's GitHub token. Tests replace it.
var TokenFunc = defaultToken

func defaultToken(ctx context.Context) (string, error) {
	for _, env := range []string{"MINDER_REMEDIATE_TOKEN", "GITHUB_TOKEN", "GH_TOKEN"} {
		if t := strings.TrimSpace(os.Getenv(env)); t != "" {
			return t, nil
		}
	}
	out, err := exec.CommandContext(ctx, "gh", "auth", "token").Output()
	if err == nil && strings.TrimSpace(string(out)) != "" {
		return strings.TrimSpace(string(out)), nil
	}
	return "", errors.New("no GitHub token: set GITHUB_TOKEN or log in with `gh auth login`")
}

type execFlags struct {
	repoDir string
	apply   bool
	yes     bool
	openPR  bool
	remote  string
	apiURL  string
}

func (f *execFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.repoDir, "repo-dir", ".", "local checkout of the repository (for pull_request remediations)")
	cmd.Flags().BoolVar(&f.apply, "apply", false, "execute the remediation (default is preview only)")
	cmd.Flags().BoolVarP(&f.yes, "yes", "y", false, "do not ask for confirmation before executing")
	cmd.Flags().BoolVar(&f.openPR, "open-pr", false, "for pull_request remediations, push the branch and open the pull request")
	cmd.Flags().StringVar(&f.remote, "remote", "origin", "git remote to push pull request branches to")
	cmd.Flags().StringVar(&f.apiURL, "api-url", "https://api.github.com", "GitHub API base URL")
}

// NewRootCmd builds the minder-remediate command.
func NewRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "minder-remediate",
		Short: "Preview and apply Minder remediations locally, with your own credentials",
		Long: `minder-remediate renders the remediation of a Minder rule type for one
entity and shows exactly what it would change: the HTTP request for a "rest"
remediation, or a diff for a "pull_request" remediation.

Nothing is changed unless you pass --apply. Requests are sent with your own
GitHub token (GITHUB_TOKEN, or "gh auth token"), and pull request branches
are pushed with your own git credentials, so the Minder server never needs
write access to your repositories.`,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(newRuleCmd(), newProfileCmd())
	return root
}

func newRuleCmd() *cobra.Command {
	var (
		ruleTypePath, entityPath, profilePath, ruleName, evalPath, branch string
		defKVs, paramKVs                                                  []string
		ef                                                                execFlags
	)
	cmd := &cobra.Command{
		Use:   "rule",
		Short: "Remediate one rule on one entity",
		Example: `  # Preview what the rule type would change
  minder-remediate rule --rule-type secret_scanning.yaml --entity repo.yaml

  # Fill in the rule's def from a profile, and apply after confirmation
  minder-remediate rule --rule-type dependabot_configured.yaml --entity repo.yaml \
      --profile profile.yaml --repo-dir ~/src/myrepo --apply`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rt, err := input.LoadRuleType(ruleTypePath)
			if err != nil {
				return err
			}
			repo, err := input.LoadRepository(entityPath)
			if err != nil {
				return err
			}
			def, params := map[string]any{}, map[string]any{}
			if profilePath != "" {
				prof, err := input.LoadProfile(profilePath)
				if err != nil {
					return err
				}
				rule, err := input.FindRule(prof, rt.GetName(), ruleName)
				if err != nil {
					return err
				}
				def, params = input.RuleMaps(rule)
				if ruleName == "" {
					ruleName = rule.GetName()
				}
			}
			if err := mergeKVs(def, defKVs); err != nil {
				return fmt.Errorf("--def: %w", err)
			}
			if err := mergeKVs(params, paramKVs); err != nil {
				return fmt.Errorf("--param: %w", err)
			}
			var res *input.EvalResult
			if evalPath != "" {
				if res, err = input.LoadEvalResult(evalPath); err != nil {
					return err
				}
			}
			return runOne(cmd.Context(), cmd.OutOrStdout(), cmd.InOrStdin(), &ef, job{
				ruleType: rt, ruleName: ruleName, repo: repo,
				def: def, params: params, result: res, branch: branch,
			})
		},
	}
	cmd.Flags().StringVar(&ruleTypePath, "rule-type", "", "rule type file (YAML)")
	cmd.Flags().StringVar(&entityPath, "entity", "", "repository entity file (YAML: owner, name, ...)")
	cmd.Flags().StringVar(&profilePath, "profile", "", "profile to take the rule's def and params from")
	cmd.Flags().StringVar(&ruleName, "rule-name", "", "rule name in the profile, when it has several of this type")
	cmd.Flags().StringArrayVar(&defKVs, "def", nil, "rule def value as key=value (repeatable, overrides the profile)")
	cmd.Flags().StringArrayVar(&paramKVs, "param", nil, "rule param as key=value (repeatable, overrides the profile)")
	cmd.Flags().StringVar(&evalPath, "eval-result", "", "evaluation result file (YAML: status, output)")
	cmd.Flags().StringVar(&branch, "branch", "", "branch name for pull_request remediations")
	ef.register(cmd)
	_ = cmd.MarkFlagRequired("rule-type")
	_ = cmd.MarkFlagRequired("entity")
	return cmd
}

func newProfileCmd() *cobra.Command {
	var (
		profilePath, ruleTypesDir, entityPath, resultsPath string
		ef                                                 execFlags
	)
	cmd := &cobra.Command{
		Use:   "profile",
		Short: "Remediate every failing rule of a profile on one entity",
		Long: `Walks the repository rules of a profile and remediates each one whose
evaluation result is "failure". Rules that passed, rules without a
remediation and remediations with nothing to change are reported and skipped.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			prof, err := input.LoadProfile(profilePath)
			if err != nil {
				return err
			}
			rts, err := input.LoadRuleTypesDir(ruleTypesDir)
			if err != nil {
				return err
			}
			repo, err := input.LoadRepository(entityPath)
			if err != nil {
				return err
			}
			results, err := input.LoadEvalResults(resultsPath)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			var failed []string
			for _, rule := range prof.GetRepository() {
				name := ruleLabel(rule)
				rt, ok := rts[rule.GetType()]
				if !ok {
					fmt.Fprintf(out, "== %s: rule type %q not found in %s, skipping\n\n", name, rule.GetType(), ruleTypesDir)
					continue
				}
				res := input.FindResult(results, rule)
				if res == nil {
					fmt.Fprintf(out, "== %s: no evaluation result, skipping\n\n", name)
					continue
				}
				def, params := input.RuleMaps(rule)
				err := runOne(cmd.Context(), out, cmd.InOrStdin(), &ef, job{
					ruleType: rt, ruleName: rule.GetName(), repo: repo,
					def: def, params: params, result: res,
				})
				if err != nil {
					fmt.Fprintf(out, "   error: %v\n\n", err)
					failed = append(failed, name)
				}
			}
			if len(failed) > 0 {
				return fmt.Errorf("%d rule(s) failed: %s", len(failed), strings.Join(failed, ", "))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&profilePath, "profile", "", "profile file (YAML)")
	cmd.Flags().StringVar(&ruleTypesDir, "rule-types-dir", "", "directory of rule type files")
	cmd.Flags().StringVar(&entityPath, "entity", "", "repository entity file (YAML: owner, name, ...)")
	cmd.Flags().StringVar(&resultsPath, "eval-results", "", "evaluation results file (YAML list of rule_type, rule_name, status, output)")
	ef.register(cmd)
	for _, f := range []string{"profile", "rule-types-dir", "entity", "eval-results"} {
		_ = cmd.MarkFlagRequired(f)
	}
	return cmd
}

type job struct {
	ruleType *minderv1.RuleType
	ruleName string
	repo     *minderv1.Repository
	def      map[string]any
	params   map[string]any
	result   *input.EvalResult
	branch   string
}

func ruleLabel(r *minderv1.Profile_Rule) string {
	if r.GetName() != "" && r.GetName() != r.GetType() {
		return fmt.Sprintf("%s (%s)", r.GetName(), r.GetType())
	}
	return r.GetType()
}

func runOne(ctx context.Context, out io.Writer, in io.Reader, ef *execFlags, j job) error {
	label := j.ruleType.GetName()
	if j.ruleName != "" && j.ruleName != label {
		label = fmt.Sprintf("%s (%s)", j.ruleName, label)
	}
	fmt.Fprintf(out, "== %s on %s/%s\n", label, j.repo.GetOwner(), j.repo.GetName())

	if !j.result.NeedsRemediation() {
		fmt.Fprintf(out, "   evaluation status is %q: nothing to remediate\n\n", j.result.Status)
		return nil
	}
	params := &remediate.TemplateParams{Entity: j.repo, Profile: j.def, Params: j.params}
	if j.result != nil {
		params.EvalResultOutput = j.result.Output
	}

	plan, err := remediate.Render(j.ruleType, params, remediate.RenderOptions{RepoDir: ef.repoDir})
	switch {
	case errors.Is(err, remediate.ErrSkipped):
		fmt.Fprintf(out, "   %v\n\n", err)
		return nil
	case errors.Is(err, remediate.ErrNoRemediation), errors.Is(err, remediate.ErrUnsupported):
		fmt.Fprintf(out, "   %v, skipping\n\n", err)
		return nil
	case err != nil:
		return err
	}
	if err := plan.Preview(out); err != nil {
		return err
	}
	fmt.Fprintln(out)

	if !ef.apply {
		fmt.Fprintln(out, "Preview only: nothing was changed. Re-run with --apply to execute.")
		fmt.Fprintln(out)
		return nil
	}
	if !ef.yes && !confirm(out, in, "Apply this remediation?") {
		fmt.Fprintln(out, "Not applied.")
		fmt.Fprintln(out)
		return nil
	}

	switch p := plan.(type) {
	case *remediate.RESTPlan:
		token, err := TokenFunc(ctx)
		if err != nil {
			return err
		}
		if err := p.Execute(ctx, &remediate.Client{BaseURL: ef.apiURL, Token: token}); err != nil {
			return err
		}
		fmt.Fprintf(out, "Applied: %s %s\n\n", p.Method, p.Endpoint)
	case *remediate.PullRequestPlan:
		branch := j.branch
		if branch == "" {
			branch = "minder-remediate/" + sanitizeBranch(firstNonEmpty(j.ruleName, j.ruleType.GetName()))
		}
		res, err := p.Apply(ctx, branch)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "Committed %s on branch %s\n", shortSHA(res.Commit), res.Branch)
		if ef.openPR {
			token, err := TokenFunc(ctx)
			if err != nil {
				return err
			}
			url, err := p.OpenPullRequest(ctx, &remediate.Client{BaseURL: ef.apiURL, Token: token},
				ef.remote, j.repo.GetOwner(), j.repo.GetName(), res)
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "Opened pull request: %s\n", url)
		}
		if err := remediate.Checkout(ctx, ef.repoDir, res.BaseBranch); err != nil {
			return err
		}
		fmt.Fprintln(out)
	}
	return nil
}

func confirm(out io.Writer, in io.Reader, q string) bool {
	fmt.Fprintf(out, "%s [y/N] ", q)
	line, _ := bufio.NewReader(in).ReadString('\n')
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "y" || ans == "yes"
}

func mergeKVs(dst map[string]any, kvs []string) error {
	m, err := input.ParseKeyValues(kvs)
	if err != nil {
		return err
	}
	for k, v := range m {
		dst[k] = v
	}
	return nil
}

func sanitizeBranch(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	return strings.Trim(b.String(), "-.")
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

func shortSHA(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
