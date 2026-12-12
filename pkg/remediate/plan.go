package remediate

import (
	"errors"
	"fmt"
	"io"

	minderv1 "github.com/mindersec/minder/pkg/api/protobuf/go/minder/v1"
)

// Remediation types this prototype can render.
const (
	TypeREST        = "rest"
	TypePullRequest = "pull_request"
)

var (
	// ErrSkipped means the rendered remediation has nothing to do, for
	// example because the files already have the wanted content.
	ErrSkipped = errors.New("remediation skipped: nothing to change")
	// ErrUnsupported means the rule type uses a remediation this
	// prototype does not handle yet.
	ErrUnsupported = errors.New("remediation type not supported locally yet")
	// ErrNoRemediation means the rule type has no remediate block.
	ErrNoRemediation = errors.New("rule type has no remediation")
)

// Plan is a rendered remediation. Previewing it has no side effects.
type Plan interface {
	// Kind is the remediation type, e.g. "rest" or "pull_request".
	Kind() string
	// Preview writes a human-readable description of what executing
	// the plan would change.
	Preview(w io.Writer) error
}

// RenderOptions carries what rendering needs beyond the template data.
type RenderOptions struct {
	// RepoDir is a local checkout of the repository, needed to render
	// pull_request remediations (to compare against the current files).
	RepoDir string
}

// Render turns a rule type's remediation into a Plan.
func Render(rt *minderv1.RuleType, params *TemplateParams, opts RenderOptions) (Plan, error) {
	rem := rt.GetDef().GetRemediate()
	if rem == nil || rem.GetType() == "" {
		return nil, ErrNoRemediation
	}
	switch rem.GetType() {
	case TypeREST:
		return RenderREST(rem.GetRest(), params)
	case TypePullRequest:
		return RenderPullRequest(rem.GetPullRequest(), params, opts.RepoDir)
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupported, rem.GetType())
	}
}
