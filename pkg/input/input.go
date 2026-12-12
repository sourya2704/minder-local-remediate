// Package input loads the files the local remediator works from: Minder
// rule types and profiles, the entity, and evaluation results.
package input

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"
	"sigs.k8s.io/yaml"

	minderv1 "github.com/mindersec/minder/pkg/api/protobuf/go/minder/v1"
)

// Evaluation statuses, as Minder records them.
const (
	StatusSuccess = "success"
	StatusFailure = "failure"
	StatusError   = "error"
	StatusSkipped = "skipped"
)

// EvalResult is the result of evaluating one rule on one entity.
// Only a "failure" is remediated, as in the Minder server.
type EvalResult struct {
	RuleType string `json:"rule_type,omitempty"`
	RuleName string `json:"rule_name,omitempty"`
	Status   string `json:"status"`
	Output   any    `json:"output,omitempty"`
}

// NeedsRemediation reports whether the result calls for a remediation.
func (r *EvalResult) NeedsRemediation() bool {
	return r == nil || r.Status == "" || r.Status == StatusFailure
}

// LoadRuleType reads a Minder rule type from a YAML or JSON file.
func LoadRuleType(path string) (*minderv1.RuleType, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	rt := &minderv1.RuleType{}
	// ParseResource (encoding/json) is what mindev uses for rule types; it
	// accepts release phases such as "beta" that protojson rejects.
	if err := minderv1.ParseResource(f, rt); err != nil {
		return nil, fmt.Errorf("parse rule type %s: %w", path, err)
	}
	return rt, nil
}

// LoadRuleTypesDir reads every rule type in dir, keyed by name. Files
// that are not rule types are ignored.
func LoadRuleTypesDir(dir string) (map[string]*minderv1.RuleType, error) {
	out := map[string]*minderv1.RuleType{}
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		ext := strings.ToLower(filepath.Ext(path))
		if d.IsDir() || (ext != ".yaml" && ext != ".yml") {
			return nil
		}
		rt, err := LoadRuleType(path)
		if err != nil {
			return nil
		}
		out[rt.GetName()] = rt
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no rule types found in %s", dir)
	}
	return out, nil
}

// LoadProfile reads a Minder profile from a YAML or JSON file.
func LoadProfile(path string) (*minderv1.Profile, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	p := &minderv1.Profile{}
	if err := minderv1.ParseResourceProto(f, p); err != nil {
		return nil, fmt.Errorf("parse profile %s: %w", path, err)
	}
	return p, nil
}

// LoadRepository reads a repository entity, in the same YAML form
// `mindev ruletype test --entity` takes (owner, name, ...).
func LoadRepository(path string) (*minderv1.Repository, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	js, err := yaml.YAMLToJSON(data)
	if err != nil {
		return nil, fmt.Errorf("parse entity %s: %w", path, err)
	}
	repo := &minderv1.Repository{}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(js, repo); err != nil {
		return nil, fmt.Errorf("parse entity %s: %w", path, err)
	}
	if repo.GetOwner() == "" || repo.GetName() == "" {
		return nil, fmt.Errorf("entity %s: owner and name are required", path)
	}
	return repo, nil
}

// LoadEvalResult reads a single evaluation result.
func LoadEvalResult(path string) (*EvalResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	res := &EvalResult{}
	if err := yaml.Unmarshal(data, res); err != nil {
		return nil, fmt.Errorf("parse evaluation result %s: %w", path, err)
	}
	if err := validateStatus(res.Status); err != nil {
		return nil, fmt.Errorf("evaluation result %s: %w", path, err)
	}
	return res, nil
}

// LoadEvalResults reads a list of evaluation results, one per rule.
func LoadEvalResults(path string) ([]*EvalResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var res []*EvalResult
	if err := yaml.Unmarshal(data, &res); err != nil {
		return nil, fmt.Errorf("parse evaluation results %s: %w", path, err)
	}
	for i, r := range res {
		if r.RuleType == "" {
			return nil, fmt.Errorf("evaluation results %s: entry %d has no rule_type", path, i)
		}
		if err := validateStatus(r.Status); err != nil {
			return nil, fmt.Errorf("evaluation results %s: entry %d: %w", path, i, err)
		}
	}
	return res, nil
}

func validateStatus(s string) error {
	switch s {
	case "", StatusSuccess, StatusFailure, StatusError, StatusSkipped:
		return nil
	}
	return fmt.Errorf("unknown status %q (want %s, %s, %s or %s)",
		s, StatusSuccess, StatusFailure, StatusError, StatusSkipped)
}

// FindResult returns the evaluation result for a profile rule.
func FindResult(results []*EvalResult, rule *minderv1.Profile_Rule) *EvalResult {
	for _, r := range results {
		if r.RuleType != rule.GetType() {
			continue
		}
		if r.RuleName == "" || r.RuleName == rule.GetName() {
			return r
		}
	}
	return nil
}

// ErrRuleNotInProfile is returned when a profile has no matching rule.
var ErrRuleNotInProfile = errors.New("rule not found in profile")

// FindRule returns the profile's repository rule of the given type, and
// name if one is given.
func FindRule(p *minderv1.Profile, ruleType, ruleName string) (*minderv1.Profile_Rule, error) {
	var found []*minderv1.Profile_Rule
	for _, r := range p.GetRepository() {
		if r.GetType() == ruleType && (ruleName == "" || r.GetName() == ruleName) {
			found = append(found, r)
		}
	}
	switch len(found) {
	case 0:
		return nil, fmt.Errorf("%w: type %q name %q", ErrRuleNotInProfile, ruleType, ruleName)
	case 1:
		return found[0], nil
	}
	names := make([]string, len(found))
	for i, r := range found {
		names[i] = r.GetName()
	}
	sort.Strings(names)
	return nil, fmt.Errorf("profile has %d rules of type %q (%s); pick one with --rule-name",
		len(found), ruleType, strings.Join(names, ", "))
}

// RuleMaps returns a profile rule's def and params as plain maps, the
// form remediation templates see them in.
func RuleMaps(r *minderv1.Profile_Rule) (def, params map[string]any) {
	def, params = map[string]any{}, map[string]any{}
	if r == nil {
		return def, params
	}
	if r.GetDef() != nil {
		def = r.GetDef().AsMap()
	}
	if r.GetParams() != nil {
		params = r.GetParams().AsMap()
	}
	return def, params
}

// ParseKeyValues turns key=value flags into a map.
func ParseKeyValues(kvs []string) (map[string]any, error) {
	out := map[string]any{}
	for _, kv := range kvs {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("%q is not key=value", kv)
		}
		var val any
		if err := yaml.Unmarshal(bytes.TrimSpace([]byte(v)), &val); err != nil || val == nil {
			val = v
		}
		out[k] = val
	}
	return out, nil
}
