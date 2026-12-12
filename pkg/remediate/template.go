// Package remediate renders Minder remediations into plans and executes
// those plans outside the Minder server, with the user's own credentials.
//
// Rendering and execution are separate steps: Render turns a rule type's
// remediate block, an entity and an evaluation result into a Plan, which
// can be previewed without side effects. Only executing a plan talks to
// an API or changes a git checkout.
package remediate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"text/template"
)

// Size limits for rendered templates. They match the limits the Minder
// server applies to the same fields.
const (
	MethodLimit   = 10
	EndpointLimit = 1024
	BodyLimit     = 5 * 1024
	PathLimit     = 200
	ContentLimit  = 5 * 1024
	TitleLimit    = 256
	PRBodyLimit   = 5 * 1024
)

// ErrTemplateTooLarge is returned when a template renders past its limit.
var ErrTemplateTooLarge = errors.New("rendered template exceeds its size limit")

// TemplateParams is the data every remediation template is rendered with.
// The field names are the ones rule types use: .Entity, .Profile,
// .Params and .EvalResultOutput.
type TemplateParams struct {
	// Entity is the entity being remediated, e.g. a *minderv1.Repository.
	Entity any
	// Profile is the rule's definition (the "def" block in a profile).
	Profile map[string]any
	// Params are the rule instance parameters.
	Params map[string]any
	// EvalResultOutput is the output of the rule evaluation.
	EvalResultOutput any
}

// Template is a text/template configured the way Minder configures its
// remediation templates: missing keys are errors, the asMap, mapGet and
// toJson helpers are available, and output is capped at a size limit.
type Template struct {
	t     *template.Template
	limit int
}

// NewTemplate parses src as a remediation template.
func NewTemplate(name, src string, limit int) (*Template, error) {
	t, err := template.New(name).
		Option("missingkey=error").
		Funcs(template.FuncMap{
			"asMap":  asMap,
			"mapGet": mapGet,
			"toJson": toJSON,
		}).
		Parse(src)
	if err != nil {
		return nil, fmt.Errorf("parse %s template: %w", name, err)
	}
	return &Template{t: t, limit: limit}, nil
}

// Render executes the template with data.
func (t *Template) Render(data any) (string, error) {
	w := &limitWriter{limit: t.limit}
	if err := t.t.Execute(w, data); err != nil {
		if errors.Is(err, ErrTemplateTooLarge) {
			return "", fmt.Errorf("%s: %w (limit %d bytes)", t.t.Name(), ErrTemplateTooLarge, t.limit)
		}
		return "", fmt.Errorf("render %s template: %w", t.t.Name(), err)
	}
	return w.buf.String(), nil
}

// renderString parses and renders src in one step.
func renderString(name, src string, limit int, data any) (string, error) {
	t, err := NewTemplate(name, src, limit)
	if err != nil {
		return "", err
	}
	return t.Render(data)
}

type limitWriter struct {
	buf   bytes.Buffer
	limit int
}

func (w *limitWriter) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > w.limit {
		return 0, ErrTemplateTooLarge
	}
	return w.buf.Write(p)
}

type asMapper interface {
	AsMap() map[string]any
}

func asMap(s any) (reflect.Value, error) {
	m, ok := s.(asMapper)
	if !ok {
		return reflect.Value{}, fmt.Errorf("asMap: invalid type %T", s)
	}
	return reflect.ValueOf(m.AsMap()), nil
}

func mapGet(m any, key string) (reflect.Value, error) {
	var mm map[string]any
	switch v := m.(type) {
	case nil:
		return reflect.Value{}, errors.New("mapGet: map is nil")
	case map[string]any:
		mm = v
	case asMapper:
		mm = v.AsMap()
	default:
		return reflect.Value{}, fmt.Errorf("mapGet: invalid type %T", m)
	}
	v, ok := mm[key]
	if !ok {
		return reflect.Value{}, fmt.Errorf("mapGet: key not found: %s", key)
	}
	return reflect.ValueOf(v), nil
}

func toJSON(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("toJson: %w", err)
	}
	return string(b), nil
}
