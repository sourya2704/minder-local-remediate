package remediate

import (
	"errors"
	"strings"
	"testing"

	"google.golang.org/protobuf/types/known/structpb"
)

func TestTemplateMissingKeyIsError(t *testing.T) {
	t.Parallel()
	_, err := renderString("t", "{{ .Profile.missing }}", 100, &TemplateParams{Profile: map[string]any{}})
	if err == nil {
		t.Fatal("expected an error for a missing key")
	}
}

func TestTemplateHelpers(t *testing.T) {
	t.Parallel()
	st, err := structpb.NewStruct(map[string]any{"k": "from-struct"})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, src, want string
		data            any
	}{
		{"mapGet on map", `{{ mapGet .EvalResultOutput "k" }}`, "v", &TemplateParams{EvalResultOutput: map[string]any{"k": "v"}}},
		{"mapGet on struct", `{{ mapGet .EvalResultOutput "k" }}`, "from-struct", &TemplateParams{EvalResultOutput: st}},
		{"asMap", `{{ (asMap .EvalResultOutput).k }}`, "from-struct", &TemplateParams{EvalResultOutput: st}},
		{"toJson", `{{ toJson .Profile }}`, `{"a":[1,2]}`, &TemplateParams{Profile: map[string]any{"a": []any{1, 2}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := renderString("t", tc.src, 1024, tc.data)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestTemplateMapGetMissingKey(t *testing.T) {
	t.Parallel()
	_, err := renderString("t", `{{ mapGet .EvalResultOutput "nope" }}`, 100,
		&TemplateParams{EvalResultOutput: map[string]any{}})
	if err == nil || !strings.Contains(err.Error(), "key not found") {
		t.Fatalf("got %v, want key not found", err)
	}
}

func TestTemplateLimit(t *testing.T) {
	t.Parallel()
	_, err := renderString("t", strings.Repeat("x", 11), 10, nil)
	if !errors.Is(err, ErrTemplateTooLarge) {
		t.Fatalf("got %v, want ErrTemplateTooLarge", err)
	}
	if _, err := renderString("t", strings.Repeat("x", 10), 10, nil); err != nil {
		t.Fatalf("exactly at the limit should render: %v", err)
	}
}
