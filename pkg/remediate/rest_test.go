package remediate

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	minderv1 "github.com/mindersec/minder/pkg/api/protobuf/go/minder/v1"
)

func repoParams(out any) *TemplateParams {
	return &TemplateParams{
		Entity:           &minderv1.Repository{Owner: "acme", Name: "widgets"},
		Profile:          map[string]any{},
		Params:           map[string]any{},
		EvalResultOutput: out,
	}
}

func TestRenderRESTDefaultsToPatch(t *testing.T) {
	t.Parallel()
	p, err := RenderREST(&minderv1.RestType{
		Endpoint: "/repos/{{.Entity.Owner}}/{{.Entity.Name}}",
		Body:     proto.String(`{"has_issues": true}`),
	}, repoParams(nil))
	if err != nil {
		t.Fatal(err)
	}
	if p.Method != http.MethodPatch || p.Endpoint != "/repos/acme/widgets" {
		t.Fatalf("got %s %s", p.Method, p.Endpoint)
	}
	if string(p.Body) != `{"has_issues": true}` {
		t.Fatalf("body %q", p.Body)
	}
}

// A method rendered from the evaluation output that comes out empty means
// "nothing to fix", the same rule as the Minder server (mindersec/minder#7440).
func TestRenderRESTEmptyMethodSkips(t *testing.T) {
	t.Parallel()
	cfg := &minderv1.RestType{
		Method:   `{{ with index .EvalResultOutput "method" }}{{ . }}{{ end }}`,
		Endpoint: `/repos/{{.Entity.Owner}}/{{.Entity.Name}}/{{ index .EvalResultOutput "path" }}`,
	}
	if _, err := RenderREST(cfg, repoParams(map[string]any{})); !errors.Is(err, ErrSkipped) {
		t.Fatalf("empty output: got %v, want ErrSkipped", err)
	}
	p, err := RenderREST(cfg, repoParams(map[string]any{"method": "put", "path": "topics"}))
	if err != nil {
		t.Fatal(err)
	}
	if p.Method != http.MethodPut || p.Endpoint != "/repos/acme/widgets/topics" {
		t.Fatalf("got %s %s", p.Method, p.Endpoint)
	}
}

// Catch a broken body in the preview, before it reaches the API. A trailing
// comma like this one made the osps-ac-03 remediations fail on every run
// (mindersec/minder-rules-and-profiles#470).
func TestRenderRESTInvalidBody(t *testing.T) {
	t.Parallel()
	_, err := RenderREST(&minderv1.RestType{
		Endpoint: "/x",
		Body:     proto.String(`{"rules": [{"type": "deletion"},]}`),
	}, repoParams(nil))
	if err == nil || !strings.Contains(err.Error(), "not valid JSON") {
		t.Fatalf("got %v, want invalid JSON error", err)
	}
}

func TestRenderRESTErrors(t *testing.T) {
	t.Parallel()
	if _, err := RenderREST(nil, repoParams(nil)); err == nil {
		t.Error("nil config: want error")
	}
	if _, err := RenderREST(&minderv1.RestType{}, repoParams(nil)); err == nil {
		t.Error("no endpoint: want error")
	}
	if _, err := RenderREST(&minderv1.RestType{Endpoint: "/{{ .Entity.Nope }}"}, repoParams(nil)); err == nil {
		t.Error("bad field: want error")
	}
}

func TestRESTPreviewNeverPrintsToken(t *testing.T) {
	t.Parallel()
	p := &RESTPlan{Method: "PATCH", Endpoint: "/repos/acme/widgets", Body: []byte(`{"a":"it's"}`)}
	var sb strings.Builder
	if err := p.Preview(&sb); err != nil {
		t.Fatal(err)
	}
	out := sb.String()
	for _, want := range []string{"PATCH /repos/acme/widgets", `$GITHUB_TOKEN`, `https://api.github.com/repos/acme/widgets`, `it'\''s`} {
		if !strings.Contains(out, want) {
			t.Errorf("preview missing %q:\n%s", want, out)
		}
	}
}

type recorded struct {
	method, path, auth, body string
}

func recordingServer(t *testing.T, status int) (*httptest.Server, *[]recorded) {
	t.Helper()
	var mu sync.Mutex
	var reqs []recorded
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		reqs = append(reqs, recorded{r.Method, r.URL.Path, r.Header.Get("Authorization"), string(b)})
		mu.Unlock()
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"message":"from test server"}`))
	}))
	t.Cleanup(srv.Close)
	return srv, &reqs
}

func TestRESTExecute(t *testing.T) {
	t.Parallel()
	srv, reqs := recordingServer(t, http.StatusOK)
	p := &RESTPlan{Method: "PATCH", Endpoint: "/repos/acme/widgets", Body: []byte(`{"x":1}`)}
	if err := p.Execute(context.Background(), &Client{BaseURL: srv.URL, Token: "user-token"}); err != nil {
		t.Fatal(err)
	}
	if len(*reqs) != 1 {
		t.Fatalf("got %d requests", len(*reqs))
	}
	got := (*reqs)[0]
	if got.method != "PATCH" || got.path != "/repos/acme/widgets" || got.auth != "Bearer user-token" {
		t.Fatalf("request %+v", got)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(got.body), &body); err != nil || body["x"] != float64(1) {
		t.Fatalf("body %q", got.body)
	}
}

func TestRESTExecuteFailureStatus(t *testing.T) {
	t.Parallel()
	srv, _ := recordingServer(t, http.StatusForbidden)
	p := &RESTPlan{Method: "PUT", Endpoint: "/x"}
	err := p.Execute(context.Background(), &Client{BaseURL: srv.URL, Token: "t"})
	if err == nil || !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "from test server") {
		t.Fatalf("got %v, want a 403 error with the response message", err)
	}
}

func TestRESTExecuteNeedsToken(t *testing.T) {
	t.Parallel()
	srv, reqs := recordingServer(t, http.StatusOK)
	if err := (&RESTPlan{Method: "PUT", Endpoint: "/x"}).Execute(context.Background(), &Client{BaseURL: srv.URL}); err == nil {
		t.Fatal("want an error without a token")
	}
	if len(*reqs) != 0 {
		t.Fatal("no request may be sent without a token")
	}
}

func TestRenderDispatch(t *testing.T) {
	t.Parallel()
	rt := func(rem *minderv1.RuleType_Definition_Remediate) *minderv1.RuleType {
		return &minderv1.RuleType{Def: &minderv1.RuleType_Definition{Remediate: rem}}
	}
	if _, err := Render(rt(nil), repoParams(nil), RenderOptions{}); !errors.Is(err, ErrNoRemediation) {
		t.Errorf("no remediate: got %v", err)
	}
	if _, err := Render(rt(&minderv1.RuleType_Definition_Remediate{Type: "gh_branch_protection"}), repoParams(nil), RenderOptions{}); !errors.Is(err, ErrUnsupported) {
		t.Errorf("unsupported: got %v", err)
	}
	p, err := Render(rt(&minderv1.RuleType_Definition_Remediate{
		Type: TypeREST, Rest: &minderv1.RestType{Endpoint: "/x"},
	}), repoParams(nil), RenderOptions{})
	if err != nil || p.Kind() != TypeREST {
		t.Errorf("rest: got %v, %v", p, err)
	}
}
