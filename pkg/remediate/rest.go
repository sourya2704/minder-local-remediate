package remediate

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	minderv1 "github.com/mindersec/minder/pkg/api/protobuf/go/minder/v1"
)

// RESTPlan is a rendered REST remediation: one HTTP request.
type RESTPlan struct {
	Method   string
	Endpoint string
	Body     []byte
}

var _ Plan = (*RESTPlan)(nil)

// Kind implements Plan.
func (*RESTPlan) Kind() string { return TypeREST }

// RenderREST renders a REST remediation. As in the Minder server, the
// method defaults to PATCH, and a method that renders to an empty string
// means the evaluation found nothing to fix (ErrSkipped).
//
// Unlike the server, the body is checked to be valid JSON at render time,
// so a broken rule type fails in the preview instead of at the API.
func RenderREST(cfg *minderv1.RestType, params *TemplateParams) (*RESTPlan, error) {
	if cfg == nil {
		return nil, errors.New("rest remediation has no rest block")
	}
	if cfg.GetEndpoint() == "" {
		return nil, errors.New("rest remediation has no endpoint")
	}

	method, err := renderString("method", cmp.Or(cfg.GetMethod(), http.MethodPatch), MethodLimit, params)
	if err != nil {
		return nil, err
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		return nil, ErrSkipped
	}

	endpoint, err := renderString("endpoint", cfg.GetEndpoint(), EndpointLimit, params)
	if err != nil {
		return nil, err
	}

	var body []byte
	if cfg.Body != nil {
		b, err := renderString("body", cfg.GetBody(), BodyLimit, params)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(b) != "" {
			if !json.Valid([]byte(b)) {
				return nil, fmt.Errorf("rendered body is not valid JSON:\n%s", b)
			}
			body = []byte(b)
		}
	}

	return &RESTPlan{Method: method, Endpoint: strings.TrimSpace(endpoint), Body: body}, nil
}

// Preview implements Plan. It prints the request and an equivalent curl
// command that the user can run themselves.
func (p *RESTPlan) Preview(w io.Writer) error {
	if _, err := fmt.Fprintf(w, "REST remediation\n  %s %s\n", p.Method, p.Endpoint); err != nil {
		return err
	}
	if len(p.Body) > 0 {
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, p.Body, "  ", "  "); err != nil {
			pretty.Reset()
			pretty.Write(p.Body)
		}
		if _, err := fmt.Fprintf(w, "  body:\n  %s\n", strings.TrimSpace(pretty.String())); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintf(w, "\nequivalent command:\n  %s\n", p.Curl("https://api.github.com"))
	return err
}

// Curl returns a curl command that sends the same request. The token is
// read from $GITHUB_TOKEN when the command runs, so it is never printed.
func (p *RESTPlan) Curl(baseURL string) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "curl -X %s -H \"Authorization: Bearer $GITHUB_TOKEN\" -H \"Accept: application/vnd.github+json\"", p.Method)
	if len(p.Body) > 0 {
		fmt.Fprintf(&sb, " -d '%s'", strings.ReplaceAll(compactJSON(p.Body), "'", `'\''`))
	}
	fmt.Fprintf(&sb, " %s", joinURL(baseURL, p.Endpoint))
	return sb.String()
}

// Client sends remediation requests with the user's own token.
type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

// Execute sends the request. Any non-2xx response is an error.
func (p *RESTPlan) Execute(ctx context.Context, c *Client) error {
	if c == nil || c.Token == "" {
		return errors.New("no token: set GITHUB_TOKEN or log in with `gh auth login`")
	}
	var body io.Reader
	if len(p.Body) > 0 {
		body = bytes.NewReader(p.Body)
	}
	req, err := http.NewRequestWithContext(ctx, p.Method, joinURL(c.BaseURL, p.Endpoint), body)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("send request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("remediation failed: %s %s returned %s: %s",
			p.Method, p.Endpoint, resp.Status, strings.TrimSpace(string(msg)))
	}
	return nil
}

func joinURL(base, endpoint string) string {
	if strings.HasPrefix(endpoint, "http://") || strings.HasPrefix(endpoint, "https://") {
		return endpoint
	}
	return strings.TrimRight(base, "/") + "/" + strings.TrimLeft(endpoint, "/")
}

func compactJSON(b []byte) string {
	var out bytes.Buffer
	if err := json.Compact(&out, b); err != nil {
		return string(b)
	}
	return out.String()
}
