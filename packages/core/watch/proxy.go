package watch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
	"github.com/ArulSrivastva/Sagad/packages/core/redact"
)

const maxPeekBytes = 64 * 1024

type queueItem struct {
	ev   *Event
	sync chan struct{}
}

// Proxy transparently forwards HTTP and MCP requests to an upstream URL without
// blocking, modifying, or denying traffic while recording sanitized coverage telemetry.
type Proxy struct {
	store     *Store
	upstream  *url.URL
	manifests map[string]*ocs.Manifest
	rp        *httputil.ReverseProxy
	ch        chan queueItem
	closeOnce sync.Once
	closed    chan struct{}
	wg        sync.WaitGroup
}

// NewProxy constructs a transparent non-blocking shadow-mode Proxy.
func NewProxy(upstreamRaw string, store *Store, manifests map[string]*ocs.Manifest) (*Proxy, error) {
	u, err := url.Parse(strings.TrimSpace(upstreamRaw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, errors.New("watch: valid --watch-upstream URL (http:// or https://) is required")
	}
	if store == nil {
		return nil, errors.New("watch: store is required")
	}
	p := &Proxy{
		store:     store,
		upstream:  u,
		manifests: manifests,
		rp: &httputil.ReverseProxy{
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.SetURL(u)
			},
		},
		ch:        make(chan queueItem, 1024),
		closed:    make(chan struct{}),
	}
	p.wg.Add(1)
	go p.worker()
	return p, nil
}

func (p *Proxy) worker() {
	defer p.wg.Done()
	for item := range p.ch {
		if item.ev != nil {
			_ = p.store.Record(context.Background(), *item.ev)
		}
		if item.sync != nil {
			close(item.sync)
		}
	}
}

// Flush waits until all previously enqueued watch events have been persisted to SQLite.
func (p *Proxy) Flush(ctx context.Context) error {
	ch := make(chan struct{})
	select {
	case <-p.closed:
		return nil
	case p.ch <- queueItem{sync: ch}:
	}
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close flushes queued telemetry and shuts down the background SQLite writer cleanly.
func (p *Proxy) Close(ctx context.Context) error {
	_ = p.Flush(ctx)
	p.closeOnce.Do(func() {
		close(p.closed)
		close(p.ch)
	})
	done := make(chan struct{})
	go func() {
		p.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Flush() {
	if fl, ok := sr.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func (sr *statusRecorder) Unwrap() http.ResponseWriter {
	return sr.ResponseWriter
}

// ServeHTTP forwards every request transparently while asynchronously recording
// sanitized READ/WRITE classification and OCS undo-verification status.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var peek []byte
	if r.Body != nil && r.Body != http.NoBody {
		peek, _ = io.ReadAll(io.LimitReader(r.Body, maxPeekBytes))
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(peek), r.Body))
	}

	toolName, class := classifyRequest(r, peek, p.manifests)
	cov := p.resolveCoverage(r.Method, r.URL.Path, toolName, class)

	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	p.rp.ServeHTTP(rec, r)

	ev := Event{
		ObservedAt:     time.Now().UTC(),
		Method:         r.Method,
		ToolName:       redact.Scrub(toolName),
		TargetPath:     redact.Scrub(r.URL.Path),
		Classification: class,
		UndoCoverage:   cov,
		StatusCode:     rec.status,
		RedactedDetail: redact.Scrub(r.URL.RawQuery),
	}
	select {
	case <-p.closed:
	case p.ch <- queueItem{ev: &ev}:
	default:
		// Never block live agent traffic if background telemetry buffer is full.
	}
}

func classifyRequest(r *http.Request, body []byte, manifests map[string]*ocs.Manifest) (toolName string, class CallClass) {
	// Detect MCP JSON-RPC payloads or headers.
	mcpHeaderMethod := strings.TrimSpace(r.Header.Get("Mcp-Method"))
	mcpHeaderName := strings.TrimSpace(r.Header.Get("Mcp-Name"))

	var rpc struct {
		Method string `json:"method"`
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	if len(bytes.TrimSpace(body)) > 0 && json.Unmarshal(body, &rpc) == nil && rpc.Method != "" {
		method := rpc.Method
		if method == "tools/call" {
			tool := strings.TrimSpace(rpc.Params.Name)
			if tool == "" {
				tool = mcpHeaderName
			}
			return tool, classifyMCPTool(tool, manifests)
		}
		if isMCPReadOnlyMethod(method) {
			return method, ClassRead
		}
		return method, ClassWrite
	}

	if mcpHeaderMethod == "tools/call" && mcpHeaderName != "" {
		return mcpHeaderName, classifyMCPTool(mcpHeaderName, manifests)
	}

	switch strings.ToUpper(r.Method) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return "", ClassRead
	default:
		return "", ClassWrite
	}
}

func classifyMCPTool(toolName string, manifests map[string]*ocs.Manifest) CallClass {
	if m, ok := manifests[toolName]; ok && m != nil {
		if m.Spec.Reversibility == ocs.ReversibilityReadOnly {
			return ClassRead
		}
		return ClassWrite
	}
	lower := strings.ToLower(toolName)
	for _, prefix := range []string{"get_", "list_", "read_", "fetch_", "search_", "describe_", "probe_", "check_", "lookup_"} {
		if strings.HasPrefix(lower, prefix) {
			return ClassRead
		}
	}
	return ClassWrite
}

func isMCPReadOnlyMethod(method string) bool {
	switch method {
	case "initialize", "notifications/initialized", "ping", "tools/list", "server/discover", "resources/list", "resources/read", "prompts/list":
		return true
	default:
		return false
	}
}

func (p *Proxy) resolveCoverage(httpMethod, reqPath, toolName string, class CallClass) UndoCoverage {
	if class == ClassRead {
		return CoverageNoUndo
	}
	var matched *ocs.Manifest
	if toolName != "" {
		matched = p.manifests[toolName]
	}
	if matched == nil {
		matched = matchManifestByHTTP(httpMethod, reqPath, p.manifests)
	}
	if matched == nil || matched.Spec.Compensate == nil {
		return CoverageNoUndo
	}
	if ocs.CheckManifestVerified(matched) == nil {
		return CoverageVerifiedUndo
	}
	return CoverageUnverifiedUndo
}

func matchManifestByHTTP(httpMethod, reqPath string, manifests map[string]*ocs.Manifest) *ocs.Manifest {
	for _, m := range manifests {
		if m == nil || m.Spec.Forward == nil {
			continue
		}
		if !strings.EqualFold(m.Spec.Forward.Method, httpMethod) {
			continue
		}
		u, err := url.Parse(m.Spec.Forward.URL)
		if err != nil {
			continue
		}
		if matchTemplatedPath(u.Path, reqPath) {
			return m
		}
	}
	return nil
}

func matchTemplatedPath(patternPath, actualPath string) bool {
	pSegs := strings.Split(strings.Trim(patternPath, "/"), "/")
	aSegs := strings.Split(strings.Trim(actualPath, "/"), "/")
	if len(pSegs) != len(aSegs) {
		return false
	}
	for i := range pSegs {
		if strings.Contains(pSegs[i], "{{") && strings.Contains(pSegs[i], "}}") {
			continue
		}
		if pSegs[i] != aSegs[i] {
			return false
		}
	}
	return true
}
