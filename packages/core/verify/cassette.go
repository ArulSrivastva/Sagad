package verify

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/ArulSrivastva/Sagad/packages/core/redact"
)

const cassetteVersion = 1

// replayUpstream stands in for the target URL during replay. Nothing dials it.
const replayUpstream = "http://replay.invalid"

// sensitiveName matches header, query, form and JSON field names whose values
// never reach a cassette.
var sensitiveName = regexp.MustCompile(`(?i)(authorization|cookie|token|secret|password|passwd|api[-_]?key|credential|private[-_]?key|signature)`)

type tape struct {
	Version int `json:"version"`
	// Seed numbers the run IDs and call keys, so a replay sends the same
	// requests the recording did.
	Seed         int64         `json:"seed"`
	Interactions []interaction `json:"interactions"`
}

type interaction struct {
	Method      string      `json:"method"`
	URL         string      `json:"url"` // path and query; the host is not matched
	RequestBody string      `json:"request_body,omitempty"`
	Status      int         `json:"status"`
	Header      http.Header `json:"response_headers,omitempty"`
	Body        string      `json:"response_body,omitempty"`

	contentType string // of the request, for scrubbing
}

// cassette is an http.RoundTripper between the fault proxy and the target. It
// records what the target answered, or answers from such a recording without
// any network. It sits behind the proxy, so faults are injected the same way
// in both cases.
type cassette struct {
	path   string
	replay bool
	next   http.RoundTripper // recording only
	ids    atomic.Int64

	mu      sync.Mutex
	tape    tape
	served  int
	secrets []string // credentials seen in requests, scrubbed wherever they recur
	err     error    // first mismatch or recording failure
}

func newCassette(record, replay string) (*cassette, error) {
	if record != "" && replay != "" {
		return nil, errors.New("verify: --record and --replay are mutually exclusive")
	}
	if record != "" {
		return &cassette{path: record, tape: tape{Version: cassetteVersion, Seed: time.Now().UnixNano()}}, nil
	}
	raw, err := os.ReadFile(filepath.Clean(replay))
	if err != nil {
		return nil, fmt.Errorf("verify: read cassette: %w", err)
	}
	c := &cassette{path: replay, replay: true}
	if err := json.Unmarshal(raw, &c.tape); err != nil {
		return nil, fmt.Errorf("verify: parse cassette %s: %w", replay, err)
	}
	if c.tape.Version != cassetteVersion || len(c.tape.Interactions) == 0 {
		return nil, fmt.Errorf("verify: %s is not a version %d cassette with interactions", replay, cassetteVersion)
	}
	return c, nil
}

// nextID returns the next number of the sequence the cassette was recorded with.
func (c *cassette) nextID() int64 {
	return c.tape.Seed + c.ids.Add(1)
}

// attach puts the cassette behind a fault proxy.
func (c *cassette) attach(fp *faultProxy) {
	c.next = fp.client.Transport
	if c.next == nil {
		c.next = http.DefaultTransport
	}
	client := *fp.client
	client.Transport = c
	fp.client = &client
}

// RoundTrip implements http.RoundTripper.
func (c *cassette) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		var err error
		if body, err = io.ReadAll(req.Body); err != nil {
			return nil, err
		}
		_ = req.Body.Close()
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	c.harvest(req)
	it := interaction{
		Method:      req.Method,
		URL:         req.URL.EscapedPath() + "?" + req.URL.RawQuery,
		RequestBody: string(body),
		contentType: req.Header.Get("Content-Type"),
	}
	if c.replay {
		return c.play(req, it)
	}

	resp, err := c.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	respBody, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(respBody))

	c.mu.Lock()
	defer c.mu.Unlock()
	// A body that is not text cannot be scrubbed, so it is not written.
	if !utf8.Valid(body) || !utf8.Valid(respBody) {
		c.fail(fmt.Errorf("verify: cannot record %s %s: body is not UTF-8 text", req.Method, redact.Scrub(req.URL.Path)))
		return resp, nil
	}
	it.Status, it.Header, it.Body = resp.StatusCode, resp.Header.Clone(), string(respBody)
	c.tape.Interactions = append(c.tape.Interactions, it)
	return resp, nil
}

// play answers the next recorded interaction. Requests have to arrive in the
// recorded order: answering out of order would hand a state probe the state of
// another moment and could pass an undo that never ran.
func (c *cassette) play(req *http.Request, got interaction) (*http.Response, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.scrub(&got)
	var want interaction
	if c.served < len(c.tape.Interactions) {
		want = c.tape.Interactions[c.served]
	}
	if got.Method != want.Method || got.URL != want.URL || got.RequestBody != want.RequestBody {
		expected := "the end of the cassette"
		if want.Method != "" {
			expected = fmt.Sprintf("%s %s body=%q", want.Method, want.URL, want.RequestBody)
		}
		err := fmt.Errorf("verify: replay mismatch at interaction %d: got %s %s body=%q, want %s",
			c.served+1, got.Method, got.URL, got.RequestBody, expected)
		c.fail(err)
		return nil, err
	}
	c.served++
	header := want.Header.Clone()
	if header == nil {
		header = http.Header{}
	}
	return &http.Response{
		Status:     http.StatusText(want.Status),
		StatusCode: want.Status,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     header,
		Body:       io.NopCloser(strings.NewReader(want.Body)),
		Request:    req,
	}, nil
}

func (c *cassette) fail(err error) {
	if c.err == nil {
		c.err = err
	}
}

// harvest remembers the credentials a request carries.
func (c *cassette) harvest(req *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for name, values := range req.Header {
		if !sensitiveName.MatchString(name) {
			continue
		}
		for _, v := range values {
			// "Bearer x" and "a=x; b=y" also hide x and y on their own.
			c.secrets = append(c.secrets, v)
			for _, part := range strings.FieldsFunc(v, func(r rune) bool { return r == ' ' || r == ';' }) {
				_, value, found := strings.Cut(part, "=")
				if !found || value == "" {
					value = part
				}
				c.secrets = append(c.secrets, value)
			}
		}
	}
	for name, values := range req.URL.Query() {
		if sensitiveName.MatchString(name) {
			c.secrets = append(c.secrets, values...)
		}
	}
}

// scrub removes secrets from one interaction. Replay scrubs the live request
// the same way before comparing it.
func (c *cassette) scrub(it *interaction) {
	path, query, _ := strings.Cut(it.URL, "?")
	it.URL = redact.Scrub(path, c.secrets...)
	if query != "" {
		it.URL += "?" + c.scrubForm(query)
	}
	if strings.HasPrefix(it.contentType, "application/x-www-form-urlencoded") {
		it.RequestBody = c.scrubForm(it.RequestBody)
	} else {
		it.RequestBody = c.scrubText(it.RequestBody)
	}
	it.Body = c.scrubText(it.Body)
	for name, values := range it.Header {
		for i, v := range values {
			if sensitiveName.MatchString(name) {
				values[i] = redact.Marker
			} else {
				values[i] = redact.Scrub(v, c.secrets...)
			}
		}
	}
	it.Header.Del("Content-Length") // scrubbing changes the length
}

// scrubForm scrubs a query string or form body and puts it in canonical order.
func (c *cassette) scrubForm(raw string) string {
	values, err := url.ParseQuery(raw)
	if err != nil {
		return redact.Scrub(raw, c.secrets...)
	}
	for name, list := range values {
		for i, v := range list {
			if sensitiveName.MatchString(name) {
				list[i] = redact.Marker
			} else {
				list[i] = redact.Scrub(v, c.secrets...)
			}
		}
	}
	return values.Encode()
}

// scrubText scrubs a body. JSON fields are also redacted by name; the document
// is left byte for byte as it was when none of them matched.
func (c *cassette) scrubText(s string) string {
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber() // large integers must survive
	var doc any
	if dec.Decode(&doc) == nil && !dec.More() && redactFields(doc) {
		var out bytes.Buffer
		enc := json.NewEncoder(&out)
		enc.SetEscapeHTML(false)
		if enc.Encode(doc) == nil {
			s = strings.TrimSuffix(out.String(), "\n")
		}
	}
	return redact.Scrub(s, c.secrets...)
}

// redactFields replaces, in place, the scalar values of sensitive JSON fields.
func redactFields(v any) (changed bool) {
	switch x := v.(type) {
	case map[string]any:
		for name, val := range x {
			switch val.(type) {
			case string, json.Number:
				if sensitiveName.MatchString(name) && val != redact.Marker {
					x[name], changed = redact.Marker, true
				}
			default:
				changed = redactFields(val) || changed
			}
		}
	case []any:
		for _, item := range x {
			changed = redactFields(item) || changed
		}
	}
	return changed
}

// finish writes the recording, or reports how a replay departed from it.
func (c *cassette) finish() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return c.err
	}
	if c.replay {
		if n := len(c.tape.Interactions) - c.served; n > 0 {
			next := c.tape.Interactions[c.served]
			return fmt.Errorf("verify: replay mismatch: %d recorded interaction(s) were never requested, starting with %s %s", n, next.Method, next.URL)
		}
		return nil
	}
	if len(c.tape.Interactions) == 0 {
		return errors.New("verify: nothing to record: no request went through the fault proxy")
	}
	// Scrubbed only now, so a secret echoed before it was first sent is caught.
	for i := range c.tape.Interactions {
		c.scrub(&c.tape.Interactions[i])
	}
	raw, err := json.MarshalIndent(c.tape, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Clean(c.path), raw, 0o600); err != nil {
		return fmt.Errorf("verify: write cassette: %w", err)
	}
	return nil
}
