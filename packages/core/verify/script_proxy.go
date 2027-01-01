package verify

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/runner"
)

const faultProxyEnv = "SAGAD_FAULT_PROXY_URL"

// newScriptFaultProxy starts the fault proxy used by script mode. Loopback and
// private upstreams are allowed because they are the usual sandbox targets, but
// link-local (cloud metadata) addresses and redirects are not followed.
func newScriptFaultProxy(upstream string) (*faultProxy, error) {
	u, err := url.Parse(upstream)
	// The raw URL is left out of errors because it may carry credentials.
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("verify: --fault-proxy-upstream must be an absolute http(s) URL")
	}
	if u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return nil, errors.New("verify: --fault-proxy-upstream takes scheme, host and port only")
	}
	return newFaultProxy(upstream, func(fp *faultProxy) {
		dialer := &net.Dialer{Timeout: 5 * time.Second, Control: runner.LinkLocalDialControl}
		fp.client = &http.Client{
			Transport: &http.Transport{DialContext: dialer.DialContext},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		fp.gatewayTimeout = true
		// Script calls are told apart by phase, not by request body.
		fp.undoing = new(atomic.Bool)
	})
}
