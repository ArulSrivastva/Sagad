// Package registry downloads, verifies (SHA-256 + OCS v0.1 validation), and installs
// compensator packs from local directories or HTTPS registries.
package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/ocs"
)

const (
	maxManifestBytes = 1 << 20 // 1 MiB cap per manifest or index file.
	defaultTimeout   = 15 * time.Second
)

var safeTokenRe = regexp.MustCompile(`^[a-z0-9_.-]+$`)

// ManifestEntry describes a single verifiable manifest inside a registry pack.
type ManifestEntry struct {
	Name   string `json:"name"`
	Path   string `json:"path,omitempty"`
	URL    string `json:"url,omitempty"`
	SHA256 string `json:"sha256"`
}

// Index is the top-level registry.json structure mapping pack names to manifests.
type Index struct {
	Version string                     `json:"version"`
	Packs   map[string][]ManifestEntry `json:"packs"`
}

// InstalledManifest summarizes one manifest written after SHA-256 and OCS verification.
type InstalledManifest struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Client fetches and verifies OCS v0.1 packs from local directories or HTTPS URLs.
type Client struct {
	httpClient *http.Client
}

var registryBlockedCIDRs = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("0.0.0.0/32"),
	netip.MustParsePrefix("::/128"),
}

func registrySSRFControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("registry: invalid destination address %q", address)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("registry: unparseable IP %q", host)
	}
	addr = addr.Unmap()
	for _, p := range registryBlockedCIDRs {
		if p.Contains(addr) {
			return fmt.Errorf("registry: destination %s blocked by SSRF guard", addr)
		}
	}
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return fmt.Errorf("registry: destination %s is non-routable", addr)
	}
	return nil
}

// NewClient creates a registry Client with a 15-second HTTP timeout, SSRF dialer
// guard, and HTTPS-only redirect validation.
func NewClient(httpClient *http.Client) *Client {
	if httpClient == nil {
		dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second, Control: registrySSRFControl}
		httpClient = &http.Client{
			Timeout:   defaultTimeout,
			Transport: &http.Transport{DialContext: dialer.DialContext},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return errors.New("registry: too many redirects")
				}
				if req.URL.Scheme != "https" {
					return fmt.Errorf("registry: redirect to non-https scheme %q rejected", req.URL.Scheme)
				}
				return nil
			},
		}
	}
	return &Client{httpClient: httpClient}
}

// InstallPack resolves packName from source (local directory or https:// base URL),
// verifies SHA-256 checksums and OCS v0.1 validity for every manifest in memory,
// and atomically writes all files into destDir only if every check passes.
func (c *Client) InstallPack(ctx context.Context, source, packName, destDir string) ([]InstalledManifest, error) {
	if !isSafeName(packName) {
		return nil, fmt.Errorf("registry: invalid pack name %q", packName)
	}
	isRemote, err := classifySource(source)
	if err != nil {
		return nil, err
	}

	idxBytes, err := c.fetchIndex(ctx, source, isRemote)
	if err != nil {
		return nil, err
	}
	var idx Index
	if err := json.Unmarshal(idxBytes, &idx); err != nil {
		return nil, fmt.Errorf("registry: parse registry.json: %w", err)
	}
	entries, ok := idx.Packs[packName]
	if !ok || len(entries) == 0 {
		return nil, fmt.Errorf("registry: pack %q not found", packName)
	}

	cleanDest, err := filepath.Abs(filepath.Clean(destDir))
	if err != nil {
		return nil, fmt.Errorf("registry: resolve dest dir: %w", err)
	}

	type pendingFile struct {
		name   string
		target string
		sha256 string
		data   []byte
	}
	pending := make([]pendingFile, 0, len(entries))

	for _, entry := range entries {
		if !isSafeName(entry.Name) {
			return nil, fmt.Errorf("registry: invalid manifest filename %q", entry.Name)
		}
		target, err := safeJoin(cleanDest, entry.Name)
		if err != nil {
			return nil, err
		}

		var data []byte
		if entry.URL != "" {
			if !strings.HasPrefix(entry.URL, "https://") {
				return nil, fmt.Errorf("registry: remote manifest URL must use https://, got %q", entry.URL)
			}
			data, err = c.httpGetLimited(ctx, entry.URL)
		} else {
			if isRemote {
				rel := strings.TrimPrefix(entry.Path, "/")
				if rel == "" || strings.Contains(rel, "..") {
					return nil, fmt.Errorf("registry: invalid remote manifest path %q", entry.Path)
				}
				data, err = c.httpGetLimited(ctx, strings.TrimRight(source, "/")+"/"+rel)
			} else {
				localPath, joinErr := safeJoinLocal(source, entry.Path)
				if joinErr != nil {
					return nil, joinErr
				}
				data, err = readFileLimited(localPath)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("registry: fetch %s: %w", entry.Name, err)
		}

		sum := sha256.Sum256(data)
		gotHex := hex.EncodeToString(sum[:])
		if !strings.EqualFold(gotHex, strings.TrimSpace(entry.SHA256)) {
			return nil, fmt.Errorf("registry: sha256 mismatch for %s: expected %s, got %s", entry.Name, entry.SHA256, gotHex)
		}

		if _, errs := ocs.ValidateBytes(entry.Name, data); len(errs) > 0 {
			return nil, fmt.Errorf("registry: manifest %s failed OCS validation: %s", entry.Name, errs[0].Error())
		}

		pending = append(pending, pendingFile{
			name:   entry.Name,
			target: target,
			sha256: gotHex,
			data:   data,
		})
	}

	// All manifests passed SHA-256 + OCS validation; write them to destDir.
	if err := os.MkdirAll(cleanDest, 0o750); err != nil {
		return nil, fmt.Errorf("registry: mkdir %s: %w", cleanDest, err)
	}
	installed := make([]InstalledManifest, 0, len(pending))
	for _, pf := range pending {
		if err := os.WriteFile(pf.target, pf.data, 0o600); err != nil {
			return nil, fmt.Errorf("registry: write %s: %w", pf.target, err)
		}
		installed = append(installed, InstalledManifest{
			Name:   pf.name,
			Path:   pf.target,
			SHA256: pf.sha256,
		})
	}
	return installed, nil
}

func (c *Client) fetchIndex(ctx context.Context, source string, isRemote bool) ([]byte, error) {
	if isRemote {
		return c.httpGetLimited(ctx, strings.TrimRight(source, "/")+"/registry.json")
	}
	idxPath, err := safeJoin(source, "registry.json")
	if err != nil {
		return nil, err
	}
	return readFileLimited(idxPath)
}

func (c *Client) httpGetLimited(ctx context.Context, rawURL string) ([]byte, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return nil, fmt.Errorf("registry: only https:// URLs are allowed, got %q", rawURL)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxManifestBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxManifestBytes {
		return nil, fmt.Errorf("registry: response from %s exceeds %d byte limit", rawURL, maxManifestBytes)
	}
	return data, nil
}

func classifySource(source string) (bool, error) {
	if source == "" {
		return false, errors.New("registry: source must not be empty")
	}
	if strings.HasPrefix(source, "http://") {
		return false, fmt.Errorf("registry: insecure http:// registry rejected; use https:// or local directory")
	}
	if strings.HasPrefix(source, "https://") {
		return true, nil
	}
	if strings.Contains(source, "://") {
		return false, fmt.Errorf("registry: unsupported scheme in source %q", source)
	}
	return false, nil
}

func isSafeName(name string) bool {
	if name == "" || strings.Contains(name, "..") || strings.ContainsAny(name, `/\`) {
		return false
	}
	return safeTokenRe.MatchString(name)
}

func safeJoin(baseDir, name string) (string, error) {
	cleanBase, err := filepath.Abs(filepath.Clean(baseDir))
	if err != nil {
		return "", err
	}
	target := filepath.Clean(filepath.Join(cleanBase, name))
	rel, err := filepath.Rel(cleanBase, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("registry: path traversal rejected for %q", name)
	}
	return target, nil
}

func safeJoinLocal(baseDir, relPath string) (string, error) {
	if relPath == "" || filepath.IsAbs(relPath) || strings.Contains(relPath, "..") {
		return "", fmt.Errorf("registry: invalid local manifest path %q", relPath)
	}
	cleanBase, err := filepath.Abs(filepath.Clean(baseDir))
	if err != nil {
		return "", err
	}
	resolvedBase, err := filepath.EvalSymlinks(cleanBase)
	if err != nil {
		resolvedBase = cleanBase
	}
	target := filepath.Clean(filepath.Join(resolvedBase, filepath.FromSlash(relPath)))
	resolvedTarget, err := filepath.EvalSymlinks(target)
	if err != nil {
		return "", fmt.Errorf("registry: resolve local manifest path %q: %w", relPath, err)
	}
	rel, err := filepath.Rel(resolvedBase, resolvedTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("registry: path traversal rejected for %q", relPath)
	}
	return resolvedTarget, nil
}

func readFileLimited(path string) ([]byte, error) {
	clean := filepath.Clean(path)
	rootDir := filepath.Dir(clean)
	base := filepath.Base(clean)
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(base)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxManifestBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxManifestBytes {
		return nil, fmt.Errorf("file %s exceeds %d byte limit", base, maxManifestBytes)
	}
	return data, nil
}
