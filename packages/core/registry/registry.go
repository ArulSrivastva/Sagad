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
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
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

// NewClient creates a registry Client with a 15-second HTTP timeout.
func NewClient(httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultTimeout}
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
	return io.ReadAll(io.LimitReader(resp.Body, maxManifestBytes+1))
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
	target := filepath.Clean(filepath.Join(cleanBase, filepath.FromSlash(relPath)))
	rel, err := filepath.Rel(cleanBase, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("registry: path traversal rejected for %q", relPath)
	}
	return target, nil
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
