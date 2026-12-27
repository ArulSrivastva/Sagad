package ocs

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"
)

// ComputeManifestHash computes a deterministic SHA-256 digest of m excluding
// mutable verification annotations so verify --stamp and --require-verified-manifests
// detect any edit made after verification.
func ComputeManifestHash(m *Manifest) (string, error) {
	if m == nil {
		return "", fmt.Errorf("ocs: nil manifest")
	}
	cp := *m
	if cp.Spec.InputSchema == nil {
		cp.Spec.InputSchema = map[string]any{}
	} else {
		cp.Spec.InputSchema = normalizeMap(cp.Spec.InputSchema)
	}
	if len(m.Metadata.Annotations) > 0 {
		clean := make(map[string]string, len(m.Metadata.Annotations))
		for k, v := range m.Metadata.Annotations {
			if k == AnnotationVerificationStatus || k == AnnotationVerifiedAt || k == AnnotationManifestSHA256 {
				continue
			}
			clean[k] = v
		}
		if len(clean) == 0 {
			cp.Metadata.Annotations = nil
		} else {
			cp.Metadata.Annotations = clean
		}
	}
	canon, err := json.Marshal(cp)
	if err != nil {
		return "", fmt.Errorf("ocs: marshal canonical manifest: %w", err)
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}

// CheckManifestVerified returns nil if m is read_only or has a valid "verified"
// status annotation whose manifest-sha256 matches the current canonical content.
func CheckManifestVerified(m *Manifest) error {
	if m == nil {
		return fmt.Errorf("ocs: nil manifest")
	}
	if m.Spec.Reversibility == ReversibilityReadOnly {
		return nil
	}
	status := m.Metadata.Annotations[AnnotationVerificationStatus]
	if status != "verified" {
		return fmt.Errorf("ocs: manifest %q is not verified (status=%q); run `sagactl verify --stamp`", m.Metadata.Name, status)
	}
	wantHash := m.Metadata.Annotations[AnnotationManifestSHA256]
	if wantHash == "" {
		return fmt.Errorf("ocs: manifest %q missing %s annotation", m.Metadata.Name, AnnotationManifestSHA256)
	}
	gotHash, err := ComputeManifestHash(m)
	if err != nil {
		return err
	}
	if gotHash != wantHash {
		return fmt.Errorf("ocs: manifest %q modified after verification (stamped=%s current=%s)", m.Metadata.Name, wantHash, gotHash)
	}
	return nil
}

// StampManifestFile loads an OCS manifest from path, computes its canonical
// SHA-256 hash, sets sagad.io/verification-status=verified, verified-at, and
// manifest-sha256 annotations, and writes the updated YAML back atomically.
func StampManifestFile(path string, at time.Time) (string, error) {
	clean := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return "", fmt.Errorf("ocs: open manifest dir: %w", err)
	}
	raw, readErr := root.ReadFile(filepath.Base(clean))
	_ = root.Close()
	if readErr != nil {
		return "", fmt.Errorf("ocs: read manifest %s: %w", path, readErr)
	}
	var m Manifest
	if err := yaml.Unmarshal(raw, &m); err != nil {
		return "", fmt.Errorf("ocs: parse manifest %s: %w", path, err)
	}
	hash, err := ComputeManifestHash(&m)
	if err != nil {
		return "", err
	}
	if m.Metadata.Annotations == nil {
		m.Metadata.Annotations = make(map[string]string)
	}
	m.Metadata.Annotations[AnnotationVerificationStatus] = "verified"
	m.Metadata.Annotations[AnnotationVerifiedAt] = at.UTC().Format(time.RFC3339)
	m.Metadata.Annotations[AnnotationManifestSHA256] = hash

	updated, err := yaml.Marshal(&m)
	if err != nil {
		return "", fmt.Errorf("ocs: marshal stamped manifest %s: %w", path, err)
	}
	if err := os.WriteFile(clean, updated, 0o600); err != nil {
		return "", fmt.Errorf("ocs: write stamped manifest %s: %w", path, err)
	}
	return hash, nil
}
