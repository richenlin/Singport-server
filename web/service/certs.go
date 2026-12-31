package service

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// CertFile is one entry of the certificate store exposed to the inbound form.
type CertFile struct {
	Name       string `json:"name"`
	Path       string `json:"path"`
	SelfSigned bool   `json:"selfSigned"`
	NotAfter   string `json:"notAfter,omitempty"`
}

// CertDirs are the directories inside the panel container that hold TLS
// material: /etc/singport-server/certs is the persistent data directory (mounted rw),
// /certs is the read-only alias used by the bundled compose file.
var CertDirs = []string{"/etc/singport-server/certs", "/certs"}

// ListCertFiles lists the certificate and key files available to inbound TLS
// settings. Each certificate carries a self-signed hint so the UI can warn that
// clients will have to skip verification.
func ListCertFiles() (certs []CertFile, keys []CertFile) {
	// /certs is a read-only alias of /etc/singport-server/certs in the bundled compose
	// file, so the same file shows up twice; dedupe by file name and keep the
	// first directory (the persistent /etc/singport-server/certs).
	seen := make(map[string]bool)
	for _, dir := range CertDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			name := entry.Name()
			lower := strings.ToLower(name)
			if seen[name] {
				continue
			}
			path := filepath.Join(dir, name)
			switch {
			case strings.HasSuffix(lower, ".key"):
				seen[name] = true
				keys = append(keys, CertFile{Name: name, Path: path})
			case strings.HasSuffix(lower, ".crt"), strings.HasSuffix(lower, ".cer"),
				strings.HasSuffix(lower, ".pem"):
				seen[name] = true
				if strings.HasSuffix(lower, ".key") || strings.Contains(lower, "privkey") {
					keys = append(keys, CertFile{Name: name, Path: path})
					continue
				}
				cert := CertFile{Name: name, Path: path}
				if data, err := os.ReadFile(path); err == nil {
					if block, _ := pem.Decode(data); block != nil {
						if parsed, err := x509.ParseCertificate(block.Bytes); err == nil {
							cert.SelfSigned = parsed.CheckSignatureFrom(parsed) == nil
							cert.NotAfter = parsed.NotAfter.Format("2006-01-02")
						}
					}
				}
				certs = append(certs, cert)
			}
		}
	}
	sort.Slice(certs, func(i, j int) bool { return certs[i].Name < certs[j].Name })
	sort.Slice(keys, func(i, j int) bool { return keys[i].Name < keys[j].Name })
	return certs, keys
}

// certFileSelfSigned reports whether the PEM certificate at path is self-signed
// (issuer == subject and signed by its own key). It returns false when the file
// cannot be read or parsed, so a missing file never turns into insecure=1.
func certFileSelfSigned(path string) bool {
	if path == "" {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	return cert.CheckSignatureFrom(cert) == nil
}
