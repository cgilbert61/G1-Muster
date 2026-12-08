package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/cgilbert61/G1-Muster/internal/model"
	"gopkg.in/yaml.v3"
)

// DialFunc allows callers (and Acceptance #10 network monitor) to observe or intercept every outbound connection.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// LoadScope reads and validates an explicit ScopeDeclaration from YAML or JSON.
func LoadScope(path string) (model.ScopeDeclaration, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return model.ScopeDeclaration{}, fmt.Errorf("read scope %s: %w", path, err)
	}
	var s model.ScopeDeclaration
	trimmed := strings.TrimSpace(string(data))
	if strings.HasPrefix(trimmed, "{") {
		if err := json.Unmarshal(data, &s); err != nil {
			return model.ScopeDeclaration{}, fmt.Errorf("parse JSON scope %s: %w", path, err)
		}
	} else {
		if err := yaml.Unmarshal(data, &s); err != nil {
			return model.ScopeDeclaration{}, fmt.Errorf("parse YAML scope %s: %w", path, err)
		}
	}
	if err := ValidateScope(s); err != nil {
		return model.ScopeDeclaration{}, err
	}
	return s, nil
}

// ValidateScope enforces the own-estate-only fence: every scan must have an explicit declaration
// with at least one host, network endpoint/CIDR, or cloud account, and no wildcard targets.
func ValidateScope(s model.ScopeDeclaration) error {
	if strings.TrimSpace(s.EstateName) == "" {
		return errors.New("scope declaration requires non-empty estate_name")
	}
	if len(s.Hosts) == 0 && len(s.Networks) == 0 && len(s.Clouds) == 0 && len(s.Containers) == 0 {
		return errors.New("scope declaration is empty: declare at least one host, network, cloud account, or Docker container (no undeclared discovery exists)")
	}
	for _, h := range s.Hosts {
		if strings.TrimSpace(h.ID) == "" {
			return errors.New("host scope entry missing id")
		}
		if h.Address == "" && h.LocalRoot == "" && h.ScanMode != "targeted" && !h.IncludeCertStore {
			return fmt.Errorf("host %q must specify address (SSH), local_root (on-host), scan_mode=targeted, or include_cert_store=true", h.ID)
		}
		if h.ScanMode != "" && h.ScanMode != "targeted" && h.ScanMode != "full" {
			return fmt.Errorf("host %q has unsupported scan_mode %q (use targeted or full)", h.ID, h.ScanMode)
		}
		if strings.Contains(h.Address, "*") {
			return fmt.Errorf("host %q address %q contains forbidden wildcard", h.ID, h.Address)
		}
	}
	for _, n := range s.Networks {
		if strings.TrimSpace(n.ID) == "" {
			return errors.New("network scope entry missing id")
		}
		for _, cidr := range n.CIDRs {
			if _, _, err := net.ParseCIDR(cidr); err != nil {
				return fmt.Errorf("network %q has invalid CIDR %q: %w", n.ID, cidr, err)
			}
		}
		for _, ep := range n.Endpoints {
			if ep.Address == "" || strings.Contains(ep.Address, "*") {
				return fmt.Errorf("network %q endpoint %q has invalid address %q", n.ID, ep.ID, ep.Address)
			}
			if ep.Protocol != "tls" && ep.Protocol != "ssh" {
				return fmt.Errorf("network %q endpoint %q unsupported protocol %q (use tls or ssh)", n.ID, ep.ID, ep.Protocol)
			}
		}
	}
	for _, c := range s.Clouds {
		if strings.TrimSpace(c.ID) == "" || strings.TrimSpace(c.AccountID) == "" {
			return errors.New("cloud scope entry requires id and account_id")
		}
		switch strings.ToLower(c.Provider) {
		case "aws", "azure", "gcp":
		default:
			return fmt.Errorf("cloud %q provider %q is unsupported (supported: aws, azure, gcp)", c.ID, c.Provider)
		}
	}
	for _, ctr := range s.Containers {
		if strings.TrimSpace(ctr.ID) == "" || strings.TrimSpace(ctr.Name) == "" {
			return errors.New("container scope entry requires id and name")
		}
		if !isValidContainerName(ctr.Name) {
			return fmt.Errorf("container %q has invalid name %q (allowed: alphanumeric, _, ., -)", ctr.ID, ctr.Name)
		}
		for _, p := range ctr.Paths {
			if strings.Contains(p, "..") || !strings.HasPrefix(p, "/") {
				return fmt.Errorf("container %q path %q must be an absolute Linux path without '..'", ctr.ID, p)
			}
		}
	}
	return nil
}

func isValidContainerName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for i, r := range name {
		isAlphaNum := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if i == 0 && !isAlphaNum {
			return false
		}
		if !isAlphaNum && r != '_' && r != '.' && r != '-' {
			return false
		}
	}
	return true
}
