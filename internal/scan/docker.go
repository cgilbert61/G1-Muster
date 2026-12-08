package scan

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/cgilbert61/G1-Muster/internal/model"
)

var defaultContainerCryptoPaths = []string{
	"/etc/ssl",
	"/etc/pki",
	"/etc/ssh",
	"/etc/nginx",
	"/var/lib/postgresql",
}

// ScanDockerContainer inspects a single explicitly declared local Docker container
// across standard Linux crypto paths using read-only `docker cp` into a temporary
// directory (requiring no SSH daemon or shell inside the container).
func ScanDockerContainer(ctx context.Context, c model.ContainerScope) ScopeScanResult {
	comp := ScopeScanResult{
		ScopeID:   c.ID,
		ScopeType: model.ScopeTypeContainer,
	}
	if !isValidContainerName(c.Name) {
		comp.UnreachableMsg = fmt.Sprintf("invalid container name %q", c.Name)
		return comp
	}

	// Verify container exists via docker inspect
	if out, err := exec.CommandContext(ctx, "docker", "inspect", "--format", "{{.State.Status}}", c.Name).CombinedOutput(); err != nil {
		comp.Reachable = false
		comp.UnreachableMsg = fmt.Sprintf("docker container %q unreachable: %s", c.Name, strings.TrimSpace(string(out)))
		return comp
	}

	tmpDir, err := os.MkdirTemp("", "muster-ctr-*")
	if err != nil {
		comp.UnreachableMsg = fmt.Sprintf("create temp dir for container %q: %v", c.Name, err)
		return comp
	}
	defer os.RemoveAll(tmpDir)

	paths := c.Paths
	if len(paths) == 0 {
		paths = defaultContainerCryptoPaths
	}

	for _, p := range paths {
		if strings.Contains(p, "..") || !strings.HasPrefix(p, "/") {
			continue
		}
		destParent := filepath.Join(tmpDir, filepath.FromSlash(strings.TrimPrefix(filepath.Dir(p), "/")))
		_ = os.MkdirAll(destParent, 0o755)
		srcSpec := c.Name + ":" + p
		_ = exec.CommandContext(ctx, "docker", "cp", srcSpec, destParent).Run()
	}

	comp.Reachable = true
	hr := scanLocalHost(model.HostScope{
		ID:        c.ID,
		LocalRoot: tmpDir,
		ScanMode:  "full",
	})

	// Rewrite temp directory prefix back to clean container://<name>/... paths
	for _, f := range hr.Findings {
		f.ScopeType = model.ScopeTypeContainer
		rel := strings.TrimPrefix(filepath.ToSlash(f.Target), filepath.ToSlash(tmpDir))
		if !strings.HasPrefix(rel, "/") {
			rel = "/" + rel
		}
		f.Target = fmt.Sprintf("container://%s%s", c.Name, rel)
		comp.Findings = append(comp.Findings, f)
	}
	comp.Counts, comp.ExposureCounts = CountFindings(comp.Findings)
	return comp
}
