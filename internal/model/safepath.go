package model

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// CleanSafePath rejects NUL bytes and parent-directory traversal ("..") segments
// and returns a cleaned absolute filesystem path.
func CleanSafePath(p string) (string, error) {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return "", errors.New("path must not be empty")
	}
	if strings.ContainsRune(trimmed, 0) {
		return "", errors.New("path contains NUL byte")
	}
	for _, seg := range strings.Split(filepath.ToSlash(trimmed), "/") {
		if seg == ".." {
			return "", fmt.Errorf("path traversal ('..') not permitted in %q", p)
		}
	}
	abs, err := filepath.Abs(filepath.Clean(trimmed))
	if err != nil {
		return "", fmt.Errorf("resolve path %q: %w", p, err)
	}
	return abs, nil
}

// EnsureWithinRoots validates target via CleanSafePath and verifies that it resides
// within at least one of the allowed root directories using filepath.Rel.
func EnsureWithinRoots(target string, roots []string) (string, error) {
	absTarget, err := CleanSafePath(target)
	if err != nil {
		return "", err
	}
	for _, root := range roots {
		if strings.TrimSpace(root) == "" {
			continue
		}
		absRoot, rErr := filepath.Abs(filepath.Clean(root))
		if rErr != nil {
			continue
		}
		rel, relErr := filepath.Rel(absRoot, absTarget)
		if relErr != nil {
			continue
		}
		if rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
			return absTarget, nil
		}
	}
	return "", fmt.Errorf("path %q is outside allowed filesystem roots", target)
}

// ReadFileConfined validates path with CleanSafePath and reads only the single
// filename inside its parent directory via Go's os.OpenRoot confinement barrier.
func ReadFileConfined(path string) ([]byte, error) {
	safe, err := CleanSafePath(path)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(filepath.Dir(safe))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.ReadFile(filepath.Base(safe))
}

// StatConfined validates path with CleanSafePath and stats only the single
// entry inside its parent directory via Go's os.OpenRoot confinement barrier.
func StatConfined(path string) (os.FileInfo, error) {
	safe, err := CleanSafePath(path)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(filepath.Dir(safe))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.Stat(filepath.Base(safe))
}
