package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/model"
)

// EstateDescriptor represents a validated synthetic estate descriptor discovered from
// ~/.g1/estates/*.json (or MUSTER_ESTATES_DIR).
type EstateDescriptor struct {
	EstateID          string   `json:"estate_id"`
	Size              string   `json:"size"`
	Industry          string   `json:"industry"`
	SeedLabel         string   `json:"seed_label"`
	Epoch             string   `json:"epoch"`
	EstateDir         string   `json:"estate_dir"`
	ScopePath         string   `json:"scope_path"`
	AtProfile         []string `json:"at_profile"`
	UpAt              string   `json:"up_at"`
	LivenessEndpoints []string `json:"liveness_endpoints,omitempty"`
}

// PublicEstateSummary is the safe, path-free representation returned by GET /api/estates.
type PublicEstateSummary struct {
	EstateID  string   `json:"estate_id"`
	Size      string   `json:"size"`
	Industry  string   `json:"industry"`
	SeedLabel string   `json:"seed_label"`
	Epoch     string   `json:"epoch"`
	AtProfile []string `json:"at_profile"`
	UpAt      string   `json:"up_at"`
	Label     string   `json:"label"`
}

// ToPublicSummary strips filesystem paths for safe UI/API display.
func (e EstateDescriptor) ToPublicSummary() PublicEstateSummary {
	return PublicEstateSummary{
		EstateID:  e.EstateID,
		Size:      e.Size,
		Industry:  e.Industry,
		SeedLabel: e.SeedLabel,
		Epoch:     e.Epoch,
		AtProfile: append([]string(nil), e.AtProfile...),
		UpAt:      e.UpAt,
		Label:     fmt.Sprintf("%s — %s/%s, seed %s", e.EstateID, e.Size, e.Industry, e.SeedLabel),
	}
}

// FormatDetectedLine formats the exact single-line CLI stdout notice for a detected live estate.
func FormatDetectedLine(e EstateDescriptor) string {
	return fmt.Sprintf("Estate detected: %s — %s/%s, seed %s", e.EstateID, e.Size, e.Industry, e.SeedLabel)
}

// EstatesDir resolves the descriptor directory: MUSTER_ESTATES_DIR if set,
// otherwise ~/.g1/estates (falling back to /pc-home/.g1/estates inside Docker containers).
func EstatesDir() string {
	if env := strings.TrimSpace(os.Getenv("MUSTER_ESTATES_DIR")); env != "" {
		return filepath.Clean(env)
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		cand := filepath.Join(home, ".g1", "estates")
		if info, sErr := os.Stat(cand); sErr == nil && info.IsDir() {
			return cand
		}
	}
	// Docker container fallback when the operator mounted their home folder at /pc-home.
	if runtime.GOOS != "windows" {
		if info, err := os.Stat("/pc-home/.g1/estates"); err == nil && info.IsDir() {
			return "/pc-home/.g1/estates"
		}
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, ".g1", "estates")
	}
	return ""
}

// remapHostPathForContainer maps Windows host home paths (e.g. C:/Users/<user>/...)
// to /pc-home/... when Muster runs inside a Linux Docker container with /pc-home mounted.
func remapHostPathForContainer(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || runtime.GOOS == "windows" {
		return filepath.Clean(p)
	}
	if _, err := os.Stat(p); err == nil {
		return filepath.Clean(p)
	}
	slash := strings.ReplaceAll(p, `\`, "/")
	// Match "<Drive>:/Users/<username>/<rest>"
	if len(slash) >= 10 && slash[1] == ':' && strings.HasPrefix(strings.ToLower(slash[2:]), "/users/") {
		rest := slash[9:] // after "C:/Users/"
		if idx := strings.Index(rest, "/"); idx >= 0 {
			mapped := "/pc-home" + rest[idx:]
			if _, err := os.Stat(mapped); err == nil {
				return filepath.Clean(mapped)
			}
		}
	}
	return filepath.Clean(p)
}

// remapEndpointForContainer returns candidate dial addresses, trying host.docker.internal
// as a fallback when running in Linux Docker against host-bound 127.0.0.1 ports.
func remapEndpointForContainer(addr string) []string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil
	}
	out := []string{addr}
	if runtime.GOOS != "windows" {
		if host, port, err := net.SplitHostPort(addr); err == nil && (host == "127.0.0.1" || host == "localhost") {
			out = append(out, net.JoinHostPort("host.docker.internal", port))
		}
	}
	return out
}

// LoadEstateScope loads a discovered estate's scope.json and transparently remaps
// Windows host paths and loopback endpoints when running inside a Linux Docker container.
func LoadEstateScope(desc EstateDescriptor) (model.ScopeDeclaration, error) {
	scope, err := LoadScope(remapHostPathForContainer(desc.ScopePath))
	if err != nil {
		return model.ScopeDeclaration{}, err
	}
	if runtime.GOOS != "windows" {
		for i := range scope.Hosts {
			if scope.Hosts[i].LocalRoot != "" {
				scope.Hosts[i].LocalRoot = remapHostPathForContainer(scope.Hosts[i].LocalRoot)
			}
		}
		for i := range scope.Networks {
			for j := range scope.Networks[i].Endpoints {
				addr := scope.Networks[i].Endpoints[j].Address
				if host, port, err := net.SplitHostPort(addr); err == nil && (host == "127.0.0.1" || host == "localhost") {
					// Prefer host.docker.internal when running in a Linux container if reachable
					hdi := net.JoinHostPort("host.docker.internal", port)
					if c, dErr := net.DialTimeout("tcp", hdi, 200*time.Millisecond); dErr == nil {
						_ = c.Close()
						scope.Networks[i].Endpoints[j].Address = hdi
					}
				}
			}
		}
	}
	return scope, nil
}

// forbiddenTruthKeys are embedded truth data keys that must never appear in an estate descriptor.
// Note: path-only grader pointers like "truth_path" are ignored and never read by Muster.
var forbiddenTruthKeys = map[string]bool{
	"truth":             true,
	"ground_truth":      true,
	"truth_data":        true,
	"truth_manifest":    true,
	"expected_findings": true,
	"expected_counts":   true,
	"answers":           true,
}

// DiscoverEstates scans ~/.g1/estates/*.json (or MUSTER_ESTATES_DIR) once, validating
// each descriptor and verifying its live tier responds. Anything missing, corrupt, invalid,
// stale, or down is silently treated as absent (zero errors, zero crashes, zero telemetry).
func DiscoverEstates(ctx context.Context, dialFn DialFunc) []EstateDescriptor {
	dir := EstatesDir()
	if dir == "" {
		return nil
	}
	return DiscoverEstatesInDir(ctx, dir, dialFn)
}

// DiscoverEstatesInDir discovers and validates live estates from a specific directory.
func DiscoverEstatesInDir(ctx context.Context, dir string, dialFn DialFunc) []EstateDescriptor {
	if strings.TrimSpace(dir) == "" {
		return nil
	}
	info, err := model.StatConfined(dir)
	if err != nil || !info.IsDir() {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	if dialFn == nil {
		d := &net.Dialer{Timeout: 500 * time.Millisecond}
		dialFn = d.DialContext
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var results []EstateDescriptor
	seenID := make(map[string]bool)

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".json") {
			continue
		}
		fullPath := filepath.Join(dir, entry.Name())
		raw, rErr := model.ReadFileConfined(fullPath)
		if rErr != nil || len(raw) == 0 {
			continue
		}
		desc, ok := parseAndValidateDescriptor(raw)
		if !ok || seenID[desc.EstateID] {
			continue
		}
		if !verifyEstateFilesAndLiveness(ctx, desc, dialFn) {
			continue
		}
		seenID[desc.EstateID] = true
		results = append(results, desc)
	}

	sort.Slice(results, func(i, j int) bool {
		return results[i].EstateID < results[j].EstateID
	})
	return results
}

func parseAndValidateDescriptor(raw []byte) (EstateDescriptor, bool) {
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rawMap); err != nil || len(rawMap) == 0 {
		return EstateDescriptor{}, false
	}
	// Reject any descriptor containing truth data.
	for k := range rawMap {
		if forbiddenTruthKeys[strings.ToLower(strings.TrimSpace(k))] {
			return EstateDescriptor{}, false
		}
	}

	strField := func(key string) (string, bool) {
		v, ok := rawMap[key]
		if !ok {
			return "", false
		}
		var s string
		if err := json.Unmarshal(v, &s); err != nil {
			return "", false
		}
		s = strings.TrimSpace(s)
		return s, s != ""
	}

	estateID, ok := strField("estate_id")
	if !ok {
		return EstateDescriptor{}, false
	}
	size, ok := strField("size")
	if !ok {
		return EstateDescriptor{}, false
	}
	industry, ok := strField("industry")
	if !ok {
		return EstateDescriptor{}, false
	}
	seedLabel, ok := strField("seed_label")
	if !ok {
		seedLabel, ok = strField("seed")
	}
	if !ok {
		return EstateDescriptor{}, false
	}
	estateDir, ok := strField("estate_dir")
	if !ok {
		return EstateDescriptor{}, false
	}
	scopePath, ok := strField("scope_path")
	if !ok {
		return EstateDescriptor{}, false
	}
	upAt, ok := strField("up_at")
	if !ok {
		return EstateDescriptor{}, false
	}
	if _, err := time.Parse(time.RFC3339, upAt); err != nil {
		return EstateDescriptor{}, false
	}

	// epoch may be a JSON string or JSON integer.
	epochRaw, ok := rawMap["epoch"]
	if !ok {
		return EstateDescriptor{}, false
	}
	epoch := ""
	var epStr string
	if err := json.Unmarshal(epochRaw, &epStr); err == nil {
		epoch = strings.TrimSpace(epStr)
	} else {
		var epInt int64
		if err := json.Unmarshal(epochRaw, &epInt); err == nil {
			epoch = strconv.FormatInt(epInt, 10)
		}
	}
	if epoch == "" {
		return EstateDescriptor{}, false
	}

	// at_profile (or Estate Factory's "profiles") may be a JSON string or JSON []string.
	atRaw, ok := rawMap["at_profile"]
	if !ok {
		atRaw, ok = rawMap["profiles"]
	}
	if !ok {
		return EstateDescriptor{}, false
	}
	var atProfile []string
	var atSingle string
	if err := json.Unmarshal(atRaw, &atSingle); err == nil {
		for _, part := range strings.Split(atSingle, ",") {
			if p := strings.TrimSpace(part); p != "" {
				atProfile = append(atProfile, p)
			}
		}
	} else {
		var atList []string
		if err := json.Unmarshal(atRaw, &atList); err == nil {
			for _, part := range atList {
				if p := strings.TrimSpace(part); p != "" {
					atProfile = append(atProfile, p)
				}
			}
		}
	}
	if len(atProfile) == 0 {
		return EstateDescriptor{}, false
	}

	var liveness []string
	if lvRaw, has := rawMap["liveness_endpoints"]; has {
		_ = json.Unmarshal(lvRaw, &liveness)
	}

	return EstateDescriptor{
		EstateID:          estateID,
		Size:              size,
		Industry:          industry,
		SeedLabel:         seedLabel,
		Epoch:             epoch,
		EstateDir:         remapHostPathForContainer(estateDir),
		ScopePath:         remapHostPathForContainer(scopePath),
		AtProfile:         atProfile,
		UpAt:              upAt,
		LivenessEndpoints: liveness,
	}, true
}

func verifyEstateFilesAndLiveness(ctx context.Context, desc EstateDescriptor, dialFn DialFunc) bool {
	// 1. Confirm estate_dir exists as a directory.
	dirInfo, err := model.StatConfined(desc.EstateDir)
	if err != nil || !dirInfo.IsDir() {
		return false
	}
	// 2. Confirm scope_path exists and parses as a valid ScopeDeclaration.
	scopeInfo, err := model.StatConfined(desc.ScopePath)
	if err != nil || scopeInfo.IsDir() {
		return false
	}
	scope, err := LoadScope(desc.ScopePath)
	if err != nil {
		return false
	}
	if err := ValidateScope(scope); err != nil {
		return false
	}

	// 3. Collect live-tier endpoints to check liveness (500ms timeout per dial).
	var endpoints []string
	seen := make(map[string]bool)
	addEP := func(addr string) {
		for _, cand := range remapEndpointForContainer(addr) {
			if cand != "" && !seen[cand] {
				seen[cand] = true
				endpoints = append(endpoints, cand)
			}
		}
	}
	for _, ep := range desc.LivenessEndpoints {
		addEP(ep)
	}
	for _, n := range scope.Networks {
		for _, ep := range n.Endpoints {
			addEP(ep.Address)
		}
	}
	for _, h := range scope.Hosts {
		if h.Address != "" {
			addEP(h.Address)
		}
	}

	if len(endpoints) == 0 {
		// If at_profile requires a live tier (e.g. live/network/tls/ssh/cloud) but no endpoints
		// are declared to verify against, treat as unverified/down.
		for _, prof := range desc.AtProfile {
			low := strings.ToLower(prof)
			if low == "live" || low == "network" || low == "tls" || low == "ssh" || low == "all" {
				return false
			}
		}
		return true
	}

	// Verify at least one declared live-tier endpoint answers within 500ms.
	for _, addr := range endpoints {
		dCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		conn, dErr := dialFn(dCtx, "tcp", addr)
		cancel()
		if dErr == nil && conn != nil {
			_ = conn.Close()
			return true
		}
	}
	return false
}
