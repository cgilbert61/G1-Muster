package scan

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/cgilbert61/G1-Muster/internal/model"
	"gopkg.in/yaml.v3"
)

// knownRepoTLSKeys are the explicit, deterministic TLS/cipher configuration keys
// inspected in YAML, JSON, and Java .properties files. Application source code is never scanned.
var knownRepoTLSKeys = map[string]bool{
	"server.ssl.enabled-protocols": true,
	"server.ssl.protocol":          true,
	"server.ssl.ciphers":           true,
	"tls_min_version":              true,
	"min_tls_version":              true,
	"minversion":                   true,
	"mintlsversion":                true,
	"ciphersuites":                 true,
	"cipher_suites":                true,
	"ciphers":                      true,
	"ssl_protocols":                true,
	"enabled-protocols":            true,
	"enabled_protocols":            true,
	"curves":                       true,
	"curvepreferences":             true,
	"curve_preferences":            true,
	"ecdh_curves":                  true,
	"ssl_ecdh_curve":               true,
	"tls_ciphersuites":             true,
}

// isRepoTLSConfigCandidate returns true for YAML, JSON, and Java .properties files
// that could legitimately hold TLS/cipher configuration (excluding known non-TLS files).
func isRepoTLSConfigCandidate(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	ext := strings.ToLower(filepath.Ext(base))
	if ext != ".yml" && ext != ".yaml" && ext != ".json" && ext != ".properties" {
		return false
	}
	// Exclude known non-TLS metadata/package/output artifacts.
	if strings.HasSuffix(base, ".dsse.json") || strings.HasSuffix(base, ".sarif.json") ||
		strings.HasSuffix(base, "-keys.json") || strings.HasSuffix(base, "-pub.json") ||
		base == "package.json" || base == "package-lock.json" || base == "tsconfig.json" ||
		base == "composer.json" || base == "fedsecops_summary.json" || base == "scope.json" ||
		base == "truth.json" || base == "declared.json" {
		return false
	}
	return true
}

// parseRepoTLSConfig deterministically parses known TLS/cipher keys in YAML, JSON, and
// Java .properties config files using confined file reads (os.OpenRoot).
// Returns nil if the file contains no recognized TLS/cipher configuration keys.
func parseRepoTLSConfig(scopeID, cfgPath, opensslCap string, opensslMLKEM bool) []model.Finding {
	raw, err := model.ReadFileConfined(cfgPath)
	if err != nil || len(raw) == 0 {
		return nil
	}
	ext := strings.ToLower(filepath.Ext(cfgPath))
	var matchedDirectives []string
	var combinedValues strings.Builder

	switch ext {
	case ".properties":
		for _, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "!") {
				continue
			}
			sepIdx := strings.IndexAny(trimmed, "=:")
			if sepIdx <= 0 {
				continue
			}
			k := strings.ToLower(strings.TrimSpace(trimmed[:sepIdx]))
			v := strings.TrimSpace(trimmed[sepIdx+1:])
			if knownRepoTLSKeys[k] && v != "" {
				matchedDirectives = append(matchedDirectives, fmt.Sprintf("%s=%s", k, v))
				combinedValues.WriteString(" ")
				combinedValues.WriteString(v)
			}
		}

	case ".json":
		var doc any
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil
		}
		collectStructuredTLSKeys(doc, "", &matchedDirectives, &combinedValues)

	case ".yml", ".yaml":
		var doc any
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			return nil
		}
		collectStructuredTLSKeys(doc, "", &matchedDirectives, &combinedValues)
	}

	if len(matchedDirectives) == 0 {
		return nil
	}

	hybrid, _ := HasHybridTLSKEX(combinedValues.String())
	class := model.ClassClassicalOnly
	if hybrid {
		class = model.ClassHybrid
	}

	base := filepath.Base(cfgPath)
	formatLabel := strings.TrimPrefix(ext, ".")
	return []model.Finding{{
		ID:            fmt.Sprintf("host-%s-repocfg-%s", scopeID, sanitizeID(cfgPath)),
		ScopeID:       scopeID,
		ScopeType:     model.ScopeTypeHost,
		Target:        cfgPath,
		Category:      "tls-config",
		Summary:       fmt.Sprintf("Repo %s TLS config %s (hybrid_kex=%t)", formatLabel, base, hybrid),
		Class:         class,
		ExposureClass: model.ExposureHarvestableNow,
		Evidence: model.Evidence{
			Source:          "host-config",
			Configured:      strings.Join(matchedDirectives, "; "),
			HybridOffered:   &hybrid,
			StackCapability: opensslCap,
			Details: map[string]string{
				"config_format":         formatLabel,
				"server_stack":          "repo-" + formatLabel,
				"openssl_mlkem_capable": fmt.Sprintf("%t", opensslMLKEM),
			},
		},
	}}
}

func collectStructuredTLSKeys(node any, prefix string, out *[]string, vals *strings.Builder) {
	switch v := node.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			child := v[k]
			lowKey := strings.ToLower(strings.TrimSpace(k))
			fullKey := lowKey
			if prefix != "" {
				fullKey = prefix + "." + lowKey
			}
			if knownRepoTLSKeys[lowKey] || knownRepoTLSKeys[fullKey] {
				if formatted := formatStructuredValue(child); formatted != "" {
					*out = append(*out, fmt.Sprintf("%s=%s", fullKey, formatted))
					vals.WriteString(" ")
					vals.WriteString(formatted)
				}
				continue
			}
			collectStructuredTLSKeys(child, fullKey, out, vals)
		}
	case map[any]any:
		type kv struct {
			k string
			v any
		}
		items := make([]kv, 0, len(v))
		for rawK, child := range v {
			items = append(items, kv{k: fmt.Sprintf("%v", rawK), v: child})
		}
		sort.Slice(items, func(i, j int) bool { return items[i].k < items[j].k })
		for _, it := range items {
			lowKey := strings.ToLower(strings.TrimSpace(it.k))
			fullKey := lowKey
			if prefix != "" {
				fullKey = prefix + "." + lowKey
			}
			if knownRepoTLSKeys[lowKey] || knownRepoTLSKeys[fullKey] {
				if formatted := formatStructuredValue(it.v); formatted != "" {
					*out = append(*out, fmt.Sprintf("%s=%s", fullKey, formatted))
					vals.WriteString(" ")
					vals.WriteString(formatted)
				}
				continue
			}
			collectStructuredTLSKeys(it.v, fullKey, out, vals)
		}
	case []any:
		for _, item := range v {
			collectStructuredTLSKeys(item, prefix, out, vals)
		}
	}
}

func formatStructuredValue(v any) string {
	switch val := v.(type) {
	case string:
		return strings.TrimSpace(val)
	case []any:
		var parts []string
		for _, it := range val {
			if s, ok := it.(string); ok && strings.TrimSpace(s) != "" {
				parts = append(parts, strings.TrimSpace(s))
			}
		}
		return strings.Join(parts, ",")
	default:
		return ""
	}
}
