package gui

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/cloud"
	awscloud "github.com/cgilbert61/G1-Muster/internal/cloud/aws"
	azurecloud "github.com/cgilbert61/G1-Muster/internal/cloud/azure"
	gcpcloud "github.com/cgilbert61/G1-Muster/internal/cloud/gcp"
	"github.com/cgilbert61/G1-Muster/internal/crypto"
	"github.com/cgilbert61/G1-Muster/internal/fix"
	"github.com/cgilbert61/G1-Muster/internal/investigate"
	"github.com/cgilbert61/G1-Muster/internal/kb"
	"github.com/cgilbert61/G1-Muster/internal/model"
	"github.com/cgilbert61/G1-Muster/internal/posture"
	"github.com/cgilbert61/G1-Muster/internal/render"
	"github.com/cgilbert61/G1-Muster/internal/scan"
)

//go:embed assets/*
var embeddedAssets embed.FS

// Config configures the local web GUI server and its exposure fence.
type Config struct {
	ListenAddr  string
	AllowRemote bool
	AuthToken   string
	KeyRing     *crypto.KeyRing
	ScanEngine  *scan.Engine
	FixEngine   *fix.Engine
	LoadedKB    *kb.LoadedKB
	Estates     []scan.EstateDescriptor // optional pre-discovered estates (if nil, discovered once at launch)
}

// ValidateListenPolicy enforces the GUI exposure fence: localhost-only by default;
// binding beyond localhost requires both AllowRemote=true and a non-empty AuthToken.
func ValidateListenPolicy(listenAddr string, allowRemote bool, authToken string) error {
	if listenAddr == "" {
		return errors.New("listen address required")
	}
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", listenAddr, err)
	}
	isLoopback := host == "127.0.0.1" || host == "localhost" || host == "::1"
	if !isLoopback {
		if !allowRemote || strings.TrimSpace(authToken) == "" {
			return fmt.Errorf("GUI exposure fence: refusing non-localhost bind %q without both --allow-remote and --auth-token", listenAddr)
		}
	}
	return nil
}

// NewHandler constructs the HTTP handler serving embedded assets and CLI-parity API endpoints.
func NewHandler(cfg Config) (http.Handler, error) {
	if err := ValidateListenPolicy(cfg.ListenAddr, cfg.AllowRemote, cfg.AuthToken); err != nil {
		return nil, err
	}
	sub, err := fs.Sub(embeddedAssets, "assets")
	if err != nil {
		return nil, err
	}
	fileSrv := http.FileServer(http.FS(sub))

	mux := http.NewServeMux()
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		fileSrv.ServeHTTP(w, r)
	}))

	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":          "ok",
			"signing_profile": crypto.SigningProfileDual,
			"cli_parity":      true,
		})
	})

	// Helper to get current valid live synthetic estates (uses cfg.Estates override in tests,
	// or discovers fresh from ~/.g1/estates/*.json so newly started estates appear without restart).
	getEstates := func(ctx context.Context) (map[string]scan.EstateDescriptor, []scan.PublicEstateSummary) {
		list := cfg.Estates
		if list == nil {
			var dialFn scan.DialFunc
			if cfg.ScanEngine != nil {
				dialFn = cfg.ScanEngine.DialFunc
			}
			list = scan.DiscoverEstates(ctx, dialFn)
		}
		byID := make(map[string]scan.EstateDescriptor, len(list))
		pub := make([]scan.PublicEstateSummary, 0, len(list))
		for _, est := range list {
			byID[est.EstateID] = est
			pub = append(pub, est.ToPublicSummary())
		}
		return byID, pub
	}
	// Run initial discovery once at GUI launch.
	_, _ = getEstates(context.Background())

	mux.HandleFunc("/api/estates", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeErr(w, http.StatusMethodNotAllowed, "GET required")
			return
		}
		_, publicEstates := getEstates(r.Context())
		writeJSON(w, http.StatusOK, map[string]any{
			"estates": publicEstates,
		})
	})

	// Dynamic root discovery so the file browser works on ANY Windows, Linux, or Docker host
	// without hardcoding any username or drive letter.
	mux.HandleFunc("/api/fs/roots", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeErr(w, http.StatusMethodNotAllowed, "GET required")
			return
		}
		type rootEntry struct {
			Label string `json:"label"`
			Path  string `json:"path"`
		}
		var roots []rootEntry
		seen := map[string]bool{}
		add := func(label, p string) {
			if p == "" || seen[p] {
				return
			}
			if info, err := os.Stat(p); err == nil && info.IsDir() {
				seen[p] = true
				roots = append(roots, rootEntry{Label: label, Path: p})
			}
		}
		if runtime.GOOS == "windows" {
			if home, err := os.UserHomeDir(); err == nil {
				add("User Home", home)
			}
			for _, drive := range "CDEFGHIJKLMNOPQRSTUVWXYZ" {
				dp := string(drive) + `:\`
				add(string(drive)+": Drive", dp)
			}
		} else {
			add("Mounted PC / Host", "/pc-home")
			add("Mounted Host", "/host")
			add("Demo Drives", "/demo-estate")
			if home, err := os.UserHomeDir(); err == nil && home != "/" {
				add("User Home", home)
			}
			add("Root (/)", "/")
		}
		knownRoot := ""
		if runtime.GOOS != "windows" {
			if info, err := os.Stat("/pc-home"); err == nil && info.IsDir() {
				knownRoot = "/pc-home"
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"os":              runtime.GOOS,
			"roots":           roots,
			"known_locations": scan.KnownCryptoDirs(knownRoot, nil),
			"default_pc_root": knownRoot,
		})
	})

	allowedRoots := func() []string {
		var dirs []string
		seen := map[string]bool{}
		add := func(p string) {
			if p == "" || seen[p] {
				return
			}
			if info, err := os.Stat(p); err == nil && info.IsDir() {
				seen[p] = true
				dirs = append(dirs, p)
			}
		}
		if runtime.GOOS == "windows" {
			if home, err := os.UserHomeDir(); err == nil {
				add(home)
			}
			for _, drive := range "CDEFGHIJKLMNOPQRSTUVWXYZ" {
				add(string(drive) + `:\`)
			}
		} else {
			add("/pc-home")
			add("/host")
			add("/demo-estate")
			if home, err := os.UserHomeDir(); err == nil {
				add(home)
			}
			add(os.TempDir())
			if wd, err := os.Getwd(); err == nil {
				add(wd)
			}
			add("/")
		}
		return dirs
	}

	// Read-only filesystem browser for the local GUI file/folder selector popup.
	mux.HandleFunc("/api/fs/browse", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeErr(w, http.StatusMethodNotAllowed, "GET required")
			return
		}
		reqPath := strings.TrimSpace(r.URL.Query().Get("path"))
		if reqPath == "" {
			if _, err := os.Stat("/demo-estate"); err == nil {
				reqPath = "/demo-estate"
			} else if wd, err := os.Getwd(); err == nil {
				reqPath = wd
			} else {
				reqPath = "/"
			}
		}
		cleanPath, pErr := model.EnsureWithinRoots(reqPath, allowedRoots())
		if pErr != nil {
			writeErr(w, http.StatusBadRequest, pErr.Error())
			return
		}
		entries, err := os.ReadDir(cleanPath)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("cannot read directory %q: %v", cleanPath, err))
			return
		}
		type fsItem struct {
			Name  string `json:"name"`
			Path  string `json:"path"`
			IsDir bool   `json:"is_dir"`
			Size  int64  `json:"size,omitempty"`
		}
		var dirs, files []fsItem
		for _, e := range entries {
			name := e.Name()
			if name == ".git" || name == ".muster-cap" {
				continue
			}
			full := filepath.Join(cleanPath, name)
			if e.IsDir() {
				dirs = append(dirs, fsItem{Name: name, Path: full, IsDir: true})
			} else {
				var sz int64
				if info, iErr := e.Info(); iErr == nil {
					sz = info.Size()
				}
				files = append(files, fsItem{Name: name, Path: full, IsDir: false, Size: sz})
			}
		}
		sort.Slice(dirs, func(i, j int) bool { return dirs[i].Name < dirs[j].Name })
		sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
		parent := filepath.Dir(cleanPath)
		if parent == cleanPath {
			parent = ""
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"path":   cleanPath,
			"parent": parent,
			"items":  append(dirs, files...),
		})
	})

	mux.HandleFunc("/api/demo/pc-fast-scan", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		out := scan.SimulatePCFastScan()
		built, err := posture.BuildEstatePosture(cfg.KeyRing, out, model.DefaultPostureExpiry(), time.Now().UTC())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"simulated_demo": true,
			"posture_sha256": built.PostureSHA256,
			"envelope":       built.PostureEnvelope,
			"report":         render.BuildReportDocument(built.PosturePayload, built.PostureSHA256),
			"human":          render.RenderHuman(built.PosturePayload, built.PostureSHA256),
		})
	})

	// Guided end-to-end demo loop: Scan -> Apply all operator-actionable demo fixes -> Re-Scan -> Drift Delta.
	// Uses a fresh ephemeral Fix Engine on the simulated demo-windows-pc scope (touches zero real files).
	mux.HandleFunc("/api/demo/full-loop", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		now := time.Now().UTC()
		beforeOut := scan.SimulatePCFastScan()
		beforeBuilt, err := posture.BuildEstatePosture(cfg.KeyRing, beforeOut, model.DefaultPostureExpiry(), now)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}

		type appliedDemoFix struct {
			FixClass  model.FixClass `json:"fix_class"`
			Target    string         `json:"target"`
			Outcome   string         `json:"outcome"`
			Summary   string         `json:"summary"`
			FixSHA256 string         `json:"fix_sha256"`
		}
		var applied []appliedDemoFix
		var vendorSkipped []string

		demoFixEng := fix.NewEngine(cfg.KeyRing, nil)
		for idx, f := range beforeBuilt.PosturePayload.Findings {
			if f.Class == model.ClassPQC || f.Class == model.ClassHybrid {
				continue
			}
			if f.Evidence.PublicCA {
				vendorSkipped = append(vendorSkipped, f.Target+" (Waiting on Vendor — Public CA root)")
				continue
			}
			var fc model.FixClass
			switch f.Category {
			case "sshd-config":
				fc = model.FixClassSSHHybridKEX
			case "tls-config":
				fc = model.FixClassHybridTLS
			case "signing-key":
				fc = model.FixClassKeyPairing
			case "certificate":
				fc = model.FixClassLocalCA
			default:
				fc = model.FixClassHybridTLS
			}
			// Unique posture hash suffix per step so the simulated demo loop showcases all 5 classes cleanly
			res, fErr := demoFixEng.Apply(r.Context(), fix.Request{
				PostureHash:     fmt.Sprintf("%s-step-%d", beforeBuilt.PostureSHA256, idx+1),
				ScopeID:         "demo-windows-pc",
				ScopeType:       model.ScopeTypeHost,
				FixClass:        fc,
				Target:          f.Target,
				CAPassphrase:    "demo-ephemeral-passphrase",
				CADualRoot:      true,
				CertValidityDay: 90,
				Confirmation:    model.ConfirmationRecord{Confirmed: true, Channel: "gui-demo-loop"},
				Now:             now.Add(time.Duration(idx+1) * time.Second),
			})
			if fErr != nil {
				continue
			}
			applied = append(applied, appliedDemoFix{
				FixClass:  fc,
				Target:    f.Target,
				Outcome:   string(res.Payload.Outcome),
				Summary:   res.Payload.Summary,
				FixSHA256: res.SHA256,
			})
		}

		afterOut := scan.SimulatePCFastScanAfterFixes()
		afterBuilt, err := posture.BuildEstatePosture(cfg.KeyRing, afterOut, model.DefaultPostureExpiry(), now.Add(10*time.Second))
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		delta, deltaPlain := render.RenderDelta(
			beforeBuilt.PosturePayload, beforeBuilt.PostureSHA256,
			afterBuilt.PosturePayload, afterBuilt.PostureSHA256,
		)
		writeJSON(w, http.StatusOK, map[string]any{
			"simulated_demo": true,
			"before_counts":  beforeBuilt.PosturePayload.Counts,
			"after_counts":   afterBuilt.PosturePayload.Counts,
			"before_sha256":  beforeBuilt.PostureSHA256,
			"posture_sha256": afterBuilt.PostureSHA256,
			"envelope":       afterBuilt.PostureEnvelope,
			"report":         render.BuildReportDocument(afterBuilt.PosturePayload, afterBuilt.PostureSHA256),
			"fixes_applied":  applied,
			"vendor_skipped": vendorSkipped,
			"delta":          delta,
			"delta_plain":    deltaPlain,
		})
	})

	mux.HandleFunc("/api/scan", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var rawReq map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&rawReq); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		var scope model.ScopeDeclaration
		var syntheticEstateID string
		var awsCreds struct {
			AccessKey    string `json:"access_key"`
			SecretKey    string `json:"secret_key"`
			SessionToken string `json:"session_token"`
		}
		var azureCreds struct {
			AccessToken string `json:"access_token"`
		}
		var gcpCreds struct {
			AccessToken string `json:"access_token"`
		}
		if estRaw, hasEst := rawReq["estate_id"]; hasEst {
			var reqEstateID string
			if err := json.Unmarshal(estRaw, &reqEstateID); err != nil {
				writeErr(w, http.StatusBadRequest, "invalid estate_id")
				return
			}
			reqEstateID = strings.TrimSpace(reqEstateID)
			if reqEstateID != "" {
				estatesByID, _ := getEstates(r.Context())
				est, ok := estatesByID[reqEstateID]
				if !ok {
					writeErr(w, http.StatusBadRequest, fmt.Sprintf("synthetic estate %q not found or not live", reqEstateID))
					return
				}
				loaded, lErr := scan.LoadEstateScope(est)
				if lErr != nil {
					writeErr(w, http.StatusInternalServerError, fmt.Sprintf("load estate scope: %v", lErr))
					return
				}
				scope = loaded
				syntheticEstateID = est.EstateID
			}
		}
		if syntheticEstateID == "" {
			if scopeRaw, wrapped := rawReq["scope"]; wrapped {
				if err := json.Unmarshal(scopeRaw, &scope); err != nil {
					writeErr(w, http.StatusBadRequest, err.Error())
					return
				}
				if credRaw, ok := rawReq["aws_credentials"]; ok {
					_ = json.Unmarshal(credRaw, &awsCreds)
				}
				if credRaw, ok := rawReq["azure_credentials"]; ok {
					_ = json.Unmarshal(credRaw, &azureCreds)
				}
				if credRaw, ok := rawReq["gcp_credentials"]; ok {
					_ = json.Unmarshal(credRaw, &gcpCreds)
				}
			} else {
				reEncoded, _ := json.Marshal(rawReq)
				if err := json.Unmarshal(reEncoded, &scope); err != nil {
					writeErr(w, http.StatusBadRequest, err.Error())
					return
				}
			}
		}

		scanEng := cfg.ScanEngine
		if awsCreds.AccessKey != "" || azureCreds.AccessToken != "" || gcpCreds.AccessToken != "" {
			provs := map[string]cloud.Provider{
				"aws":   awscloud.NewProvider(nil),
				"azure": azurecloud.NewProvider(nil),
				"gcp":   gcpcloud.NewProvider(nil),
			}
			if awsCreds.AccessKey != "" && awsCreds.SecretKey != "" {
				p := awscloud.NewProvider(nil)
				p.AccessKey = awsCreds.AccessKey
				p.SecretKey = awsCreds.SecretKey
				p.SessionTok = awsCreds.SessionToken
				provs["aws"] = p
			}
			if azureCreds.AccessToken != "" {
				p := azurecloud.NewProvider(nil)
				p.AccessToken = azureCreds.AccessToken
				provs["azure"] = p
			}
			if gcpCreds.AccessToken != "" {
				p := gcpcloud.NewProvider(nil)
				p.AccessToken = gcpCreds.AccessToken
				provs["gcp"] = p
			}
			scanEng = scan.NewEngine(provs, cfg.ScanEngine.DialFunc)
		}

		// Sanitize all user-supplied paths and cloud endpoints at the HTTP boundary
		roots := allowedRoots()
		for i := range scope.Hosts {
			h := &scope.Hosts[i]
			if h.LocalRoot != "" {
				safe, sErr := model.EnsureWithinRoots(h.LocalRoot, roots)
				if sErr != nil {
					writeErr(w, http.StatusBadRequest, sErr.Error())
					return
				}
				h.LocalRoot = safe
			}
			if h.SSHKeyPath != "" {
				safe, sErr := model.EnsureWithinRoots(h.SSHKeyPath, roots)
				if sErr != nil {
					writeErr(w, http.StatusBadRequest, sErr.Error())
					return
				}
				h.SSHKeyPath = safe
			}
			for j, p := range h.ConfigPaths {
				safe, sErr := model.EnsureWithinRoots(p, roots)
				if sErr != nil {
					writeErr(w, http.StatusBadRequest, sErr.Error())
					return
				}
				h.ConfigPaths[j] = safe
			}
			for j, p := range h.CertPaths {
				safe, sErr := model.EnsureWithinRoots(p, roots)
				if sErr != nil {
					writeErr(w, http.StatusBadRequest, sErr.Error())
					return
				}
				h.CertPaths[j] = safe
			}
			for j, p := range h.SigningKeys {
				safe, sErr := model.EnsureWithinRoots(p, roots)
				if sErr != nil {
					writeErr(w, http.StatusBadRequest, sErr.Error())
					return
				}
				h.SigningKeys[j] = safe
			}
			for j, p := range h.ExtraDirs {
				safe, sErr := model.EnsureWithinRoots(p, roots)
				if sErr != nil {
					writeErr(w, http.StatusBadRequest, sErr.Error())
					return
				}
				h.ExtraDirs[j] = safe
			}
		}
		for i := range scope.Clouds {
			if scope.Clouds[i].EndpointURL != "" {
				safeURL, uErr := cloud.ValidateProviderURL(scope.Clouds[i].Provider, scope.Clouds[i].EndpointURL)
				if uErr != nil {
					writeErr(w, http.StatusBadRequest, uErr.Error())
					return
				}
				scope.Clouds[i].EndpointURL = safeURL
			}
		}

		out, err := scanEng.Run(r.Context(), scope)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		built, err := posture.BuildEstatePosture(cfg.KeyRing, out, model.DefaultPostureExpiry(), time.Now().UTC())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		respMap := map[string]any{
			"posture_sha256": built.PostureSHA256,
			"envelope":       built.PostureEnvelope,
			"report":         render.BuildReportDocument(built.PosturePayload, built.PostureSHA256),
			"human":          render.RenderHuman(built.PosturePayload, built.PostureSHA256),
		}
		if syntheticEstateID != "" {
			respMap["synthetic_estate_id"] = syntheticEstateID
		}
		writeJSON(w, http.StatusOK, respMap)
	})

	mux.HandleFunc("/api/cbom", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var env crypto.DSSEEnvelope
		if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		p, hash, err := posture.DecodePosture(env)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		cbomBytes, err := render.RenderCBOM(p, hash)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(cbomBytes)
	})

	mux.HandleFunc("/api/sarif", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var env crypto.DSSEEnvelope
		if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		p, hash, err := posture.DecodePosture(env)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		sarifBytes, err := render.RenderSARIF(p, hash)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/sarif+json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(sarifBytes)
	})

	mux.HandleFunc("/api/oscal", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var rawReq map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&rawReq); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		var env crypto.DSSEEnvelope
		redact := false
		if envRaw, wrapped := rawReq["envelope"]; wrapped {
			if err := json.Unmarshal(envRaw, &env); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			if redRaw, ok := rawReq["redact"]; ok {
				_ = json.Unmarshal(redRaw, &redact)
			}
		} else {
			rawBytes, _ := json.Marshal(rawReq)
			if err := json.Unmarshal(rawBytes, &env); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		p, hash, err := posture.DecodePosture(env)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if redact {
			p = render.RedactPosture(p)
		}
		oscalBytes, err := render.RenderOSCAL(p, hash)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(oscalBytes)
	})

	mux.HandleFunc("/api/report/html", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var rawReq map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&rawReq); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		var env crypto.DSSEEnvelope
		redact := false
		syntheticEstateID := ""
		if envRaw, wrapped := rawReq["envelope"]; wrapped {
			if err := json.Unmarshal(envRaw, &env); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			if redRaw, ok := rawReq["redact"]; ok {
				_ = json.Unmarshal(redRaw, &redact)
			}
			if synRaw, ok := rawReq["synthetic_estate_id"]; ok {
				_ = json.Unmarshal(synRaw, &syntheticEstateID)
			}
		} else {
			reEnc, _ := json.Marshal(rawReq)
			if err := json.Unmarshal(reEnc, &env); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		p, hash, err := posture.DecodePosture(env)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		var ledger *investigate.VendorGapLedger
		if cfg.LoadedKB != nil {
			inv := investigate.Investigate(p, hash, cfg.LoadedKB)
			ledger, _ = investigate.RenderVendorGapLedger(inv)
		}
		if redact {
			p = render.RedactPosture(p)
		}
		htmlDoc := render.RenderPrintableHTMLWithOptions(p, hash, ledger, render.PrintableHTMLOptions{
			SyntheticEstateID: syntheticEstateID,
		})
		w.Header().Set("X-Content-Type-Options", "nosniff")
		writeJSON(w, http.StatusOK, map[string]string{"html": htmlDoc})
	})

	mux.HandleFunc("/api/investigate", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		if cfg.LoadedKB == nil {
			writeErr(w, http.StatusPreconditionFailed, "no verified external knowledge base loaded")
			return
		}
		var env crypto.DSSEEnvelope
		if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		p, hash, err := posture.DecodePosture(env)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		inv := investigate.Investigate(p, hash, cfg.LoadedKB)
		ledger, _ := investigate.RenderVendorGapLedger(inv)
		writeJSON(w, http.StatusOK, map[string]any{
			"investigation": inv,
			"ledger":        ledger,
		})
	})

	mux.HandleFunc("/api/project", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		if cfg.LoadedKB == nil {
			writeErr(w, http.StatusPreconditionFailed, "no verified external knowledge base loaded")
			return
		}
		var req struct {
			Envelope           crypto.DSSEEnvelope `json:"envelope"`
			SelectedFixClasses []model.FixClass    `json:"selected_fix_classes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		p, hash, err := posture.DecodePosture(req.Envelope)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		inv := investigate.Investigate(p, hash, cfg.LoadedKB)
		projEnv, projPayload, projHash, err := fix.ProjectStance(cfg.KeyRing, p, hash, inv, req.SelectedFixClasses, time.Now().UTC())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"projection_sha256": projHash,
			"envelope":          projEnv,
			"payload":           projPayload,
		})
	})

	mux.HandleFunc("/api/fix/propose", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var req fix.Request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if req.ScopeType != model.ScopeTypeCloud && !strings.EqualFold(strings.TrimSpace(req.ScopeID), "demo-windows-pc") && req.Target != "" {
			lowT := strings.ToLower(strings.TrimSpace(req.Target))
			isVirtualStore := strings.HasPrefix(lowT, "certstore://") || strings.HasPrefix(lowT, "keychain://") || strings.HasPrefix(lowT, "container://")
			if !(req.FixClass == model.FixClassLocalCA && isVirtualStore) {
				checkTarget := req.Target
				if idx := strings.Index(checkTarget, "#"); idx >= 0 {
					checkTarget = checkTarget[:idx]
				}
				safeTarget, tErr := model.EnsureWithinRoots(checkTarget, allowedRoots())
				if tErr != nil {
					writeErr(w, http.StatusBadRequest, tErr.Error())
					return
				}
				req.Target = safeTarget
			}
		}
		prop, err := cfg.FixEngine.Propose(r.Context(), req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, prop)
	})

	mux.HandleFunc("/api/fix/apply", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var req fix.Request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if req.ScopeType != model.ScopeTypeCloud && !strings.EqualFold(strings.TrimSpace(req.ScopeID), "demo-windows-pc") && req.Target != "" {
			lowT := strings.ToLower(strings.TrimSpace(req.Target))
			isVirtualStore := strings.HasPrefix(lowT, "certstore://") || strings.HasPrefix(lowT, "keychain://") || strings.HasPrefix(lowT, "container://")
			if !(req.FixClass == model.FixClassLocalCA && isVirtualStore) {
				checkTarget := req.Target
				if idx := strings.Index(checkTarget, "#"); idx >= 0 {
					checkTarget = checkTarget[:idx]
				}
				safeTarget, tErr := model.EnsureWithinRoots(checkTarget, allowedRoots())
				if tErr != nil {
					writeErr(w, http.StatusBadRequest, tErr.Error())
					return
				}
				req.Target = safeTarget
			}
		}
		if req.Confirmation.Channel == "" {
			req.Confirmation.Channel = "gui"
		}
		res, err := cfg.FixEngine.Apply(r.Context(), req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"fix_sha256": res.SHA256,
			"envelope":   res.Envelope,
			"payload":    res.Payload,
		})
	})

	mux.HandleFunc("/api/verify", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var env crypto.DSSEEnvelope
		if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		rep := posture.VerifyPostureEnvelope(cfg.KeyRing, env, time.Now().UTC())
		writeJSON(w, http.StatusOK, map[string]any{
			"report": rep,
			"plain":  render.RenderVerifyPlain(rep),
		})
	})

	mux.HandleFunc("/api/rollup", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var req struct {
			EstateName string                `json:"estate_name"`
			Envelopes  []crypto.DSSEEnvelope `json:"envelopes"`
			Verify     bool                  `json:"verify"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		var verifier *crypto.KeyRing
		if req.Verify {
			verifier = cfg.KeyRing
		}
		built, err := posture.RollupEnvelopes(cfg.KeyRing, req.EstateName, req.Envelopes, verifier, model.DefaultPostureExpiry(), time.Now().UTC())
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"posture_sha256": built.PostureSHA256,
			"envelope":       built.PostureEnvelope,
			"report":         render.BuildReportDocument(built.PosturePayload, built.PostureSHA256),
			"human":          render.RenderHuman(built.PosturePayload, built.PostureSHA256),
		})
	})

	mux.HandleFunc("/api/delta", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var req struct {
			OldEnvelope crypto.DSSEEnvelope `json:"old_envelope"`
			NewEnvelope crypto.DSSEEnvelope `json:"new_envelope"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		oldP, oldH, err := posture.DecodePosture(req.OldEnvelope)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		newP, newH, err := posture.DecodePosture(req.NewEnvelope)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		delta, plain := render.RenderDelta(oldP, oldH, newP, newH)
		writeJSON(w, http.StatusOK, map[string]any{
			"delta": delta,
			"plain": plain,
		})
	})

	// Wrap with bearer token authentication whenever AuthToken is set
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cfg.AuthToken != "" && strings.HasPrefix(r.URL.Path, "/api/") {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if subtle.ConstantTimeCompare([]byte(got), []byte(cfg.AuthToken)) != 1 {
				writeErr(w, http.StatusUnauthorized, "missing or invalid bearer token")
				return
			}
		}
		mux.ServeHTTP(w, r)
	}), nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
