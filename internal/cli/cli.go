package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/cloud"
	awscloud "github.com/cgilbert61/G1-Muster/internal/cloud/aws"
	azurecloud "github.com/cgilbert61/G1-Muster/internal/cloud/azure"
	gcpcloud "github.com/cgilbert61/G1-Muster/internal/cloud/gcp"
	"github.com/cgilbert61/G1-Muster/internal/crypto"
	"github.com/cgilbert61/G1-Muster/internal/fix"
	"github.com/cgilbert61/G1-Muster/internal/gui"
	"github.com/cgilbert61/G1-Muster/internal/investigate"
	"github.com/cgilbert61/G1-Muster/internal/kb"
	"github.com/cgilbert61/G1-Muster/internal/model"
	"github.com/cgilbert61/G1-Muster/internal/posture"
	"github.com/cgilbert61/G1-Muster/internal/render"
	"github.com/cgilbert61/G1-Muster/internal/scan"
)

const Version = "2.2.0"

var discoverEstatesFn = scan.DiscoverEstates

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		if t := strings.TrimSpace(part); t != "" {
			*s = append(*s, t)
		}
	}
	return nil
}

// reorderScanArgs moves any flags appearing after a positional <dir> ahead of it so
// both `muster scan <dir> --sarif-out ...` and `muster scan --sarif-out ... <dir>` work.
func reorderScanArgs(args []string) []string {
	boolFlags := map[string]bool{
		"--unsigned-sarif-only": true,
		"-unsigned-sarif-only":  true,
		"--help":                true,
		"-h":                    true,
	}
	var flags, positionals []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && !boolFlags[a] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			positionals = append(positionals, a)
		}
	}
	return append(flags, positionals...)
}

func writeOutputFile(path string, data []byte, encryptPassphrase string) error {
	out := data
	if encryptPassphrase != "" {
		var err error
		out, err = crypto.EncryptAtRest(data, encryptPassphrase)
		if err != nil {
			return fmt.Errorf("encrypt output: %w", err)
		}
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o755)
	}
	return os.WriteFile(path, out, 0o600)
}

func saveEnvelopeMaybeEncrypted(path string, env crypto.DSSEEnvelope, encryptPassphrase string) error {
	if encryptPassphrase == "" {
		return posture.SaveEnvelope(path, env)
	}
	raw, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	return writeOutputFile(path, raw, encryptPassphrase)
}

func defaultCloudProviders() map[string]cloud.Provider {
	return map[string]cloud.Provider{
		"aws":   awscloud.NewProvider(nil),
		"azure": azurecloud.NewProvider(nil),
		"gcp":   gcpcloud.NewProvider(nil),
	}
}

const PrivilegePostureNotice = `Privilege Postures:
  - Scan mode (Docker): read-only mounts (:ro), network reach to declared targets, and read-only cloud credentials.
  - Fix mode (Host):    requires explicit read-write mounts (:rw) in Docker or running the bare binary on the host.
  - Fix mode (Cloud):   requests write permissions only per account after listing exact required IAM permissions.
`

// Run dispatches G1 Muster CLI subcommands.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "G1 Muster %s (dual-signed: Ed25519 + ML-DSA-65 FIPS 204)\n", Version)
		return 0
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	case "keygen":
		return runKeygen(args[1:], stdout, stderr)
	case "kb":
		return runKB(args[1:], stdout, stderr)
	case "scan":
		return runScan(args[1:], stdout, stderr)
	case "fast-scan":
		return runFastScan(args[1:], stdout, stderr)
	case "rollup":
		return runRollup(args[1:], stdout, stderr)
	case "posture":
		return runPosture(args[1:], stdout, stderr)
	case "cbom":
		return runCBOM(args[1:], stdout, stderr)
	case "sarif":
		return runSARIF(args[1:], stdout, stderr)
	case "oscal":
		return runOSCAL(args[1:], stdout, stderr)
	case "sign":
		return runSignFile(args[1:], stdout, stderr)
	case "verify-file":
		return runVerifyFile(args[1:], stdout, stderr)
	case "gate":
		return runGate(args[1:], stdout, stderr)
	case "decrypt":
		return runDecrypt(args[1:], stdout, stderr)
	case "delta":
		return runDelta(args[1:], stdout, stderr)
	case "verify":
		return runVerify(args[1:], stdout, stderr)
	case "investigate":
		return runInvestigate(args[1:], stdout, stderr)
	case "ledger":
		return runLedger(args[1:], stdout, stderr)
	case "project":
		return runProject(args[1:], stdout, stderr)
	case "fix":
		return runFix(args[1:], stdout, stderr)
	case "gui":
		return runGUI(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func runKeygen(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outKey := fs.String("out", "muster-keys.json", "output path for Ed25519 + ML-DSA-65 key file")
	outPub := fs.String("pub", "muster-pub.json", "output path for public key verification bundle")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	kr, err := crypto.GenerateKeyRing()
	if err != nil {
		fmt.Fprintf(stderr, "keygen error: %v\n", err)
		return 1
	}
	if err := kr.SaveKeyFile(*outKey); err != nil {
		fmt.Fprintf(stderr, "save key file: %v\n", err)
		return 1
	}
	if err := kr.SavePublicBundle(*outPub); err != nil {
		fmt.Fprintf(stderr, "save public bundle: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Generated dual-signed keypair (Ed25519 + ML-DSA-65 FIPS 204)\n  private: %s\n  public:  %s\n", *outKey, *outPub)
	return 0
}

func runKB(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: muster kb <sign-seed|verify> [flags]")
		return 2
	}
	switch args[0] {
	case "sign-seed":
		fs := flag.NewFlagSet("kb sign-seed", flag.ContinueOnError)
		fs.SetOutput(stderr)
		keyPath := fs.String("key", "muster-keys.json", "publisher dual signing key file")
		outPath := fs.String("out", "muster-kb.dsse.json", "output path for dual-signed external KB")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		kr, err := crypto.LoadOrCreateKeyFile(*keyPath)
		if err != nil {
			fmt.Fprintf(stderr, "load key: %v\n", err)
			return 1
		}
		hash, err := kb.WriteSignedKB(*outPath, kr, kb.SeedPayload(time.Now().UTC()))
		if err != nil {
			fmt.Fprintf(stderr, "sign KB: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "Signed external knowledge base written to %s (sha256: %s)\n", *outPath, hash)
		return 0
	case "verify":
		fs := flag.NewFlagSet("kb verify", flag.ContinueOnError)
		fs.SetOutput(stderr)
		kbPath := fs.String("kb", "muster-kb.dsse.json", "external KB file")
		pubPath := fs.String("pub", "muster-pub.json", "publisher public key bundle")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		pubKR, err := crypto.LoadPublicBundle(*pubPath)
		if err != nil {
			fmt.Fprintf(stderr, "load pub bundle: %v\n", err)
			return 1
		}
		loaded, err := kb.LoadVerifiedKB(*kbPath, pubKR, time.Now().UTC())
		if err != nil {
			fmt.Fprintf(stderr, "KB verification failed: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "KB %s verified (%s, sha256: %s, entries: %d)\n", loaded.Payload.KBVersion, loaded.SignatureBasis, loaded.SHA256, len(loaded.Payload.Entries))
		if loaded.StaleWarning != "" {
			fmt.Fprintln(stdout, loaded.StaleWarning)
		}
		return 0
	default:
		fmt.Fprintf(stderr, "unknown kb subcommand %q\n", args[0])
		return 2
	}
}

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scopePath := fs.String("scope", "", "path to YAML/JSON ScopeDeclaration")
	estateID := fs.String("estate", "", "discovered synthetic estate ID from ~/.g1/estates/*.json")
	var tlsTargets stringSliceFlag
	fs.Var(&tlsTargets, "tls-target", "optional repeatable host:port TLS endpoint to probe alongside repo scan")
	keyPath := fs.String("key", "muster-keys.json", "operator dual signing key file")
	outPath := fs.String("out", "posture.dsse.json", "output path for estate posture record")
	sarifOut := fs.String("sarif-out", "", "optional output path for SARIF 2.1.0 report")
	unsignedSarifOnly := fs.Bool("unsigned-sarif-only", false, "emit SARIF 2.1.0 only without signing a DSSE posture record (for CI runs without a signing key)")
	encPass := fs.String("encrypt-passphrase", "", "optional passphrase to encrypt the output file at rest (scrypt + AES-256-GCM)")
	compDir := fs.String("components-dir", "", "optional directory to write per-scope component records")
	expiryDays := fs.Int("expiry-days", 30, "posture validity period in days")
	icwBytes := fs.Int("icw-bytes", 0, "optional Initial Congestion Window override in bytes (default 14600 = 10 * 1460 B MSS)")
	mldsaSet := fs.String("mldsa-param-set", "", "optional target ML-DSA parameter set for handshake latency estimate (ML-DSA-44, ML-DSA-65, ML-DSA-87)")
	format := fs.String("format", "human", "output format: human or json")
	if err := fs.Parse(reorderScanArgs(args)); err != nil {
		return 2
	}

	keyExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "key" {
			keyExplicit = true
		}
	})

	posArgs := fs.Args()
	if len(posArgs) > 1 {
		fmt.Fprintf(stderr, "scan error: expected at most one positional directory target, got %d\n", len(posArgs))
		return 2
	}
	hasPosDir := len(posArgs) == 1 && strings.TrimSpace(posArgs[0]) != ""
	hasScope := strings.TrimSpace(*scopePath) != ""
	hasEstate := strings.TrimSpace(*estateID) != ""

	if hasPosDir && (hasScope || hasEstate) {
		fmt.Fprintln(stderr, "scan error: cannot combine positional <dir> with --scope or --estate; choose one")
		return 2
	}
	if hasScope && hasEstate {
		fmt.Fprintln(stderr, "scan error: cannot specify both --scope and --estate; choose one")
		return 2
	}

	// Discover valid live synthetic estates once at scan start (silent when none exist).
	discovered := discoverEstatesFn(context.Background(), nil)
	if !hasPosDir {
		for _, est := range discovered {
			fmt.Fprintln(stdout, scan.FormatDetectedLine(est))
		}
	}

	var scope model.ScopeDeclaration
	var err error

	switch {
	case hasPosDir:
		absDir, aErr := filepath.Abs(strings.TrimSpace(posArgs[0]))
		if aErr != nil {
			fmt.Fprintf(stderr, "resolve repo dir: %v\n", aErr)
			return 1
		}
		info, sErr := model.StatConfined(absDir)
		if sErr != nil || !info.IsDir() {
			fmt.Fprintf(stderr, "repo target %q is not a readable directory\n", absDir)
			return 1
		}
		estateName := filepath.Base(absDir)
		if estateName == "" || estateName == "." || estateName == string(filepath.Separator) {
			estateName = "repo"
		}
		repoID := filepath.ToSlash(absDir)
		scope = model.ScopeDeclaration{
			EstateName: estateName,
			DeclaredBy: "muster-repo-mode",
			DeclaredAt: time.Now().UTC().Format(time.RFC3339),
			Hosts: []model.HostScope{{
				ID:        repoID,
				LocalRoot: absDir,
				ScanMode:  "full",
				SkipDirs:  []string{".git", "node_modules", "vendor"},
			}},
			Unscoped: []string{"everything-outside:" + repoID},
		}
		if len(tlsTargets) > 0 {
			var eps []model.EndpointTarget
			for i, addr := range tlsTargets {
				eps = append(eps, model.EndpointTarget{
					ID:       fmt.Sprintf("tls-target-%d", i+1),
					Address:  addr,
					Protocol: "tls",
				})
			}
			scope.Networks = []model.NetworkScope{{
				ID:        "tls-targets",
				Endpoints: eps,
			}}
		}

	case hasEstate:
		wantID := strings.TrimSpace(*estateID)
		var selectedEstate *scan.EstateDescriptor
		for i := range discovered {
			if discovered[i].EstateID == wantID {
				selectedEstate = &discovered[i]
				break
			}
		}
		if selectedEstate == nil {
			fmt.Fprintf(stderr, "estate %q not found or live tier is not reachable\n", wantID)
			return 1
		}
		scope, err = scan.LoadEstateScope(*selectedEstate)
		if err != nil {
			fmt.Fprintf(stderr, "scope error: %v\n", err)
			return 1
		}

	case hasScope:
		scope, err = scan.LoadScope(strings.TrimSpace(*scopePath))
		if err != nil {
			fmt.Fprintf(stderr, "scope error: %v\n", err)
			return 1
		}

	default:
		if len(discovered) > 0 {
			fmt.Fprintln(stderr, "scan requires <dir>, --scope <file>, or --estate <id> (multiple or detected estates are never auto-selected)")
		} else {
			fmt.Fprintln(stderr, "scan requires <dir> or --scope <file> (own estate only; no undeclared discovery)")
		}
		return 2
	}

	if *icwBytes > 0 {
		scope.ICWBytes = *icwBytes
	}
	if strings.TrimSpace(*mldsaSet) != "" {
		scope.MLDSAParameterSet = strings.TrimSpace(*mldsaSet)
	}

	eng := scan.NewEngine(defaultCloudProviders(), nil)
	scanOut, err := eng.Run(context.Background(), scope)
	if err != nil {
		fmt.Fprintf(stderr, "scan failed: %v\n", err)
		return 1
	}

	// Unsigned SARIF-only CI mode: no signing key required, no signed DSSE record produced.
	if *unsignedSarifOnly || (*sarifOut != "" && !keyExplicit && hasPosDir) {
		var allFindings []model.Finding
		for _, c := range scanOut.Components {
			allFindings = append(allFindings, c.Findings...)
		}
		if allFindings == nil {
			allFindings = []model.Finding{}
		}
		now := time.Now().UTC()
		unsignedPayload := model.PosturePayload{
			SchemaVersion:  "1.0",
			SigningProfile: "unsigned-sarif-only",
			RecordID:       fmt.Sprintf("unsigned-%s-%s", scanOut.EstateName, now.Format("20060102T150405Z")),
			EstateName:     scanOut.EstateName,
			IssuedAt:       now.Format(time.RFC3339),
			ExpiresAt:      now.Add(time.Duration(*expiryDays) * 24 * time.Hour).Format(time.RFC3339),
			Coverage:       scanOut.Coverage,
			Findings:       allFindings,
			Disagreements:  scanOut.Disagreements,
			Counts:         scanOut.Counts,
			ExposureCounts: scanOut.ExposureCounts,
			LatencyCounts:  scanOut.LatencyCounts,
		}
		sarifBytes, sErr := render.RenderSARIF(unsignedPayload, "unsigned")
		if sErr != nil {
			fmt.Fprintf(stderr, "render sarif: %v\n", sErr)
			return 1
		}
		if *sarifOut != "" {
			if err := writeOutputFile(*sarifOut, sarifBytes, ""); err != nil {
				fmt.Fprintf(stderr, "write sarif: %v\n", err)
				return 1
			}
			fmt.Fprintf(stdout, "SARIF 2.1.0 written to %s\n", *sarifOut)
		} else {
			fmt.Fprintln(stdout, string(sarifBytes))
		}
		fmt.Fprintln(stderr, "Notice: --unsigned-sarif-only mode — SARIF 2.1.0 emitted; no dual-signed posture record was produced (provide --key to sign).")
		return 0
	}

	kr, err := crypto.LoadOrCreateKeyFile(*keyPath)
	if err != nil {
		fmt.Fprintf(stderr, "key error: %v\n", err)
		return 1
	}
	built, err := posture.BuildEstatePosture(kr, scanOut, time.Duration(*expiryDays)*24*time.Hour, time.Now().UTC())
	if err != nil {
		fmt.Fprintf(stderr, "build posture: %v\n", err)
		return 1
	}
	if err := saveEnvelopeMaybeEncrypted(*outPath, built.PostureEnvelope, *encPass); err != nil {
		fmt.Fprintf(stderr, "save posture: %v\n", err)
		return 1
	}
	if *sarifOut != "" {
		sarifBytes, sErr := render.RenderSARIF(built.PosturePayload, built.PostureSHA256)
		if sErr != nil {
			fmt.Fprintf(stderr, "render sarif: %v\n", sErr)
			return 1
		}
		if err := writeOutputFile(*sarifOut, sarifBytes, ""); err != nil {
			fmt.Fprintf(stderr, "write sarif: %v\n", err)
			return 1
		}
	}
	if *compDir != "" {
		for _, c := range built.Components {
			_ = posture.SaveEnvelope(filepath.Join(*compDir, c.ScopeID+".component.dsse.json"), c.Envelope)
		}
	}
	if *format == "json" {
		b, _ := render.RenderJSON(built.PosturePayload, built.PostureSHA256)
		fmt.Fprintln(stdout, string(b))
	} else {
		fmt.Fprint(stdout, render.RenderHuman(built.PosturePayload, built.PostureSHA256))
	}
	return 0
}

func runRollup(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rollup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	estateName := fs.String("estate", "fleet-rollup", "rolled-up fleet estate name")
	inFiles := fs.String("in", "", "comma-separated paths to signed per-host posture DSSE files")
	inDir := fs.String("dir", "", "optional directory containing signed *.dsse.json host posture files")
	pubPath := fs.String("pub", "", "optional public key bundle to verify every input posture before rollup")
	keyPath := fs.String("key", "muster-keys.json", "operator dual signing key file for the rolled-up posture")
	outPath := fs.String("out", "fleet-posture.dsse.json", "output path for rolled-up fleet posture record")
	encPass := fs.String("encrypt-passphrase", "", "optional passphrase to encrypt the output file at rest (scrypt + AES-256-GCM)")
	expiryDays := fs.Int("expiry-days", 30, "posture validity period in days")
	format := fs.String("format", "human", "output format: human or json")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	var paths []string
	for _, p := range strings.Split(*inFiles, ",") {
		if t := strings.TrimSpace(p); t != "" {
			paths = append(paths, t)
		}
	}
	if dir := strings.TrimSpace(*inDir); dir != "" {
		entries, err := os.ReadDir(dir)
		if err != nil {
			fmt.Fprintf(stderr, "read rollup dir %s: %v\n", dir, err)
			return 1
		}
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".dsse.json") {
				paths = append(paths, filepath.Join(dir, e.Name()))
			}
		}
	}
	if len(paths) == 0 {
		fmt.Fprintln(stderr, "rollup requires --in <file1,file2,...> or --dir <folder>")
		return 2
	}

	var envs []crypto.DSSEEnvelope
	for _, p := range paths {
		env, err := posture.LoadEnvelope(p)
		if err != nil {
			fmt.Fprintf(stderr, "load posture %s: %v\n", p, err)
			return 1
		}
		envs = append(envs, env)
	}

	var verifier *crypto.KeyRing
	if *pubPath != "" {
		var err error
		verifier, err = crypto.LoadPublicBundle(*pubPath)
		if err != nil {
			fmt.Fprintf(stderr, "load pub bundle: %v\n", err)
			return 1
		}
	}
	kr, err := crypto.LoadOrCreateKeyFile(*keyPath)
	if err != nil {
		fmt.Fprintf(stderr, "key error: %v\n", err)
		return 1
	}

	built, err := posture.RollupEnvelopes(kr, *estateName, envs, verifier, time.Duration(*expiryDays)*24*time.Hour, time.Now().UTC())
	if err != nil {
		fmt.Fprintf(stderr, "rollup failed: %v\n", err)
		return 1
	}
	if *outPath != "" {
		if err := saveEnvelopeMaybeEncrypted(*outPath, built.PostureEnvelope, *encPass); err != nil {
			fmt.Fprintf(stderr, "save rolled-up posture: %v\n", err)
			return 1
		}
	}
	if *format == "json" {
		b, _ := render.RenderJSON(built.PosturePayload, built.PostureSHA256)
		fmt.Fprintln(stdout, string(b))
	} else {
		fmt.Fprint(stdout, render.RenderHuman(built.PosturePayload, built.PostureSHA256))
	}
	return 0
}

func runFastScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fast-scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	estateName := fs.String("estate", "local-pc-fast-scan", "estate name for the signed posture record")
	rootDir := fs.String("root", "", "optional drive or directory root (default: live host known crypto locations)")
	extraDirs := fs.String("extra-dirs", "", "optional comma-separated extra directories to include")
	includeCertStore := fs.Bool("cert-store", true, "include native Windows Certificate Stores when running on Windows")
	demoMode := fs.Bool("demo", false, "run the simulated Windows PC Fast Scan demo (no real host files touched)")
	keyPath := fs.String("key", "muster-keys.json", "operator dual signing key file")
	outPath := fs.String("out", "pc-posture.dsse.json", "output path for dual-signed estate posture record")
	encPass := fs.String("encrypt-passphrase", "", "optional passphrase to encrypt the output file at rest (scrypt + AES-256-GCM)")
	expiryDays := fs.Int("expiry-days", 30, "posture validity period in days")
	format := fs.String("format", "human", "output format: human or json")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	kr, err := crypto.LoadOrCreateKeyFile(*keyPath)
	if err != nil {
		fmt.Fprintf(stderr, "key error: %v\n", err)
		return 1
	}

	var scanOut *scan.EstateScanOutput
	if *demoMode {
		scanOut = scan.SimulatePCFastScan()
	} else {
		var extras []string
		for _, part := range strings.Split(*extraDirs, ",") {
			if p := strings.TrimSpace(part); p != "" {
				extras = append(extras, p)
			}
		}
		scope := model.ScopeDeclaration{
			EstateName: *estateName,
			Hosts: []model.HostScope{{
				ID:               "local-pc",
				LocalRoot:        strings.TrimSpace(*rootDir),
				ScanMode:         "targeted",
				IncludeCertStore: *includeCertStore,
				ExtraDirs:        extras,
			}},
			Unscoped: []string{"full-disk-sweep-not-run"},
		}
		eng := scan.NewEngine(defaultCloudProviders(), nil)
		scanOut, err = eng.Run(context.Background(), scope)
		if err != nil {
			fmt.Fprintf(stderr, "fast-scan failed: %v\n", err)
			return 1
		}
	}

	built, err := posture.BuildEstatePosture(kr, scanOut, time.Duration(*expiryDays)*24*time.Hour, time.Now().UTC())
	if err != nil {
		fmt.Fprintf(stderr, "build posture: %v\n", err)
		return 1
	}
	if *outPath != "" {
		if err := saveEnvelopeMaybeEncrypted(*outPath, built.PostureEnvelope, *encPass); err != nil {
			fmt.Fprintf(stderr, "save posture: %v\n", err)
			return 1
		}
	}
	if *format == "json" {
		b, _ := render.RenderJSON(built.PosturePayload, built.PostureSHA256)
		fmt.Fprintln(stdout, string(b))
	} else {
		fmt.Fprint(stdout, render.RenderHuman(built.PosturePayload, built.PostureSHA256))
	}
	return 0
}

func runPosture(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("posture", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inPath := fs.String("in", "posture.dsse.json", "signed posture DSSE envelope")
	format := fs.String("format", "human", "human or json")
	redact := fs.Bool("redact", false, "deterministically redact hostnames, IPs, account IDs, and internal file paths")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	env, err := posture.LoadEnvelope(*inPath)
	if err != nil {
		fmt.Fprintf(stderr, "load posture: %v\n", err)
		return 1
	}
	p, hash, err := posture.DecodePosture(env)
	if err != nil {
		fmt.Fprintf(stderr, "decode posture: %v\n", err)
		return 1
	}
	if *redact {
		p = render.RedactPosture(p)
	}
	if *format == "json" {
		b, _ := render.RenderJSON(p, hash)
		fmt.Fprintln(stdout, string(b))
	} else {
		fmt.Fprint(stdout, render.RenderHuman(p, hash))
	}
	return 0
}

func runCBOM(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cbom", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inPath := fs.String("in", "posture.dsse.json", "signed posture DSSE envelope")
	outPath := fs.String("out", "", "optional output file path")
	redact := fs.Bool("redact", false, "deterministically redact hostnames, IPs, account IDs, and internal file paths")
	encPass := fs.String("encrypt-passphrase", "", "optional passphrase to encrypt the output file at rest (scrypt + AES-256-GCM)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	env, err := posture.LoadEnvelope(*inPath)
	if err != nil {
		fmt.Fprintf(stderr, "load posture: %v\n", err)
		return 1
	}
	p, hash, err := posture.DecodePosture(env)
	if err != nil {
		fmt.Fprintf(stderr, "decode posture: %v\n", err)
		return 1
	}
	if *redact {
		p = render.RedactPosture(p)
	}
	cbomBytes, err := render.RenderCBOM(p, hash)
	if err != nil {
		fmt.Fprintf(stderr, "render cbom: %v\n", err)
		return 1
	}
	if *outPath != "" {
		if err := writeOutputFile(*outPath, cbomBytes, *encPass); err != nil {
			fmt.Fprintf(stderr, "write cbom: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "CBOM written to %s\n", *outPath)
		return 0
	}
	fmt.Fprintln(stdout, string(cbomBytes))
	return 0
}

func runSARIF(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sarif", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inPath := fs.String("in", "posture.dsse.json", "signed posture DSSE envelope")
	outPath := fs.String("out", "", "optional output SARIF 2.1.0 JSON path")
	redact := fs.Bool("redact", false, "deterministically redact hostnames, IPs, account IDs, and internal file paths")
	encPass := fs.String("encrypt-passphrase", "", "optional passphrase to encrypt the output file at rest (scrypt + AES-256-GCM)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	env, err := posture.LoadEnvelope(*inPath)
	if err != nil {
		fmt.Fprintf(stderr, "load posture: %v\n", err)
		return 1
	}
	p, hash, err := posture.DecodePosture(env)
	if err != nil {
		fmt.Fprintf(stderr, "decode posture: %v\n", err)
		return 1
	}
	if *redact {
		p = render.RedactPosture(p)
	}
	sarifBytes, err := render.RenderSARIF(p, hash)
	if err != nil {
		fmt.Fprintf(stderr, "render sarif: %v\n", err)
		return 1
	}
	if *outPath != "" {
		if err := writeOutputFile(*outPath, sarifBytes, *encPass); err != nil {
			fmt.Fprintf(stderr, "write sarif: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "SARIF 2.1.0 report written to %s\n", *outPath)
		return 0
	}
	fmt.Fprintln(stdout, string(sarifBytes))
	return 0
}

func runOSCAL(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("oscal", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inPath := fs.String("in", "posture.dsse.json", "signed posture DSSE envelope")
	outPath := fs.String("out", "", "optional output OSCAL 1.1.2 JSON path")
	redact := fs.Bool("redact", false, "deterministically redact hostnames, IPs, account IDs, and internal file paths")
	encPass := fs.String("encrypt-passphrase", "", "optional passphrase to encrypt the output file at rest (scrypt + AES-256-GCM)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	env, err := posture.LoadEnvelope(*inPath)
	if err != nil {
		fmt.Fprintf(stderr, "load posture: %v\n", err)
		return 1
	}
	p, hash, err := posture.DecodePosture(env)
	if err != nil {
		fmt.Fprintf(stderr, "decode posture: %v\n", err)
		return 1
	}
	if *redact {
		p = render.RedactPosture(p)
	}
	oscalBytes, err := render.RenderOSCAL(p, hash)
	if err != nil {
		fmt.Fprintf(stderr, "render oscal: %v\n", err)
		return 1
	}
	if *outPath != "" {
		if err := writeOutputFile(*outPath, oscalBytes, *encPass); err != nil {
			fmt.Fprintf(stderr, "write oscal: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "OSCAL 1.1.2 assessment results & POA&M written to %s\n", *outPath)
		return 0
	}
	fmt.Fprintln(stdout, string(oscalBytes))
	return 0
}

func runSignFile(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	fs.SetOutput(stderr)
	filePath := fs.String("file", "", "path to artifact or SBOM file to dual-sign (required)")
	keyPath := fs.String("key", "", "path to classical Ed25519 private key paired with <key>.mldsa65 (required)")
	outPath := fs.String("out", "", "output path for dual-signed DSSE signature envelope (default: <file>.dsse.json)")
	pubOut := fs.String("pub-out", "", "optional output path to write the paired public verification bundle")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *filePath == "" || *keyPath == "" {
		fmt.Fprintln(stderr, "sign requires --file <artifact> and --key <classical-key> (with companion <key>.mldsa65)")
		return 2
	}
	kr, err := crypto.LoadPairedKeyRing(*keyPath)
	if err != nil {
		fmt.Fprintf(stderr, "load paired keys: %v\n", err)
		return 1
	}
	env, payload, err := crypto.SignArtifactFile(kr, *filePath, time.Now().UTC())
	if err != nil {
		fmt.Fprintf(stderr, "sign artifact: %v\n", err)
		return 1
	}
	targetOut := *outPath
	if targetOut == "" {
		targetOut = *filePath + ".dsse.json"
	}
	if err := posture.SaveEnvelope(targetOut, env); err != nil {
		fmt.Fprintf(stderr, "save signature envelope: %v\n", err)
		return 1
	}
	if *pubOut != "" {
		if err := kr.SavePublicBundle(*pubOut); err != nil {
			fmt.Fprintf(stderr, "save public bundle: %v\n", err)
			return 1
		}
	}
	fmt.Fprintf(stdout, "Dual-signed artifact %s (sha256: %s)\n  signature: %s\n", payload.FileName, payload.FileSHA256, targetOut)
	return 0
}

func runVerifyFile(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-file", flag.ContinueOnError)
	fs.SetOutput(stderr)
	filePath := fs.String("file", "", "path to artifact or SBOM file to verify (required)")
	sigPath := fs.String("sig", "", "path to dual-signed DSSE signature envelope (required)")
	pubPath := fs.String("pub", "", "path to public key verification bundle (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *filePath == "" || *sigPath == "" || *pubPath == "" {
		fmt.Fprintln(stderr, "verify-file requires --file <artifact> --sig <artifact.dsse.json> --pub <pub-bundle>")
		return 2
	}
	verifier, err := crypto.LoadPublicBundle(*pubPath)
	if err != nil {
		fmt.Fprintf(stderr, "load public bundle: %v\n", err)
		return 1
	}
	env, err := posture.LoadEnvelope(*sigPath)
	if err != nil {
		fmt.Fprintf(stderr, "load signature envelope: %v\n", err)
		return 1
	}
	res, err := crypto.VerifyArtifactFile(verifier, *filePath, env)
	if err != nil {
		fmt.Fprintf(stderr, "verify artifact error: %v\n", err)
		return 1
	}
	if !res.Genuine {
		fmt.Fprintf(stdout, "VERIFICATION FAILED: %s\n  Basis: %s\n  Reason: %s\n", *filePath, res.SignatureBasis, res.Reason)
		return 1
	}
	fmt.Fprintf(stdout, "VERIFIED GENUINE: %s\n  Basis:   %s (%s + %s)\n  SHA-256: %s\n  Signed:  %s\n",
		res.Payload.FileName, res.SignatureBasis, res.Ed25519KeyID, res.MLDSAKeyID, res.ActualSHA256, res.Payload.SignedAt)
	return 0
}

func runGate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inPath := fs.String("in", "posture.dsse.json", "signed posture DSSE envelope (or G1 Muster SARIF 2.1.0 file) to evaluate")
	failOn := fs.String("fail-on", "", "policy threshold alias: harvestable-now, classical-only, or none")
	maxHarvestable := fs.Int("max-harvestable", -1, "maximum allowed harvestable-now findings (-1 = disabled)")
	maxClassical := fs.Int("max-classical", -1, "maximum allowed classical-only findings (-1 = disabled)")
	baselinePath := fs.String("baseline", "", "optional previous posture DSSE envelope for regression comparison")
	failOnRegression := fs.Bool("fail-on-regression", false, "fail with exit code 3 if harvestable-now or classical-only counts increased vs --baseline")
	format := fs.String("format", "human", "output format: human or json")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	switch strings.ToLower(strings.TrimSpace(*failOn)) {
	case "", "none":
		// no alias override
	case "harvestable-now":
		if *maxHarvestable < 0 {
			*maxHarvestable = 0
		}
	case "classical-only":
		if *maxClassical < 0 {
			*maxClassical = 0
		}
	default:
		fmt.Fprintf(stderr, "gate error: unsupported --fail-on value %q (expected harvestable-now, classical-only, or none)\n", *failOn)
		return 2
	}

	p, hash, err := loadPostureOrSARIFForGate(*inPath)
	if err != nil {
		fmt.Fprintf(stderr, "load gate input: %v\n", err)
		return 1
	}
	var basePtr *model.PosturePayload
	if strings.TrimSpace(*baselinePath) != "" {
		bEnv, err := posture.LoadEnvelope(*baselinePath)
		if err != nil {
			fmt.Fprintf(stderr, "load baseline posture: %v\n", err)
			return 1
		}
		bp, _, err := posture.DecodePosture(bEnv)
		if err != nil {
			fmt.Fprintf(stderr, "decode baseline posture: %v\n", err)
			return 1
		}
		basePtr = &bp
	}
	res := posture.EvaluateGate(p, posture.GateOptions{
		MaxHarvestable:   *maxHarvestable,
		MaxClassical:     *maxClassical,
		FailOnRegression: *failOnRegression,
		Baseline:         basePtr,
	})
	if *format == "json" {
		b, _ := json.MarshalIndent(map[string]any{
			"posture_sha256": hash,
			"result":         res,
		}, "", "  ")
		fmt.Fprintln(stdout, string(b))
	} else {
		fmt.Fprint(stdout, res.Summary)
	}
	if !res.Passed {
		return 3
	}
	return 0
}

// loadPostureOrSARIFForGate loads either a dual-signed DSSE posture envelope or a
// G1 Muster SARIF 2.1.0 JSON report (for unsigned CI runs) into a PosturePayload for gate evaluation.
func loadPostureOrSARIFForGate(path string) (model.PosturePayload, string, error) {
	if env, err := posture.LoadEnvelope(path); err == nil && env.Payload != "" {
		return posture.DecodePosture(env)
	}
	raw, err := model.ReadFileConfined(path)
	if err != nil {
		return model.PosturePayload{}, "", err
	}
	var sarif struct {
		Version string `json:"version"`
		Runs    []struct {
			Properties struct {
				EstateName     string               `json:"estate_name"`
				RecordID       string               `json:"record_id"`
				PostureSHA256  string               `json:"posture_sha256"`
				ClassCounts    model.ClassCounts    `json:"class_counts"`
				ExposureCounts model.ExposureCounts `json:"exposure_counts"`
			} `json:"properties"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &sarif); err != nil || len(sarif.Runs) == 0 {
		return model.PosturePayload{}, "", fmt.Errorf("file %s is neither a DSSE posture envelope nor a G1 Muster SARIF 2.1.0 report", path)
	}
	props := sarif.Runs[0].Properties
	return model.PosturePayload{
		RecordID:       props.RecordID,
		EstateName:     props.EstateName,
		Counts:         props.ClassCounts,
		ExposureCounts: props.ExposureCounts,
	}, props.PostureSHA256, nil
}

func runDecrypt(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("decrypt", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inPath := fs.String("in", "", "encrypted posture/CBOM/SARIF file produced with --encrypt-passphrase")
	outPath := fs.String("out", "", "optional output path for decrypted plaintext (default: stdout)")
	passphrase := fs.String("passphrase", "", "passphrase used to encrypt the file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *inPath == "" || *passphrase == "" {
		fmt.Fprintln(stderr, "decrypt requires --in <file> and --passphrase <secret>")
		return 2
	}
	encBytes, err := os.ReadFile(*inPath)
	if err != nil {
		fmt.Fprintf(stderr, "read encrypted file: %v\n", err)
		return 1
	}
	plain, err := crypto.DecryptAtRest(encBytes, *passphrase)
	if err != nil {
		fmt.Fprintf(stderr, "decrypt failed: %v\n", err)
		return 1
	}
	if *outPath != "" {
		if err := os.WriteFile(*outPath, plain, 0o600); err != nil {
			fmt.Fprintf(stderr, "write decrypted file: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "Decrypted output written to %s\n", *outPath)
		return 0
	}
	_, _ = stdout.Write(plain)
	return 0
}

func runDelta(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("delta", flag.ContinueOnError)
	fs.SetOutput(stderr)
	oldPath := fs.String("old", "", "previous posture record path")
	newPath := fs.String("new", "", "new posture record path")
	format := fs.String("format", "human", "human or json")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *oldPath == "" || *newPath == "" {
		fmt.Fprintln(stderr, "delta requires --old <posture1> --new <posture2>")
		return 2
	}
	oldEnv, err := posture.LoadEnvelope(*oldPath)
	if err != nil {
		fmt.Fprintf(stderr, "load old posture: %v\n", err)
		return 1
	}
	newEnv, err := posture.LoadEnvelope(*newPath)
	if err != nil {
		fmt.Fprintf(stderr, "load new posture: %v\n", err)
		return 1
	}
	oldP, oldH, err := posture.DecodePosture(oldEnv)
	if err != nil {
		fmt.Fprintf(stderr, "decode old posture: %v\n", err)
		return 1
	}
	newP, newH, err := posture.DecodePosture(newEnv)
	if err != nil {
		fmt.Fprintf(stderr, "decode new posture: %v\n", err)
		return 1
	}
	rep, text := render.RenderDelta(oldP, oldH, newP, newH)
	if *format == "json" {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Fprintln(stdout, string(b))
	} else {
		fmt.Fprint(stdout, text)
	}
	return 0
}

func runVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inPath := fs.String("in", "", "DSSE posture record path")
	pubPath := fs.String("pub", "", "public key bundle path")
	keyPath := fs.String("key", "", "key file path (alternative to --pub)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *inPath == "" {
		fmt.Fprintln(stderr, "verify requires --in <record.dsse.json>")
		return 2
	}
	var kr *crypto.KeyRing
	var err error
	if *pubPath != "" {
		kr, err = crypto.LoadPublicBundle(*pubPath)
	} else if *keyPath != "" {
		kr, err = crypto.LoadKeyFile(*keyPath)
	} else {
		fmt.Fprintln(stderr, "verify requires --pub <pub-bundle.json> or --key <key.json>")
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "load verifier keys: %v\n", err)
		return 1
	}
	env, err := posture.LoadEnvelope(*inPath)
	if err != nil {
		fmt.Fprintf(stderr, "load record: %v\n", err)
		return 1
	}
	rep := posture.VerifyPostureEnvelope(kr, env, time.Now().UTC())
	fmt.Fprint(stdout, render.RenderVerifyPlain(rep))
	if !rep.Genuine {
		return 1
	}
	return 0
}

func runInvestigate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("investigate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inPath := fs.String("in", "posture.dsse.json", "posture record path")
	kbPath := fs.String("kb", "muster-kb.dsse.json", "external dual-signed KB path")
	pubPath := fs.String("kb-pub", "muster-pub.json", "KB publisher public key bundle")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	pubKR, err := crypto.LoadPublicBundle(*pubPath)
	if err != nil {
		fmt.Fprintf(stderr, "load KB pub keys: %v\n", err)
		return 1
	}
	loadedKB, err := kb.LoadVerifiedKB(*kbPath, pubKR, time.Now().UTC())
	if err != nil {
		fmt.Fprintf(stderr, "KB verification failed: %v\n", err)
		return 1
	}
	env, err := posture.LoadEnvelope(*inPath)
	if err != nil {
		fmt.Fprintf(stderr, "load posture: %v\n", err)
		return 1
	}
	p, hash, err := posture.DecodePosture(env)
	if err != nil {
		fmt.Fprintf(stderr, "decode posture: %v\n", err)
		return 1
	}
	rep := investigate.Investigate(p, hash, loadedKB)
	b, _ := json.MarshalIndent(rep, "", "  ")
	fmt.Fprintln(stdout, string(b))
	return 0
}

func runLedger(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ledger", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inPath := fs.String("in", "posture.dsse.json", "posture record path")
	kbPath := fs.String("kb", "muster-kb.dsse.json", "external dual-signed KB path")
	pubPath := fs.String("kb-pub", "muster-pub.json", "KB publisher public key bundle")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	pubKR, err := crypto.LoadPublicBundle(*pubPath)
	if err != nil {
		fmt.Fprintf(stderr, "load KB pub keys: %v\n", err)
		return 1
	}
	loadedKB, err := kb.LoadVerifiedKB(*kbPath, pubKR, time.Now().UTC())
	if err != nil {
		fmt.Fprintf(stderr, "KB verification failed: %v\n", err)
		return 1
	}
	env, err := posture.LoadEnvelope(*inPath)
	if err != nil {
		fmt.Fprintf(stderr, "load posture: %v\n", err)
		return 1
	}
	p, hash, err := posture.DecodePosture(env)
	if err != nil {
		fmt.Fprintf(stderr, "decode posture: %v\n", err)
		return 1
	}
	rep := investigate.Investigate(p, hash, loadedKB)
	_, text := investigate.RenderVendorGapLedger(rep)
	fmt.Fprint(stdout, text)
	return 0
}

func runProject(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("project", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inPath := fs.String("in", "posture.dsse.json", "base posture record path")
	kbPath := fs.String("kb", "muster-kb.dsse.json", "external dual-signed KB path")
	pubPath := fs.String("kb-pub", "muster-pub.json", "KB publisher public key bundle")
	keyPath := fs.String("key", "muster-keys.json", "operator dual signing key file")
	classes := fs.String("classes", "hybrid-tls,ssh-hybrid-kex", "comma-separated fix classes to project")
	outPath := fs.String("out", "projection.dsse.json", "output path for dual-signed projection record")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	pubKR, err := crypto.LoadPublicBundle(*pubPath)
	if err != nil {
		fmt.Fprintf(stderr, "load KB pub keys: %v\n", err)
		return 1
	}
	loadedKB, err := kb.LoadVerifiedKB(*kbPath, pubKR, time.Now().UTC())
	if err != nil {
		fmt.Fprintf(stderr, "KB verification failed: %v\n", err)
		return 1
	}
	kr, err := crypto.LoadOrCreateKeyFile(*keyPath)
	if err != nil {
		fmt.Fprintf(stderr, "load key: %v\n", err)
		return 1
	}
	env, err := posture.LoadEnvelope(*inPath)
	if err != nil {
		fmt.Fprintf(stderr, "load posture: %v\n", err)
		return 1
	}
	p, hash, err := posture.DecodePosture(env)
	if err != nil {
		fmt.Fprintf(stderr, "decode posture: %v\n", err)
		return 1
	}
	inv := investigate.Investigate(p, hash, loadedKB)
	var sel []model.FixClass
	for _, c := range strings.Split(*classes, ",") {
		c = strings.TrimSpace(c)
		if c != "" {
			sel = append(sel, model.FixClass(c))
		}
	}
	projEnv, projPayload, projHash, err := fix.ProjectStance(kr, p, hash, inv, sel, time.Now().UTC())
	if err != nil {
		fmt.Fprintf(stderr, "project failed: %v\n", err)
		return 1
	}
	if err := posture.SaveEnvelope(*outPath, projEnv); err != nil {
		fmt.Fprintf(stderr, "save projection: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Projection written to %s (sha256: %s, is_projection=%t, resolved=%d)\n",
		*outPath, projHash, projPayload.IsProjection, len(projPayload.ResolvedFindingIDs))
	return 0
}

func runFix(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fix", flag.ContinueOnError)
	fs.SetOutput(stderr)
	posturePath := fs.String("posture", "posture.dsse.json", "posture record being remediated")
	keyPath := fs.String("key", "muster-keys.json", "operator dual signing key file")
	scopeID := fs.String("scope-id", "", "declared scope ID")
	scopeType := fs.String("scope-type", "host", "host or cloud")
	fixClass := fs.String("class", "", "fix class: key-pairing, local-ca, hybrid-tls, ssh-hybrid-kex, aws-key-cert")
	target := fs.String("target", "", "target file path or cloud resource ARN")
	apply := fs.Bool("apply", false, "apply fix (default is propose-only)")
	confirm := fs.Bool("confirm", false, "explicit operator confirmation required with --apply")
	outPath := fs.String("out", "fix.dsse.json", "output path for dual-signed fix record")
	caPass := fs.String("ca-passphrase", "", "passphrase for encrypting local CA private key at rest")
	caDual := fs.Bool("dual-root", false, "issue dual-rooted local CA")
	certDays := fs.Int("cert-days", 90, "internal certificate validity in days (default 90)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *scopeID == "" || *fixClass == "" || *target == "" {
		fmt.Fprintln(stderr, "fix requires --scope-id, --class, and --target")
		return 2
	}
	postureHash := ""
	if env, err := posture.LoadEnvelope(*posturePath); err == nil {
		postureHash, _ = env.PayloadSHA256()
	}
	var kr *crypto.KeyRing
	if *apply {
		var err error
		kr, err = crypto.LoadOrCreateKeyFile(*keyPath)
		if err != nil {
			fmt.Fprintf(stderr, "load key: %v\n", err)
			return 1
		}
	}
	eng := fix.NewEngine(kr, defaultCloudProviders())
	req := fix.Request{
		PostureHash:     postureHash,
		ScopeID:         *scopeID,
		ScopeType:       model.ScopeType(*scopeType),
		FixClass:        model.FixClass(*fixClass),
		Target:          *target,
		CAPassphrase:    *caPass,
		CADualRoot:      *caDual,
		CertValidityDay: *certDays,
		Confirmation: model.ConfirmationRecord{
			Confirmed: *confirm,
			Channel:   "cli",
		},
	}

	if !*apply {
		prop, err := eng.Propose(context.Background(), req)
		if err != nil {
			fmt.Fprintf(stderr, "propose failed: %v\n", err)
			return 1
		}
		b, _ := json.MarshalIndent(prop, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return 0
	}
	res, err := eng.Apply(context.Background(), req)
	if err != nil {
		fmt.Fprintf(stderr, "apply failed: %v\n", err)
		return 1
	}
	if err := posture.SaveEnvelope(*outPath, res.Envelope); err != nil {
		fmt.Fprintf(stderr, "save fix record: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Fix record written to %s (sha256: %s, outcome: %s)\n", *outPath, res.SHA256, res.Payload.Outcome)
	if res.Payload.ReloadCommand != "" {
		fmt.Fprintf(stdout, "Reload command: %s\n", res.Payload.ReloadCommand)
	}
	return 0
}

func runGUI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gui", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "127.0.0.1:8080", "listen address (localhost only by default)")
	allowRemote := fs.Bool("allow-remote", false, "explicitly allow binding beyond localhost (requires --auth-token)")
	authToken := fs.String("auth-token", "", "bearer token required when binding beyond localhost")
	keyPath := fs.String("key", "muster-keys.json", "operator dual signing key file")
	kbPath := fs.String("kb", "", "optional path to external dual-signed KB")
	kbPub := fs.String("kb-pub", "", "optional path to KB publisher public key bundle")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if err := gui.ValidateListenPolicy(*listen, *allowRemote, *authToken); err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 2
	}
	kr, err := crypto.LoadOrCreateKeyFile(*keyPath)
	if err != nil {
		fmt.Fprintf(stderr, "load key: %v\n", err)
		return 1
	}
	var loadedKB *kb.LoadedKB
	if *kbPath != "" && *kbPub != "" {
		pubKR, err := crypto.LoadPublicBundle(*kbPub)
		if err != nil {
			fmt.Fprintf(stderr, "load kb-pub: %v\n", err)
			return 1
		}
		loadedKB, err = kb.LoadVerifiedKB(*kbPath, pubKR, time.Now().UTC())
		if err != nil {
			fmt.Fprintf(stderr, "verify kb: %v\n", err)
			return 1
		}
	}
	providers := defaultCloudProviders()
	h, err := gui.NewHandler(gui.Config{
		ListenAddr:  *listen,
		AllowRemote: *allowRemote,
		AuthToken:   *authToken,
		KeyRing:     kr,
		ScanEngine:  scan.NewEngine(providers, nil),
		FixEngine:   fix.NewEngine(kr, providers),
		LoadedKB:    loadedKB,
	})
	if err != nil {
		fmt.Fprintf(stderr, "gui init failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "G1 Muster local GUI listening on http://%s\n%s", *listen, PrivilegePostureNotice)
	if err := http.ListenAndServe(*listen, h); err != nil {
		fmt.Fprintf(stderr, "gui server stopped: %v\n", err)
		return 1
	}
	return 0
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `G1 Muster %s — Post-Quantum Estate Scanner and Fixer (Apache 2.0)

Usage:
  muster <command> [flags]

Commands:
  scan          Scan declared hosts, network ranges/endpoints, and cloud accounts
  fast-scan     Fast targeted PC scan of known crypto locations (+ Windows Cert Store, or --demo)
  rollup        Combine multiple signed per-host posture records into one fleet posture record
  posture       Render a signed estate posture record (human or JSON, optional --redact)
  cbom          Export a CycloneDX 1.6 CBOM from a posture record (optional --redact, --encrypt-passphrase)
  sarif         Export a SARIF 2.1.0 report from a posture record (optional --redact, --encrypt-passphrase)
  oscal         Export OSCAL 1.1.2 Assessment Results & POA&M JSON (NIST SP 800-53 SC-8/SC-12/SC-13)
  sign          Dual-sign any artifact or SBOM using a classical key + paired .mldsa65 companion key
  verify-file   Verify a dual-signed artifact or SBOM against a public key bundle
  gate          CI/CD policy gate on exact counts and baseline regressions (exit 0=pass, 3=breach)
  decrypt       Decrypt an at-rest encrypted posture/CBOM/SARIF file (scrypt + AES-256-GCM)
  delta         Compare two posture records by SHA-256 hash
  verify        Verify a posture record in plain language
  investigate   Investigate gaps against a dual-signed remediation knowledge base
  ledger        Render the dated, evidence-backed vendor-gap ledger
  project       Render a dual-signed paper projection for selected fix classes
  fix           Propose (default) or apply confirmed fixes with snapshot/validation/rollback
  gui           Serve the embedded local web GUI (binds 127.0.0.1 only by default)
  keygen        Generate an operator Ed25519 + ML-DSA-65 signing keypair
  kb            Sign or verify an external remediation knowledge base file
  version       Print version information

%s`, Version, PrivilegePostureNotice)
}

// Main is the process entrypoint wrapper.
func Main() {
	os.Exit(Run(os.Args[1:], os.Stdout, os.Stderr))
}
