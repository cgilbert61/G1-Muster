package model

import (
	"time"
)

// DSSE payload types for G1 Muster records.
const (
	PayloadTypeComponent  = "application/vnd.g1163rt.muster.component.v1+json"
	PayloadTypePosture    = "application/vnd.g1163rt.muster.posture.v1+json"
	PayloadTypeFix        = "application/vnd.g1163rt.muster.fix.v1+json"
	PayloadTypeProjection = "application/vnd.g1163rt.muster.projection.v1+json"
	PayloadTypeKB         = "application/vnd.g1163rt.muster.kb.v1+json"
)

// CryptoClass classifies each cryptographic item in the estate.
type CryptoClass string

const (
	ClassPQC           CryptoClass = "pqc"
	ClassHybrid        CryptoClass = "hybrid"
	ClassClassicalOnly CryptoClass = "classical-only"
	ClassUnknown       CryptoClass = "unknown"
)

// ExposureClass categorizes the quantum-era risk window for every non-pqc item.
type ExposureClass string

const (
	ExposureHarvestableNow ExposureClass = "harvestable-now"
	ExposureForgeLater     ExposureClass = "forge-later"
	ExposureBreaksAtQ      ExposureClass = "breaks-at-q"
)

// LatencyClass categorizes the deterministic post-quantum TLS handshake size/RTT impact.
type LatencyClass string

const (
	LatencyNone          LatencyClass = "LATENCY-NONE"
	LatencyPlusOneRTT    LatencyClass = "LATENCY-PLUS-ONE-RTT"
	LatencyChainOversize LatencyClass = "LATENCY-CHAIN-OVERSIZE"
)

// HandshakeLatencyEstimate captures a deterministic, offline estimate of TLS handshake
// byte growth and RTT impact under post-quantum ML-DSA certificate chains and hybrid X25519MLKEM768.
type HandshakeLatencyEstimate struct {
	Basis                      string         `json:"basis"`                                // "measured" or "declared"
	ParameterSet               string         `json:"parameter_set"`                        // "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"
	ChainDepth                 int            `json:"chain_depth"`                          // certificates in chain
	CurrentChainBytes          int            `json:"current_chain_bytes"`                  // sum of raw DER cert bytes
	ProjectedChainBytes        int            `json:"projected_chain_bytes"`                // projected cert chain bytes under target ML-DSA parameter set
	ClientKeyShareDeltaBytes   int            `json:"client_key_share_delta_bytes"`         // +1184 B for hybrid X25519MLKEM768 client key share
	ServerKeyShareBytes        int            `json:"server_key_share_bytes"`               // 1120 B for hybrid X25519MLKEM768 server key share
	HandshakeOverheadBytes     int            `json:"handshake_overhead_bytes"`             // deterministic TLS 1.3 server flight framing overhead
	ProjectedServerFlightBytes int            `json:"projected_server_flight_bytes"`        // projected_chain_bytes + server_key_share_bytes + handshake_overhead_bytes
	ICWBytes                   int            `json:"icw_bytes"`                            // Initial Congestion Window (default 14600 B = 10 * 1460 B MSS)
	AddedRTTs                  int            `json:"added_rtts"`                           // 0 or 1 (primary latency metric)
	RTTClass                   LatencyClass   `json:"rtt_class"`                            // LATENCY-NONE or LATENCY-PLUS-ONE-RTT
	Classes                    []LatencyClass `json:"classes"`                              // [RTTClass], plus LATENCY-CHAIN-OVERSIZE if projected_chain_bytes > 65536
	ChainOversize              bool           `json:"chain_oversize"`                       // true if projected_chain_bytes > 65536 B (64 KB)
	MeasuredRTTMs              *float64       `json:"measured_rtt_ms,omitempty"`            // present ONLY when live-probed
	EstimatedAddedMs           *float64       `json:"estimated_added_ms,omitempty"`         // present ONLY when MeasuredRTTMs != nil (added_rtts * measured_rtt_ms)
}

// LatencyCounts tracks exact TLS endpoint/config counts by handshake latency class.
// No scores, grades, or averages — exact counts only.
type LatencyCounts struct {
	None          int `json:"latency_none"`
	PlusOneRTT    int `json:"latency_plus_one_rtt"`
	ChainOversize int `json:"latency_chain_oversize"`
}

// Verdict categorizes the remediation investigation result for a gap.
type Verdict string

const (
	VerdictFixableHere      Verdict = "fixable-here"
	VerdictFixableByUpgrade Verdict = "fixable-by-upgrade"
	VerdictProvidersMove    Verdict = "providers-move"
	VerdictNoKnownPath      Verdict = "no-known-path"
)

// FixClass names one of the five supported remediation fix classes.
type FixClass string

const (
	FixClassKeyPairing   FixClass = "key-pairing"
	FixClassLocalCA      FixClass = "local-ca"
	FixClassHybridTLS    FixClass = "hybrid-tls"
	FixClassSSHHybridKEX FixClass = "ssh-hybrid-kex"
	FixClassAWSKeyCert   FixClass = "aws-key-cert"
)

// FixOutcome captures the explicit result of applying a fix.
type FixOutcome string

const (
	FixOutcomeProposed       FixOutcome = "proposed"
	FixOutcomeApplied        FixOutcome = "applied"
	FixOutcomeWrittenNotLive FixOutcome = "written-not-live"
	FixOutcomeAlreadyInPlace FixOutcome = "already-in-place"
	FixOutcomeFailed         FixOutcome = "failed"
)

// ScopeType identifies the category of a declared scope.
type ScopeType string

const (
	ScopeTypeHost      ScopeType = "host"
	ScopeTypeNetwork   ScopeType = "network"
	ScopeTypeCloud     ScopeType = "cloud"
	ScopeTypeContainer ScopeType = "container"
)

// ContainerScope declares a single local Docker container to inspect across standard
// Linux crypto paths (/etc/ssl, /etc/pki, /etc/ssh, /etc/nginx, /var/lib/postgresql)
// without requiring SSH inside the container.
type ContainerScope struct {
	ID    string   `json:"id" yaml:"id"`
	Name  string   `json:"name" yaml:"name"`
	Paths []string `json:"paths,omitempty" yaml:"paths,omitempty"`
}

// ScopeDeclaration explicitly enumerates every asset the operator authorizes Muster to touch.
// Own estate only: no undeclared discovery or ambient scanning exists.
type ScopeDeclaration struct {
	EstateName string           `json:"estate_name" yaml:"estate_name"`
	DeclaredBy string           `json:"declared_by,omitempty" yaml:"declared_by,omitempty"`
	DeclaredAt string           `json:"declared_at,omitempty" yaml:"declared_at,omitempty"`
	Hosts      []HostScope      `json:"hosts,omitempty" yaml:"hosts,omitempty"`
	Networks   []NetworkScope   `json:"networks,omitempty" yaml:"networks,omitempty"`
	Clouds            []CloudScope     `json:"clouds,omitempty" yaml:"clouds,omitempty"`
	Containers        []ContainerScope `json:"containers,omitempty" yaml:"containers,omitempty"`
	Unscoped          []string         `json:"never_declared,omitempty" yaml:"never_declared,omitempty"`
	ICWBytes          int              `json:"icw_bytes,omitempty" yaml:"icw_bytes,omitempty"`                     // Initial Congestion Window in bytes (default 14600)
	MLDSAParameterSet string           `json:"mldsa_parameter_set,omitempty" yaml:"mldsa_parameter_set,omitempty"` // "ML-DSA-44", "ML-DSA-65" (default), or "ML-DSA-87"
}

// HostScope declares a single Linux host for agentless SSH or local on-host inspection.
type HostScope struct {
	ID            string   `json:"id" yaml:"id"`
	Address       string   `json:"address,omitempty" yaml:"address,omitempty"` // host:port for SSH
	SSHUser       string   `json:"ssh_user,omitempty" yaml:"ssh_user,omitempty"`
	SSHKeyPath    string   `json:"ssh_key_path,omitempty" yaml:"ssh_key_path,omitempty"`
	LocalRoot     string   `json:"local_root,omitempty" yaml:"local_root,omitempty"` // on-host or mounted path
	ConfigPaths   []string `json:"config_paths,omitempty" yaml:"config_paths,omitempty"`
	CertPaths     []string `json:"cert_paths,omitempty" yaml:"cert_paths,omitempty"`
	SigningKeys   []string `json:"signing_keys,omitempty" yaml:"signing_keys,omitempty"`
	SkipDirs         []string `json:"skip_dirs,omitempty" yaml:"skip_dirs,omitempty"`
	OnlyDirs         []string `json:"only_dirs,omitempty" yaml:"only_dirs,omitempty"`
	ScanMode         string   `json:"scan_mode,omitempty" yaml:"scan_mode,omitempty"`                   // "targeted" (known crypto locations) or "full" (recursive walk; default when unset)
	IncludeCertStore bool     `json:"include_cert_store,omitempty" yaml:"include_cert_store,omitempty"` // inspect Windows OS certificate stores (CurrentUser\My, LocalMachine\My/Root/CA)
	ExtraDirs        []string `json:"extra_dirs,omitempty" yaml:"extra_dirs,omitempty"`                 // additional directories to inspect in targeted mode
	OpenSSLCmd       string            `json:"-" yaml:"-"` // internal test override only; never accepted over HTTP/JSON
	SSHCmd           string            `json:"-" yaml:"-"` // internal test override only; never accepted over HTTP/JSON
	ValidatorCmds    map[string]string `json:"-" yaml:"-"` // internal test override only; never accepted over HTTP/JSON
}

// NetworkScope declares a CIDR range or explicit endpoint list to probe.
type NetworkScope struct {
	ID        string           `json:"id" yaml:"id"`
	CIDRs     []string         `json:"cidrs,omitempty" yaml:"cidrs,omitempty"`
	Endpoints []EndpointTarget `json:"endpoints,omitempty" yaml:"endpoints,omitempty"`
}

// EndpointTarget is an explicit host:port and protocol (tls or ssh) declared for probing.
type EndpointTarget struct {
	ID       string `json:"id" yaml:"id"`
	Address  string `json:"address" yaml:"address"` // host:port
	Protocol string `json:"protocol" yaml:"protocol"` // "tls" or "ssh"
	SNI      string `json:"sni,omitempty" yaml:"sni,omitempty"`
	LinkedTo string `json:"linked_to,omitempty" yaml:"linked_to,omitempty"` // optional resource ID for config-vs-observed reconciliation
}

// CloudScope declares a single cloud account and region set.
type CloudScope struct {
	ID          string   `json:"id" yaml:"id"`
	Provider    string   `json:"provider" yaml:"provider"` // "aws" in v1
	AccountID   string   `json:"account_id" yaml:"account_id"`
	Regions     []string `json:"regions,omitempty" yaml:"regions,omitempty"` // empty = all readable regions
	S3Buckets   []string `json:"s3_buckets,omitempty" yaml:"s3_buckets,omitempty"`
	Profile     string   `json:"profile,omitempty" yaml:"profile,omitempty"`
	EndpointURL string   `json:"endpoint_url,omitempty" yaml:"endpoint_url,omitempty"` // optional custom/fixture endpoint
}

// Evidence captures verifiable proof for a finding.
type Evidence struct {
	Source           string            `json:"source"` // "tls-probe", "ssh-probe", "host-config", "host-cert", "aws-acm", "aws-kms", "aws-elbv2", "aws-cloudfront", "aws-apigw"
	Observed         string            `json:"observed,omitempty"`
	Configured       string            `json:"configured,omitempty"`
	Algorithm        string            `json:"algorithm,omitempty"`
	KeyType          string            `json:"key_type,omitempty"`
	KeySize          int               `json:"key_size,omitempty"`
	KEXGroup         string            `json:"kex_group,omitempty"`
	HybridOffered    *bool             `json:"hybrid_offered,omitempty"`
	HybridNegotiated *bool             `json:"hybrid_negotiated,omitempty"`
	MinTLSVersion    string            `json:"min_tls_version,omitempty"`
	Issuer           string            `json:"issuer,omitempty"`
	ExpiresAt        string            `json:"expires_at,omitempty"`
	Attachment       string            `json:"attachment,omitempty"`
	StackCapability  string            `json:"stack_capability,omitempty"`
	PublicCA         bool              `json:"public_ca,omitempty"`
	Provider         string            `json:"provider,omitempty"`
	Details          map[string]string `json:"details,omitempty"`
}

// Finding represents one inventoried or probed cryptographic item.
type Finding struct {
	ID               string                    `json:"id"`
	ScopeID          string                    `json:"scope_id"`
	ScopeType        ScopeType                 `json:"scope_type"`
	Target           string                    `json:"target"`
	Category         string                    `json:"category"` // "tls-endpoint", "ssh-endpoint", "tls-config", "sshd-config", "certificate", "signing-key", "kms-key", "acm-cert", "tls-termination"
	Summary          string                    `json:"summary"`
	Class            CryptoClass               `json:"class"`
	ExposureClass    ExposureClass             `json:"exposure_class,omitempty"` // present whenever Class != ClassPQC
	Evidence         Evidence                  `json:"evidence"`
	HandshakeLatency *HandshakeLatencyEstimate `json:"handshake_latency,omitempty"`
}

// DisagreementFinding records a divergence between as-configured and as-observed pictures.
type DisagreementFinding struct {
	ID         string `json:"id"`
	ScopeID    string `json:"scope_id"`
	Target     string `json:"target"`
	Configured string `json:"configured"`
	Observed   string `json:"observed"`
	Summary    string `json:"summary"`
}

// ClassCounts tracks exact item counts per cryptographic class. No scores, grades, or percentages.
type ClassCounts struct {
	PQC           int `json:"pqc"`
	Hybrid        int `json:"hybrid"`
	ClassicalOnly int `json:"classical_only"`
	Unknown       int `json:"unknown"`
}

// ExposureCounts tracks exact item counts per exposure class.
type ExposureCounts struct {
	HarvestableNow int `json:"harvestable_now"`
	ForgeLater     int `json:"forge_later"`
	BreaksAtQ      int `json:"breaks_at_q"`
}

// ComponentPayload is the signed payload of a per-scope component record.
type ComponentPayload struct {
	SchemaVersion  string                `json:"schema_version"`
	SigningProfile string                `json:"signing_profile"`
	RecordID       string                `json:"record_id"`
	EstateName     string                `json:"estate_name"`
	ScopeID        string                `json:"scope_id"`
	ScopeType      ScopeType             `json:"scope_type"`
	ScannedAt      string                `json:"scanned_at"`
	Reachable      bool                  `json:"reachable"`
	UnreachableMsg string                `json:"unreachable_reason,omitempty"`
	Findings       []Finding             `json:"findings"`
	Disagreements  []DisagreementFinding `json:"disagreements,omitempty"`
	Counts         ClassCounts           `json:"counts"`
	ExposureCounts ExposureCounts        `json:"exposure_counts"`
	LatencyCounts  LatencyCounts         `json:"latency_counts,omitempty"`
}

// ComponentRef links an estate posture record to a signed component record by SHA-256 hash.
type ComponentRef struct {
	ScopeID   string    `json:"scope_id"`
	ScopeType ScopeType `json:"scope_type"`
	RecordID  string    `json:"record_id"`
	SHA256    string    `json:"sha256"`
	Reachable bool      `json:"reachable"`
}

// CoverageStatement is embedded inside the signed posture payload so a partial scan
// can never be misread as a whole-estate verdict.
type CoverageStatement struct {
	Scanned               []string `json:"scanned"`
	DeclaredButNotReached []string `json:"declared_but_not_reached"`
	NeverDeclared         []string `json:"never_declared"`
	RegionsScanned        []string `json:"regions_scanned,omitempty"`
	SkippedDirs           []string `json:"skipped_dirs,omitempty"`
	ScanMode              string   `json:"scan_mode,omitempty"`
	TargetedPaths         []string `json:"targeted_paths,omitempty"`
	CertStoresScanned     []string `json:"cert_stores_scanned,omitempty"`
}

// PosturePayload is the signed payload of an estate posture record.
type PosturePayload struct {
	SchemaVersion  string                `json:"schema_version"`
	SigningProfile string                `json:"signing_profile"`
	RecordID       string                `json:"record_id"`
	EstateName     string                `json:"estate_name"`
	IssuedAt       string                `json:"issued_at"`
	ExpiresAt      string                `json:"expires_at"`
	Coverage       CoverageStatement     `json:"coverage_statement"`
	Components     []ComponentRef        `json:"components"`
	Findings       []Finding             `json:"findings"`
	Disagreements  []DisagreementFinding `json:"disagreements,omitempty"`
	Counts         ClassCounts           `json:"counts"`
	ExposureCounts ExposureCounts        `json:"exposure_counts"`
	LatencyCounts  LatencyCounts         `json:"latency_counts,omitempty"`
	PrivilegeNote  string                `json:"privilege_posture,omitempty"`
}

// InvestigationItem attaches a KB-backed remediation verdict to a non-pqc finding.
type InvestigationItem struct {
	FindingID      string        `json:"finding_id"`
	ScopeID        string        `json:"scope_id"`
	Target         string        `json:"target"`
	Class          CryptoClass   `json:"class"`
	ExposureClass  ExposureClass `json:"exposure_class,omitempty"`
	Verdict        Verdict       `json:"verdict"`
	FixClass       FixClass      `json:"fix_class,omitempty"`
	UpgradeTarget  string        `json:"upgrade_target,omitempty"`
	Provider       string        `json:"provider,omitempty"`
	Guidance       string        `json:"guidance"`
	KBEntryID      string        `json:"kb_entry_id,omitempty"`
	AsOf           string        `json:"as_of,omitempty"`
	Source         string        `json:"source,omitempty"`
}

// ProjectionPayload is a dual-signed paper projection marked explicitly as a projection.
type ProjectionPayload struct {
	SchemaVersion         string         `json:"schema_version"`
	SigningProfile        string         `json:"signing_profile"`
	IsProjection          bool           `json:"is_projection"`
	ProjectionNotice      string         `json:"projection_notice"`
	RecordID              string         `json:"record_id"`
	BasePostureHash       string         `json:"base_posture_sha256"`
	ProjectedAt           string         `json:"projected_at"`
	SelectedFixClasses    []FixClass     `json:"selected_fix_classes"`
	ProjectedFindings     []Finding      `json:"projected_findings"`
	ProjectedCounts       ClassCounts    `json:"projected_counts"`
	ProjectedExposure     ExposureCounts `json:"projected_exposure_counts"`
	ResolvedFindingIDs    []string       `json:"resolved_finding_ids"`
	UnchangedFindingIDs   []string       `json:"unchanged_finding_ids"`
}

// ConfirmationRecord captures explicit operator confirmation for CLI/GUI parity.
type ConfirmationRecord struct {
	Confirmed   bool   `json:"confirmed"`
	Channel     string `json:"channel"` // "cli" or "gui"
	Operator    string `json:"operator,omitempty"`
	ConfirmedAt string `json:"confirmed_at"`
	ScopeID     string `json:"scope_id"`
	FixClass    string `json:"fix_class"`
}

// ValidationResult captures pre- and post-change validation outcomes.
type ValidationResult struct {
	PreCheckPassed  bool   `json:"pre_check_passed"`
	PreCheckOutput  string `json:"pre_check_output,omitempty"`
	PostCheckPassed bool   `json:"post_check_passed"`
	PostCheckOutput string `json:"post_check_output,omitempty"`
	RolledBack      bool   `json:"rolled_back"`
	RollbackNote    string `json:"rollback_note,omitempty"`
}

// FixPayload is the signed payload of a fix record, hash-linked to the remediated posture record.
type FixPayload struct {
	SchemaVersion      string             `json:"schema_version"`
	SigningProfile     string             `json:"signing_profile"`
	RecordID           string             `json:"record_id"`
	PostureHash        string             `json:"posture_sha256"`
	ScopeID            string             `json:"scope_id"`
	ScopeType          ScopeType          `json:"scope_type"`
	FixClass           FixClass           `json:"fix_class"`
	Target             string             `json:"target"`
	Outcome            FixOutcome         `json:"outcome"`
	Summary            string             `json:"summary"`
	BeforeState        string             `json:"before_state"`
	AfterState         string             `json:"after_state"`
	Diff               string             `json:"diff"`
	BackupPath         string             `json:"backup_path,omitempty"`
	CloudSnapshot      map[string]any     `json:"cloud_snapshot,omitempty"`
	Confirmation       ConfirmationRecord `json:"confirmation"`
	Validation         ValidationResult   `json:"validation"`
	ReloadCommand      string             `json:"reload_command,omitempty"`
	TrustDistribution  string             `json:"trust_distribution,omitempty"` // "operator-managed" for local-ca
	RevocationPolicy   string             `json:"revocation_policy,omitempty"`
	DualRootMapping    map[string]string  `json:"dual_root_mapping,omitempty"`
	RequiredIAMPerms   []string           `json:"required_iam_permissions,omitempty"`
	Notes              []string           `json:"notes,omitempty"`
	RecordedAt         string             `json:"recorded_at"`
}

// KBEntry is a single dated, sourced entry in the external remediation knowledge base.
type KBEntry struct {
	ID            string   `json:"id"`
	Topic         string   `json:"topic"` // "cnsa2", "nist-pqc", "openssl", "openssh", "aws", "public-ca"
	MatchCategory string   `json:"match_category,omitempty"`
	MatchProvider string   `json:"match_provider,omitempty"`
	MatchPattern  string   `json:"match_pattern,omitempty"`
	Verdict       Verdict  `json:"verdict,omitempty"`
	FixClass      FixClass `json:"fix_class,omitempty"`
	UpgradeTarget string   `json:"upgrade_target,omitempty"`
	Provider      string   `json:"provider,omitempty"`
	Summary       string   `json:"summary"`
	Guidance      string   `json:"guidance"`
	AsOf          string   `json:"as_of"`  // YYYY-MM-DD
	Source        string   `json:"source"` // standard, vendor doc, or release note
}

// KBPayload is the signed payload of the external publisher-signed remediation knowledge base.
type KBPayload struct {
	SchemaVersion  string    `json:"schema_version"`
	SigningProfile string    `json:"signing_profile"`
	KBVersion      string    `json:"kb_version"`
	Publisher      string    `json:"publisher"`
	PublishedAt    string    `json:"published_at"` // RFC3339
	Entries        []KBEntry `json:"entries"`
}

// DefaultPostureExpiry returns the default 30-day posture validity duration.
func DefaultPostureExpiry() time.Duration {
	return 30 * 24 * time.Hour
}
