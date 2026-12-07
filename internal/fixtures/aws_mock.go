package fixtures

import (
	"context"
	"fmt"
	"maps"
	"sync"

	"github.com/cgilbert61/G1-Muster/internal/cloud"
	"github.com/cgilbert61/G1-Muster/internal/model"
)

// MockAWSResource models a mutable AWS resource in the Step 0 test estate fixture.
type MockAWSResource struct {
	ARN             string
	Kind            string // "alb-listener", "cloudfront", "apigw", "kms-key", "acm-cert"
	Region          string
	TLSPolicy       string
	MinTLSVersion   string
	HybridEnabled   bool
	KeySpec         string
	Origin          string
	RotationEnabled bool
	Attachment      string
	PublicCA        bool
	Issuer          string
	ExpiresAt       string
	EndpointAddress string
}

// MockAWSProvider implements cloud.Provider for deterministic testing of Steps 1-5 and Acceptance 1-11.
type MockAWSProvider struct {
	mu                 sync.Mutex
	AccountID          string
	Regions            []string
	Resources          map[string]*MockAWSResource
	FailNextValidation bool
	ValidationCalls    int
	RollbackCalls      int
	ApplyCalls         int
}

// NewMockAWSProvider creates the standard Step 0 AWS test account fixture.
func NewMockAWSProvider(disagreementEndpoint string) *MockAWSProvider {
	return &MockAWSProvider{
		AccountID: "111122223333",
		Regions:   []string{"us-east-1"},
		Resources: map[string]*MockAWSResource{
			"arn:aws:acm:us-east-1:111122223333:certificate/pub-cert-001": {
				ARN:        "arn:aws:acm:us-east-1:111122223333:certificate/pub-cert-001",
				Kind:       "acm-cert",
				Region:     "us-east-1",
				KeySpec:    "RSA_2048",
				Issuer:     "Amazon Trust Services (Public CA)",
				PublicCA:   true,
				ExpiresAt:  "2027-06-01T00:00:00Z",
				Attachment: "arn:aws:elasticloadbalancing:us-east-1:111122223333:listener/app/prod-alb/abc/def",
			},
			"arn:aws:kms:us-east-1:111122223333:key/wrap-key-001": {
				ARN:             "arn:aws:kms:us-east-1:111122223333:key/wrap-key-001",
				Kind:            "kms-key",
				Region:          "us-east-1",
				KeySpec:         "RSA_2048",
				Origin:          "AWS_KMS",
				RotationEnabled: true,
			},
			"arn:aws:elasticloadbalancing:us-east-1:111122223333:listener/app/prod-alb/abc/def": {
				ARN:           "arn:aws:elasticloadbalancing:us-east-1:111122223333:listener/app/prod-alb/abc/def",
				Kind:          "alb-listener",
				Region:        "us-east-1",
				TLSPolicy:     "ELBSecurityPolicy-TLS13-1-2-2021-06",
				MinTLSVersion: "TLSv1.2",
				HybridEnabled: false,
				Attachment:    "arn:aws:acm:us-east-1:111122223333:certificate/pub-cert-001",
			},
			"arn:aws:cloudfront::111122223333:distribution/EDFDVBD6EXAMPLE": {
				ARN:             "arn:aws:cloudfront::111122223333:distribution/EDFDVBD6EXAMPLE",
				Kind:            "cloudfront",
				Region:          "us-east-1",
				TLSPolicy:       "TLSv1.3_2025_PQ",
				MinTLSVersion:   "TLSv1.3",
				HybridEnabled:   true, // Planted disagreement: API says hybrid on, live probe says classical-only
				Attachment:      "arn:aws:acm:us-east-1:111122223333:certificate/pub-cert-001",
				EndpointAddress: disagreementEndpoint,
			},
		},
	}
}

func (m *MockAWSProvider) Name() string { return "aws" }

func (m *MockAWSProvider) RequiredWritePermissions(fixClass model.FixClass) []string {
	switch fixClass {
	case model.FixClassHybridTLS:
		return []string{
			"elasticloadbalancing:ModifyListener",
			"elasticloadbalancing:DescribeListeners",
			"cloudfront:UpdateDistribution",
			"cloudfront:GetDistributionConfig",
		}
	case model.FixClassAWSKeyCert:
		return []string{
			"kms:CreateKey",
			"kms:DescribeKey",
			"kms:UpdateAlias",
			"elasticloadbalancing:ModifyListener",
		}
	default:
		return nil
	}
}

func (m *MockAWSProvider) Inventory(_ context.Context, scope model.CloudScope) (*cloud.InventoryResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	regions := scope.Regions
	if len(regions) == 0 {
		regions = append([]string(nil), m.Regions...)
	}
	res := &cloud.InventoryResult{
		AccountID:           scope.AccountID,
		Provider:            "aws",
		RegionsScanned:      regions,
		ConfiguredEndpoints: make(map[string]cloud.ConfiguredEndpoint),
	}

	// Deterministic iteration order by fixed keys
	order := []string{
		"arn:aws:acm:us-east-1:111122223333:certificate/pub-cert-001",
		"arn:aws:kms:us-east-1:111122223333:key/wrap-key-001",
		"arn:aws:elasticloadbalancing:us-east-1:111122223333:listener/app/prod-alb/abc/def",
		"arn:aws:cloudfront::111122223333:distribution/EDFDVBD6EXAMPLE",
	}
	for _, arn := range order {
		r, ok := m.Resources[arn]
		if !ok {
			continue
		}
		switch r.Kind {
		case "acm-cert":
			res.Findings = append(res.Findings, model.Finding{
				ID:            "aws-acm-pub-cert-001",
				ScopeID:       scope.ID,
				ScopeType:     model.ScopeTypeCloud,
				Target:        r.ARN,
				Category:      "acm-cert",
				Summary:       "ACM public certificate uses RSA-2048 (no public-CA post-quantum option available)",
				Class:         model.ClassClassicalOnly,
				ExposureClass: model.ExposureForgeLater,
				Evidence: model.Evidence{
					Source:     "aws-acm",
					Algorithm:  "SHA256WithRSA",
					KeyType:    "RSA",
					KeySize:    2048,
					Issuer:     r.Issuer,
					ExpiresAt:  r.ExpiresAt,
					Attachment: r.Attachment,
					PublicCA:   r.PublicCA,
					Provider:   "aws-acm-public-ca",
				},
			})
		case "kms-key":
			res.Findings = append(res.Findings, model.Finding{
				ID:            "aws-kms-wrap-key-001",
				ScopeID:       scope.ID,
				ScopeType:     model.ScopeTypeCloud,
				Target:        r.ARN,
				Category:      "kms-key",
				Summary:       "KMS RSA-2048 key-wrapping key protects keys at rest under classical wrap",
				Class:         model.ClassClassicalOnly,
				ExposureClass: model.ExposureBreaksAtQ,
				Evidence: model.Evidence{
					Source:    "aws-kms",
					Algorithm: "RSAES_OAEP_SHA_256",
					KeyType:   "RSA",
					KeySize:   2048,
					Provider:  "aws-kms",
					Details: map[string]string{
						"key_spec": r.KeySpec,
						"origin":   r.Origin,
						"rotation": fmt.Sprintf("%t", r.RotationEnabled),
					},
				},
			})
		case "alb-listener":
			class := model.ClassClassicalOnly
			exp := model.ExposureHarvestableNow
			hybrid := r.HybridEnabled
			if hybrid {
				class = model.ClassHybrid
			}
			res.Findings = append(res.Findings, model.Finding{
				ID:            "aws-alb-listener-001",
				ScopeID:       scope.ID,
				ScopeType:     model.ScopeTypeCloud,
				Target:        r.ARN,
				Category:      "tls-termination",
				Summary:       fmt.Sprintf("ALB listener TLS policy %s (hybrid=%t)", r.TLSPolicy, r.HybridEnabled),
				Class:         class,
				ExposureClass: exp,
				Evidence: model.Evidence{
					Source:        "aws-elbv2",
					Configured:    r.TLSPolicy,
					MinTLSVersion: r.MinTLSVersion,
					HybridOffered: &hybrid,
					Attachment:    r.Attachment,
					Provider:      "aws-elbv2",
				},
			})
			res.ConfiguredEndpoints[r.ARN] = cloud.ConfiguredEndpoint{
				ResourceID:       r.ARN,
				TLSPolicy:        r.TLSPolicy,
				MinTLSVersion:    r.MinTLSVersion,
				HybridConfigured: r.HybridEnabled,
				AttachedCertARN:  r.Attachment,
			}
		case "cloudfront":
			hybrid := r.HybridEnabled
			class := model.ClassClassicalOnly
			if hybrid {
				class = model.ClassHybrid
			}
			res.Findings = append(res.Findings, model.Finding{
				ID:            "aws-cf-dist-001",
				ScopeID:       scope.ID,
				ScopeType:     model.ScopeTypeCloud,
				Target:        r.ARN,
				Category:      "tls-termination",
				Summary:       fmt.Sprintf("CloudFront distribution TLS policy %s (hybrid=%t)", r.TLSPolicy, r.HybridEnabled),
				Class:         class,
				ExposureClass: model.ExposureHarvestableNow,
				Evidence: model.Evidence{
					Source:        "aws-cloudfront",
					Configured:    r.TLSPolicy,
					MinTLSVersion: r.MinTLSVersion,
					HybridOffered: &hybrid,
					Attachment:    r.Attachment,
					Provider:      "aws-cloudfront",
				},
			})
			res.ConfiguredEndpoints[r.ARN] = cloud.ConfiguredEndpoint{
				ResourceID:       r.ARN,
				EndpointAddress:  r.EndpointAddress,
				TLSPolicy:        r.TLSPolicy,
				MinTLSVersion:    r.MinTLSVersion,
				HybridConfigured: r.HybridEnabled,
				AttachedCertARN:  r.Attachment,
			}
		}
	}
	return res, nil
}

func (m *MockAWSProvider) Propose(_ context.Context, _ model.CloudScope, req cloud.ChangeRequest) (*cloud.ChangePlan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.Resources[req.ResourceID]
	if !ok {
		return nil, fmt.Errorf("resource %q not found in mock AWS account", req.ResourceID)
	}
	targetPolicy := req.Parameters["tls_policy"]
	if targetPolicy == "" {
		targetPolicy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"
	}
	already := r.TLSPolicy == targetPolicy && r.HybridEnabled
	return &cloud.ChangePlan{
		ResourceID:          r.ARN,
		Action:              "ModifyListener:SetTLSPolicy",
		Description:         fmt.Sprintf("Update %s TLS policy from %s to %s (enabling hybrid key exchange)", r.ARN, r.TLSPolicy, targetPolicy),
		CurrentState:        map[string]any{"tls_policy": r.TLSPolicy, "hybrid_enabled": r.HybridEnabled, "min_tls_version": r.MinTLSVersion},
		ProposedState:       map[string]any{"tls_policy": targetPolicy, "hybrid_enabled": true, "min_tls_version": "TLSv1.3"},
		RequiredPermissions: m.RequiredWritePermissions(req.FixClass),
		AlreadyInPlace:      already,
	}, nil
}

func (m *MockAWSProvider) Snapshot(_ context.Context, _ model.CloudScope, req cloud.ChangeRequest) (map[string]any, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.Resources[req.ResourceID]
	if !ok {
		return nil, fmt.Errorf("resource %q not found", req.ResourceID)
	}
	snap := map[string]any{
		"resource_id":     r.ARN,
		"tls_policy":      r.TLSPolicy,
		"hybrid_enabled":  r.HybridEnabled,
		"min_tls_version": r.MinTLSVersion,
	}
	return maps.Clone(snap), nil
}

func (m *MockAWSProvider) Apply(_ context.Context, _ model.CloudScope, req cloud.ChangeRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.Resources[req.ResourceID]
	if !ok {
		return fmt.Errorf("resource %q not found", req.ResourceID)
	}
	targetPolicy := req.Parameters["tls_policy"]
	if targetPolicy == "" {
		targetPolicy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"
	}
	r.TLSPolicy = targetPolicy
	r.HybridEnabled = true
	r.MinTLSVersion = "TLSv1.3"
	m.ApplyCalls++
	return nil
}

func (m *MockAWSProvider) Validate(_ context.Context, _ model.CloudScope, req cloud.ChangeRequest) (bool, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ValidationCalls++
	if m.FailNextValidation {
		m.FailNextValidation = false
		return false, "planted validation failure: listener re-read did not confirm hybrid TLS policy in force", nil
	}
	r, ok := m.Resources[req.ResourceID]
	if !ok {
		return false, "resource missing on re-read", nil
	}
	targetPolicy := req.Parameters["tls_policy"]
	if targetPolicy == "" {
		targetPolicy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"
	}
	if r.TLSPolicy == targetPolicy && r.HybridEnabled {
		return true, fmt.Sprintf("re-read confirmed tls_policy=%s hybrid_enabled=true", r.TLSPolicy), nil
	}
	return false, fmt.Sprintf("unexpected state: tls_policy=%s hybrid_enabled=%t", r.TLSPolicy, r.HybridEnabled), nil
}

func (m *MockAWSProvider) Rollback(_ context.Context, _ model.CloudScope, req cloud.ChangeRequest, snapshot map[string]any) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.Resources[req.ResourceID]
	if !ok {
		return fmt.Errorf("resource %q not found", req.ResourceID)
	}
	if p, ok := snapshot["tls_policy"].(string); ok {
		r.TLSPolicy = p
	}
	if h, ok := snapshot["hybrid_enabled"].(bool); ok {
		r.HybridEnabled = h
	}
	if v, ok := snapshot["min_tls_version"].(string); ok {
		r.MinTLSVersion = v
	}
	m.RollbackCalls++
	return nil
}
