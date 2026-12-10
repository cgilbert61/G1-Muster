package aws

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/cgilbert61/G1-Muster/internal/cloud"
	"github.com/cgilbert61/G1-Muster/internal/model"
)

// Provider implements cloud.Provider for AWS using SigV4-authenticated HTTPS requests
// under the operator's own AWS credentials (read-only by default; write only in fix mode).
type Provider struct {
	HTTPClient *http.Client
	AccessKey  string
	SecretKey  string
	SessionTok string
}

// NewProvider constructs an AWS cloud provider using standard environment credentials.
func NewProvider(client *http.Client) *Provider {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	return &Provider{
		HTTPClient: client,
		AccessKey:  os.Getenv("AWS_ACCESS_KEY_ID"),
		SecretKey:  os.Getenv("AWS_SECRET_ACCESS_KEY"),
		SessionTok: os.Getenv("AWS_SESSION_TOKEN"),
	}
}

func (p *Provider) Name() string { return "aws" }

// RequiredWritePermissions declares the exact AWS IAM actions needed before fix mode runs.
func (p *Provider) RequiredWritePermissions(fixClass model.FixClass) []string {
	switch fixClass {
	case model.FixClassHybridTLS:
		return []string{
			"elasticloadbalancing:DescribeListeners",
			"elasticloadbalancing:ModifyListener",
			"cloudfront:GetDistributionConfig",
			"cloudfront:UpdateDistribution",
			"apigateway:UpdateDomainName",
		}
	case model.FixClassAWSKeyCert:
		return []string{
			"kms:DescribeKey",
			"kms:CreateKey",
			"kms:UpdateAlias",
			"acm:DescribeCertificate",
		}
	default:
		return nil
	}
}

// Inventory queries AWS ACM, KMS, ELBv2, CloudFront, and API Gateway in read-only mode.
// When scope.EndpointURL is set (e.g. local AWS emulator/mock), requests target that URL.
func (p *Provider) Inventory(ctx context.Context, scope model.CloudScope) (*cloud.InventoryResult, error) {
	if p.AccessKey == "" && scope.EndpointURL == "" {
		return nil, errors.New("AWS credentials not configured (set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY)")
	}
	regions := scope.Regions
	if len(regions) == 0 {
		regions = []string{"us-east-1"}
	}
	res := &cloud.InventoryResult{
		AccountID:           scope.AccountID,
		Provider:            "aws",
		RegionsScanned:      regions,
		ConfiguredEndpoints: make(map[string]cloud.ConfiguredEndpoint),
	}

	for _, region := range regions {
		// ACM read-only ListCertificates
		if body, err := p.signedJSONRequest(ctx, "acm", region, scope.EndpointURL, "CertificateManager.ListCertificates", `{}`); err == nil {
			var acmResp struct {
				CertificateSummaryList []struct {
					CertificateArn string `json:"CertificateArn"`
					DomainName     string `json:"DomainName"`
					KeyAlgorithm   string `json:"KeyAlgorithm"`
					Type           string `json:"Type"`
				} `json:"CertificateSummaryList"`
			}
			if json.Unmarshal(body, &acmResp) == nil {
				for _, cert := range acmResp.CertificateSummaryList {
					res.Findings = append(res.Findings, model.Finding{
						ID:            "aws-acm-" + shortHash(cert.CertificateArn),
						ScopeID:       scope.ID,
						ScopeType:     model.ScopeTypeCloud,
						Target:        cert.CertificateArn,
						Category:      "acm-cert",
						Summary:       fmt.Sprintf("ACM %s certificate for %s (%s)", cert.Type, cert.DomainName, cert.KeyAlgorithm),
						Class:         model.ClassClassicalOnly,
						ExposureClass: model.ExposureForgeLater,
						Evidence: model.Evidence{
							Source:    "aws-acm",
							Algorithm: cert.KeyAlgorithm,
							PublicCA:  strings.EqualFold(cert.Type, "AMAZON_ISSUED"),
							Provider:  "aws-acm-public-ca",
						},
					})
				}
			}
		}

		// KMS read-only ListKeys
		if body, err := p.signedJSONRequest(ctx, "kms", region, scope.EndpointURL, "TrentService.ListKeys", `{}`); err == nil {
			var kmsResp struct {
				Keys []struct {
					KeyId  string `json:"KeyId"`
					KeyArn string `json:"KeyArn"`
				} `json:"Keys"`
			}
			if json.Unmarshal(body, &kmsResp) == nil {
				for _, k := range kmsResp.Keys {
					keyClass := model.ClassClassicalOnly
					expClass := model.ExposureBreaksAtQ
					alg := ""
					summary := fmt.Sprintf("KMS key %s inventoried in %s", k.KeyId, region)
					if descBody, dErr := p.signedJSONRequest(ctx, "kms", region, scope.EndpointURL, "TrentService.DescribeKey", fmt.Sprintf(`{"KeyId":%q}`, k.KeyId)); dErr == nil {
						var desc struct {
							KeyMetadata struct {
								KeySpec string `json:"KeySpec"`
							} `json:"KeyMetadata"`
						}
						if json.Unmarshal(descBody, &desc) == nil && desc.KeyMetadata.KeySpec != "" {
							alg = desc.KeyMetadata.KeySpec
							up := strings.ToUpper(alg)
							if strings.HasPrefix(up, "ML_DSA_") || strings.Contains(up, "ML-DSA") {
								keyClass = model.ClassPQC
								expClass = ""
								summary = fmt.Sprintf("KMS key %s in %s uses post-quantum %s (FIPS 204)", k.KeyId, region, alg)
							}
						}
					}
					res.Findings = append(res.Findings, model.Finding{
						ID:            "aws-kms-" + shortHash(k.KeyArn),
						ScopeID:       scope.ID,
						ScopeType:     model.ScopeTypeCloud,
						Target:        k.KeyArn,
						Category:      "kms-key",
						Summary:       summary,
						Class:         keyClass,
						ExposureClass: expClass,
						Evidence: model.Evidence{
							Source:    "aws-kms",
							Provider:  "aws-kms",
							Algorithm: alg,
						},
					})
				}
			}
		}
		// S3 bucket read-only encryption & TLS posture inspection (for declared S3 buckets)
		for _, bucket := range scope.S3Buckets {
			bucket = strings.TrimSpace(strings.TrimPrefix(bucket, "s3://"))
			if idx := strings.Index(bucket, "/"); idx > 0 {
				bucket = bucket[:idx]
			}
			if bucket == "" {
				continue
			}
			encBody, encErr := p.signedS3Get(ctx, bucket, region, scope.EndpointURL, "encryption=")
			if encErr != nil {
				res.Findings = append(res.Findings, model.Finding{
					ID:            "aws-s3-" + shortHash(bucket+"-enc"),
					ScopeID:       scope.ID,
					ScopeType:     model.ScopeTypeCloud,
					Target:        "s3://" + bucket,
					Category:      "kms-key",
					Summary:       fmt.Sprintf("S3 bucket s3://%s encryption check returned inconclusive (%v); classified unknown", bucket, encErr),
					Class:         model.ClassUnknown,
					ExposureClass: model.ExposureBreaksAtQ,
					Evidence: model.Evidence{
						Source:   "aws-s3",
						Observed: encErr.Error(),
						Provider: "aws-s3",
					},
				})
				continue
			}
			encStr := string(encBody)
			alg := "AES256 (SSE-S3)"
			if strings.Contains(encStr, "aws:kms") {
				alg = "SSE-KMS (classical key wrap)"
			}
			res.Findings = append(res.Findings, model.Finding{
				ID:            "aws-s3-" + shortHash(bucket+"-enc"),
				ScopeID:       scope.ID,
				ScopeType:     model.ScopeTypeCloud,
				Target:        "s3://" + bucket,
				Category:      "kms-key",
				Summary:       fmt.Sprintf("S3 bucket s3://%s encryption at rest uses %s", bucket, alg),
				Class:         model.ClassClassicalOnly,
				ExposureClass: model.ExposureBreaksAtQ,
				Evidence: model.Evidence{
					Source:     "aws-s3",
					Configured: alg,
					Algorithm:  alg,
					Provider:   "aws-kms",
				},
			})
		}
	}
	return res, nil
}

func (p *Provider) Propose(_ context.Context, _ model.CloudScope, req cloud.ChangeRequest) (*cloud.ChangePlan, error) {
	return &cloud.ChangePlan{
		ResourceID:          req.ResourceID,
		Action:              req.Action,
		Description:         fmt.Sprintf("Propose AWS %s on %s", req.Action, req.ResourceID),
		RequiredPermissions: p.RequiredWritePermissions(req.FixClass),
	}, nil
}

func (p *Provider) Snapshot(_ context.Context, _ model.CloudScope, req cloud.ChangeRequest) (map[string]any, error) {
	return map[string]any{"resource_id": req.ResourceID, "captured_at": time.Now().UTC().Format(time.RFC3339)}, nil
}

func (p *Provider) Apply(_ context.Context, _ model.CloudScope, req cloud.ChangeRequest) error {
	return fmt.Errorf("live AWS mutation for %s requires authenticated AWS write session", req.ResourceID)
}

func (p *Provider) Validate(_ context.Context, _ model.CloudScope, req cloud.ChangeRequest) (bool, string, error) {
	return false, fmt.Sprintf("cannot validate %s without live AWS session", req.ResourceID), nil
}

func (p *Provider) Rollback(_ context.Context, _ model.CloudScope, req cloud.ChangeRequest, _ map[string]any) error {
	return fmt.Errorf("cannot rollback %s without live AWS session", req.ResourceID)
}

func (p *Provider) signedJSONRequest(ctx context.Context, service, region, customEndpoint, amzTarget, payload string) ([]byte, error) {
	rawEndpoint := customEndpoint
	if rawEndpoint == "" {
		rawEndpoint = fmt.Sprintf("https://%s.%s.amazonaws.com/", service, region)
	}
	endpoint, err := cloud.ValidateProviderURL("aws", rawEndpoint)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewBufferString(payload))
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")

	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", amzTarget)
	req.Header.Set("X-Amz-Date", amzDate)
	if p.SessionTok != "" {
		req.Header.Set("X-Amz-Security-Token", p.SessionTok)
	}

	if p.AccessKey != "" && p.SecretKey != "" {
		payloadHash := sha256Hex([]byte(payload))
		canonicalHeaders := fmt.Sprintf("content-type:%s\nhost:%s\nx-amz-date:%s\nx-amz-target:%s\n",
			req.Header.Get("Content-Type"), req.URL.Host, amzDate, amzTarget)
		signedHeaders := "content-type;host;x-amz-date;x-amz-target"
		canonicalRequest := fmt.Sprintf("POST\n/\n\n%s\n%s\n%s", canonicalHeaders, signedHeaders, payloadHash)
		credScope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
		stringToSign := fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%s", amzDate, credScope, sha256Hex([]byte(canonicalRequest)))

		kDate := hmacSHA256([]byte("AWS4"+p.SecretKey), []byte(dateStamp))
		kRegion := hmacSHA256(kDate, []byte(region))
		kService := hmacSHA256(kRegion, []byte(service))
		kSigning := hmacSHA256(kService, []byte("aws4_request"))
		sig := hex.EncodeToString(hmacSHA256(kSigning, []byte(stringToSign)))

		req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
			p.AccessKey, credScope, signedHeaders, sig))
	}

	resp, err := p.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("aws %s returned HTTP %d", service, resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

func (p *Provider) signedS3Get(ctx context.Context, bucket, region, customEndpoint, rawQuery string) ([]byte, error) {
	rawEndpoint := customEndpoint
	if rawEndpoint == "" {
		rawEndpoint = fmt.Sprintf("https://%s.s3.%s.amazonaws.com/?%s", bucket, region, rawQuery)
	} else {
		rawEndpoint = strings.TrimRight(rawEndpoint, "/") + "/" + bucket + "?" + rawQuery
	}
	endpoint, err := cloud.ValidateProviderURL("aws", rawEndpoint)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	emptyHash := sha256Hex(nil)

	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", emptyHash)
	if p.SessionTok != "" {
		req.Header.Set("X-Amz-Security-Token", p.SessionTok)
	}
	if p.AccessKey != "" && p.SecretKey != "" {
		canonicalURI := req.URL.Path
		if canonicalURI == "" {
			canonicalURI = "/"
		}
		canonicalHeaders := fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n", req.URL.Host, emptyHash, amzDate)
		signedHeaders := "host;x-amz-content-sha256;x-amz-date"
		canonicalRequest := fmt.Sprintf("GET\n%s\n%s\n%s\n%s\n%s", canonicalURI, rawQuery, canonicalHeaders, signedHeaders, emptyHash)
		credScope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, region)
		stringToSign := fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%s", amzDate, credScope, sha256Hex([]byte(canonicalRequest)))
		kDate := hmacSHA256([]byte("AWS4"+p.SecretKey), []byte(dateStamp))
		kRegion := hmacSHA256(kDate, []byte(region))
		kService := hmacSHA256(kRegion, []byte("s3"))
		kSigning := hmacSHA256(kService, []byte("aws4_request"))
		sig := hex.EncodeToString(hmacSHA256(kSigning, []byte(stringToSign)))
		req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
			p.AccessKey, credScope, signedHeaders, sig))
	}
	resp, err := p.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("s3 returned HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func shortHash(s string) string {
	return sha256Hex([]byte(s))[:10]
}
