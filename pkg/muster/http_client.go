package muster

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// HTTPClient communicates with a running `muster gui` server over HTTP+JSON
// with optional Bearer token authentication.
type HTTPClient struct {
	BaseURL    string
	AuthToken  string
	HTTPClient *http.Client
}

// NewHTTPClient creates a client targeting a running G1 Muster HTTP server (e.g. http://127.0.0.1:8088).
func NewHTTPClient(baseURL, authToken string) *HTTPClient {
	return &HTTPClient{
		BaseURL:   strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		AuthToken: strings.TrimSpace(authToken),
		HTTPClient: &http.Client{
			Timeout: 60 * time.Second,
		},
	}
}

// Health verifies connectivity and signing profile on the remote G1 Muster server.
func (c *HTTPClient) Health(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	if err := c.doJSON(ctx, http.MethodGet, "/api/health", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Scan executes a declared-scope scan on the remote G1 Muster server.
func (c *HTTPClient) Scan(ctx context.Context, scope ScopeDeclaration) (*ScanResponse, error) {
	var out ScanResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/scan", map[string]any{"scope": scope}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SimulatePCFastScan triggers the simulated Windows PC Fast Scan demo endpoint.
func (c *HTTPClient) SimulatePCFastScan(ctx context.Context) (*ScanResponse, error) {
	var out ScanResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/demo/pc-fast-scan", map[string]any{}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ProposeFix requests a non-destructive diff proposal from the remote server.
func (c *HTTPClient) ProposeFix(ctx context.Context, req FixRequest) (*FixProposal, error) {
	var out FixProposal
	if err := c.doJSON(ctx, http.MethodPost, "/api/fix/propose", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Verify checks a dual-signed DSSE posture envelope on the remote server.
func (c *HTTPClient) Verify(ctx context.Context, env DSSEEnvelope) (map[string]any, error) {
	var out map[string]any
	if err := c.doJSON(ctx, http.MethodPost, "/api/verify", env, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// ExportCBOM exports a CycloneDX 1.6 CBOM JSON document from a signed posture envelope.
func (c *HTTPClient) ExportCBOM(ctx context.Context, env DSSEEnvelope) ([]byte, error) {
	return c.postRaw(ctx, "/api/cbom", env)
}

// ExportSARIF exports a SARIF 2.1.0 JSON report from a signed posture envelope.
func (c *HTTPClient) ExportSARIF(ctx context.Context, env DSSEEnvelope) ([]byte, error) {
	return c.postRaw(ctx, "/api/sarif", env)
}

// ExportOSCAL exports an OSCAL 1.1.2 Assessment Results & POA&M JSON document from a signed posture envelope.
func (c *HTTPClient) ExportOSCAL(ctx context.Context, env DSSEEnvelope) ([]byte, error) {
	return c.postRaw(ctx, "/api/oscal", env)
}

// Rollup combines multiple dual-signed per-host posture envelopes on the remote server.
func (c *HTTPClient) Rollup(ctx context.Context, estateName string, envelopes []DSSEEnvelope, verifyInputs bool) (*ScanResponse, error) {
	var out ScanResponse
	body := map[string]any{
		"estate_name": estateName,
		"envelopes":   envelopes,
		"verify":      verifyInputs,
	}
	if err := c.doJSON(ctx, http.MethodPost, "/api/rollup", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *HTTPClient) postRaw(ctx context.Context, path string, in any) ([]byte, error) {
	bodyBytes, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.AuthToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.AuthToken)
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return raw, nil
}

func (c *HTTPClient) doJSON(ctx context.Context, method, path string, in any, out any) error {
	var bodyReader io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bodyReader)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.AuthToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.AuthToken)
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}
