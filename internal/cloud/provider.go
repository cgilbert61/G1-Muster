package cloud

import (
	"context"

	"github.com/cgilbert61/G1-Muster/internal/model"
)

// InventoryResult holds the read-only cryptographic inventory returned by a cloud provider.
type InventoryResult struct {
	AccountID      string
	Provider       string
	RegionsScanned []string
	Findings       []model.Finding
	// ConfiguredEndpoints maps a resource/endpoint ID to its API-configured TLS stance
	// so the reconciler can detect configured-vs-observed disagreements.
	ConfiguredEndpoints map[string]ConfiguredEndpoint
}

// ConfiguredEndpoint describes what a cloud API reports as configured for a live TLS endpoint.
type ConfiguredEndpoint struct {
	ResourceID       string
	EndpointAddress  string
	TLSPolicy        string
	MinTLSVersion    string
	HybridConfigured bool
	AttachedCertARN  string
}

// ChangeRequest describes a cloud mutation to propose, snapshot, apply, validate, or roll back.
type ChangeRequest struct {
	AccountID  string
	Region     string
	ResourceID string
	FixClass   model.FixClass
	Action     string
	Parameters map[string]string
}

// ChangePlan is the non-destructive proposal rendered before operator confirmation.
type ChangePlan struct {
	ResourceID          string
	Action              string
	Description         string
	CurrentState        map[string]any
	ProposedState       map[string]any
	RequiredPermissions []string
	AlreadyInPlace      bool
}

// Provider is the cloud provider abstraction implemented by AWS in v1
// and by Azure/GCP in phase 2 without altering the core engine.
type Provider interface {
	Name() string
	// Inventory performs read-only cryptographic discovery for the declared account scope.
	Inventory(ctx context.Context, scope model.CloudScope) (*InventoryResult, error)
	// RequiredWritePermissions lists the exact IAM permissions needed for a fix class before running.
	RequiredWritePermissions(fixClass model.FixClass) []string
	// Propose computes a non-destructive change plan from live read-only state.
	Propose(ctx context.Context, scope model.CloudScope, req ChangeRequest) (*ChangePlan, error)
	// Snapshot captures authoritative prior state from the cloud API before mutation.
	Snapshot(ctx context.Context, scope model.CloudScope, req ChangeRequest) (map[string]any, error)
	// Apply mutates the cloud resource after explicit operator confirmation.
	Apply(ctx context.Context, scope model.CloudScope, req ChangeRequest) error
	// Validate re-reads the cloud resource state to verify the change is in force.
	Validate(ctx context.Context, scope model.CloudScope, req ChangeRequest) (bool, string, error)
	// Rollback re-applies the previously captured API snapshot on validation failure.
	Rollback(ctx context.Context, scope model.CloudScope, req ChangeRequest, snapshot map[string]any) error
}
