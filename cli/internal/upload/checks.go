package upload

import (
	"context"
	"encoding/json"
	"net/http"
)

// The scheduled checks (`leuchtfeuer daily`, `leuchtfeuer dast run`) and failed pipelines
// (`leuchtfeuer report-failure`) report to these CI endpoints with the repository's CI token.

// OutdatedPackage is one outdated dependency of POST /ci/dependencies.
type OutdatedPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Current   string `json:"current"`
	Latest    string `json:"latest"`
	Manifest  string `json:"manifest"`
}

// DependenciesRequest is POST /api/v1/ci/dependencies: the repository's outdated dependencies (an
// empty list says none are left) and the held ones, whose newer releases an active dependency hold
// keeps out (Latest: the newest release found, regardless of the hold's ceiling).
type DependenciesRequest struct {
	Branch    *string           `json:"branch"`
	CommitSHA *string           `json:"commit_sha"`
	Packages  []OutdatedPackage `json:"packages"`
	Held      []OutdatedPackage `json:"held"`
}

// DependenciesResponse is the answer of POST /ci/dependencies.
type DependenciesResponse struct {
	Outdated int        `json:"outdated"`
	Held     int        `json:"held"`
	Events   []EventRef `json:"events"`
}

// VulnerabilitiesRequest is POST /api/v1/ci/vulnerabilities: Grype JSON for an SBOM the server has.
// Exactly one of ImageDigest, ReleaseImageID and ScanID names it.
type VulnerabilitiesRequest struct {
	ImageDigest    *string         `json:"image_digest,omitempty"`
	ReleaseImageID *string         `json:"release_image_id,omitempty"`
	ScanID         *string         `json:"scan_id,omitempty"`
	Grype          json.RawMessage `json:"grype"`
}

// VulnerabilitiesResponse is the answer of POST /ci/vulnerabilities.
type VulnerabilitiesResponse struct {
	Matches int        `json:"matches"`
	New     int        `json:"new"`
	Events  []EventRef `json:"events"`
}

// FailedJob is one failed job of a pipeline.
type FailedJob struct {
	Name    string `json:"name"`
	Status  string `json:"status"`
	URL     string `json:"url"`
	LogTail string `json:"log_tail"`
	// AllowFailure is the CI system's mark that the job may fail (GitLab allow_failure); nil lets
	// the server read it from the CI file. Leuchtfeuer's own jobs count either way.
	AllowFailure *bool `json:"allow_failure,omitempty"`
}

// FailureRequest is POST /api/v1/ci/failures: a failed pipeline.
type FailureRequest struct {
	System       string      `json:"system"`
	Branch       string      `json:"branch"`
	CommitSHA    *string     `json:"commit_sha"`
	PipelineID   *string     `json:"pipeline_id"`
	PipelineURL  *string     `json:"pipeline_url"`
	CIPath       *string     `json:"ci_path"`
	CIContent    *string     `json:"ci_content"`
	ScanReceived bool        `json:"scan_received"`
	Jobs         []FailedJob `json:"jobs"`
}

// JobDiagnosis is the server's diagnosis of a failed job.
type JobDiagnosis struct {
	Name   string `json:"name"`
	Job    string `json:"job"`
	Role   string `json:"role"`
	Cause  string `json:"cause"`
	Detail string `json:"detail"`
	Fix    string `json:"fix"`
}

// FailureResponse is the answer of POST /ci/failures.
type FailureResponse struct {
	Diagnosis []JobDiagnosis `json:"diagnosis"`
	Events    []EventRef     `json:"events"`
}

// DASTRun is one SARIF run of a dynamic test, as uploads carry it.
type DASTRun struct {
	Tool     string          `json:"tool"`
	Category string          `json:"category"`
	SARIF    json.RawMessage `json:"sarif"`
}

// DASTRequest is POST /api/v1/ci/dast: the scheduled dynamic test of the staging target.
type DASTRequest struct {
	TargetURL string    `json:"target_url"`
	Branch    string    `json:"branch"`
	CommitSHA string    `json:"commit_sha"`
	Modes     []string  `json:"modes"`
	Runs      []DASTRun `json:"runs"`
}

// DASTResponse is the answer of POST /ci/dast.
type DASTResponse struct {
	ScanID   string     `json:"scan_id"`
	NewCount int        `json:"new_count"`
	Events   []EventRef `json:"events"`
}

// PipelineCheckRequest is POST /api/v1/ci/pipeline-check: the committed CI file and .leuchtfeuer.yml
// of the branch the pipeline runs on (nil: the file does not exist).
type PipelineCheckRequest struct {
	System        string   `json:"system"`
	CIPath        *string  `json:"ci_path"`
	CIContent     *string  `json:"ci_content"`
	ConfigContent *string  `json:"config_content"`
	Languages     []string `json:"languages,omitempty"`
}

// PipelineDifference is one way a Leuchtfeuer job differs from the standard one.
type PipelineDifference struct {
	Job      string   `json:"job"`
	Kind     string   `json:"kind"`
	Tools    []string `json:"tools"`
	Expected string   `json:"expected"`
	Actual   string   `json:"actual"`
}

// PipelineCheckResponse is the answer of POST /ci/pipeline-check: current, adapted, outdated, missing
// or unknown; outdated and missing raise pipeline_standard.
type PipelineCheckResponse struct {
	State       string               `json:"state"`
	CIPath      *string              `json:"ci_path"`
	Differences []PipelineDifference `json:"differences"`
	Error       string               `json:"error"`
	Diff        string               `json:"diff"`
	Events      []EventRef           `json:"events"`
}

// CheckPipeline calls POST /api/v1/ci/pipeline-check.
func (c *Client) CheckPipeline(ctx context.Context, req *PipelineCheckRequest) (*PipelineCheckResponse, error) {
	var r PipelineCheckResponse
	return &r, c.do(ctx, http.MethodPost, "/api/v1/ci/pipeline-check", req, true, &r)
}

// BranchesRequest is POST /api/v1/ci/branches: the branches that live.
type BranchesRequest struct {
	Branches []string `json:"branches"`
}

// BranchesResponse is the answer of POST /ci/branches.
type BranchesResponse struct {
	Closed int `json:"closed"`
}

// ReportBranches calls POST /api/v1/ci/branches.
func (c *Client) ReportBranches(ctx context.Context, req *BranchesRequest) (*BranchesResponse, error) {
	var r BranchesResponse
	return &r, c.do(ctx, http.MethodPost, "/api/v1/ci/branches", req, true, &r)
}

// ReportDependencies calls POST /api/v1/ci/dependencies.
func (c *Client) ReportDependencies(ctx context.Context, req *DependenciesRequest) (*DependenciesResponse, error) {
	var r DependenciesResponse
	return &r, c.do(ctx, http.MethodPost, "/api/v1/ci/dependencies", req, true, &r)
}

// ReportVulnerabilities calls POST /api/v1/ci/vulnerabilities.
func (c *Client) ReportVulnerabilities(ctx context.Context, req *VulnerabilitiesRequest) (*VulnerabilitiesResponse, error) {
	var r VulnerabilitiesResponse
	return &r, c.do(ctx, http.MethodPost, "/api/v1/ci/vulnerabilities", req, true, &r)
}

// ReportFailure calls POST /api/v1/ci/failures.
func (c *Client) ReportFailure(ctx context.Context, req *FailureRequest) (*FailureResponse, error) {
	var r FailureResponse
	return &r, c.do(ctx, http.MethodPost, "/api/v1/ci/failures", req, true, &r)
}

// ReportDAST calls POST /api/v1/ci/dast.
func (c *Client) ReportDAST(ctx context.Context, req *DASTRequest) (*DASTResponse, error) {
	var r DASTResponse
	return &r, c.do(ctx, http.MethodPost, "/api/v1/ci/dast", req, true, &r)
}
