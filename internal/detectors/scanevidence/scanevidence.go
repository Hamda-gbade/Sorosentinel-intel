// Package scanevidence turns ScanReport JSON (emitted by the sandboxed Scan
// job, conforming to schemas/jsonschema/ScanReport.json) into stored evidence
// and triggers verdict recomputation (PRD I-7, ARCHITECTURE §4.2).
//
// Invariants enforced:
//   - Strict validation: unknown fields and schema violations reject loud.
//   - Deterministic and pure: as_of is injected by caller; no wall clock calls.
//   - Level caps: informational indicators never raise a level alone (stay unknown);
//     non-informational indicators cap at suspicious (automated ceiling).
//   - Evidence before verdict: stores evidence rows before recomputing verdicts.
package scanevidence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/detectors"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/evidence"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/signal"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/verdict"
)

const (
	Detector = evidence.DetectorContractScan // "D-CONTRACT-SCAN"
	Class    = evidence.ClassScan            // "scan"
	Category = "contract_wasm_scan"

	SourceName = "scan.cli"
)

// knownIndicators maps every recognized scan indicator code to whether Intel
// treats it as informational. Intel determines indicator classifications
// independently of untrusted scan report claims. Unknown indicator codes are
// rejected. Unexported so no caller can reclassify an indicator at run time.
var knownIndicators = map[string]bool{
	"S-UPGRADEABLE":       true,
	"S-CREATES-CONTRACTS": true,
	"S-CROSS-CALL":        true,
	"S-NO-SPEC":           true,
	"S-OLD-SDK":           true,
	"S-SEP41-DEVIATION":   true,
	"S-KNOWN-BAD-HASH":    false,
}

var (
	sha256HexRe      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	rulesetVersionRe = regexp.MustCompile(`^[0-9]{4}\.[0-9]{2}\.[0-9]+$`)
	indicatorCodeRe  = regexp.MustCompile(`^S-[A-Z0-9-]+$`)
	notCheckedCodeRe = regexp.MustCompile(`^NC-[A-Z0-9-]+$`)
)

// Indicator mirrors an indicator in ScanReport.json.
type Indicator struct {
	Code          string            `json:"code"`
	Informational bool              `json:"informational"`
	Facts         map[string]string `json:"facts,omitempty"`
}

// ClaimedMeta mirrors claimed_meta in ScanReport.json (untrusted author claims).
type ClaimedMeta struct {
	SpecPresent     bool   `json:"spec_present"`
	SDKVersion      string `json:"sdk_version,omitempty"`
	ProtocolVersion *int   `json:"protocol_version,omitempty"`
}

// ScanReport is the exact structure produced by sorosentinel-scan.
type ScanReport struct {
	WasmSHA256     string      `json:"wasm_sha256"`
	RulesetVersion string      `json:"ruleset_version"`
	Indicators     []Indicator `json:"indicators"`
	NotChecked     []string    `json:"not_checked"`
	ClaimedMeta    ClaimedMeta `json:"claimed_meta"`
}

// ErrInvalidReport is returned when a ScanReport fails validation.
var ErrInvalidReport = errors.New("scanevidence: invalid scan report")

// Parse validates raw JSON against the ScanReport schema constraints without
// allowing unknown fields or trailing data.
func Parse(data []byte) (*ScanReport, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: empty payload", ErrInvalidReport)
	}
	if len(data) > evidence.MaxPayloadBytes {
		return nil, fmt.Errorf("%w: payload exceeds %d bytes", ErrInvalidReport, evidence.MaxPayloadBytes)
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	var r ScanReport
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("%w: JSON decode failed: %v", ErrInvalidReport, err)
	}

	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing data after JSON", ErrInvalidReport)
	}

	// Schema-required fields must be present. Go leaves missing fields at their
	// zero value, which can look like a valid value for non-string fields.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, fmt.Errorf("%w: JSON decode failed: %v", ErrInvalidReport, err)
	}
	for _, name := range []string{"wasm_sha256", "ruleset_version", "indicators", "not_checked", "claimed_meta"} {
		if _, ok := fields[name]; !ok {
			return nil, fmt.Errorf("%w: missing required field %q", ErrInvalidReport, name)
		}
	}

	if err := r.Validate(); err != nil {
		return nil, err
	}
	return &r, nil
}

// Validate checks the structural constraints of the report according to ScanReport.json.
func (r *ScanReport) Validate() error {
	if !sha256HexRe.MatchString(r.WasmSHA256) {
		return fmt.Errorf("%w: invalid wasm_sha256 %q", ErrInvalidReport, r.WasmSHA256)
	}
	if !rulesetVersionRe.MatchString(r.RulesetVersion) {
		return fmt.Errorf("%w: invalid ruleset_version %q", ErrInvalidReport, r.RulesetVersion)
	}
	if len(r.NotChecked) == 0 {
		return fmt.Errorf("%w: not_checked must have at least one entry", ErrInvalidReport)
	}
	for _, nc := range r.NotChecked {
		if !notCheckedCodeRe.MatchString(nc) {
			return fmt.Errorf("%w: invalid not_checked code %q", ErrInvalidReport, nc)
		}
	}
	for i, ind := range r.Indicators {
		if !indicatorCodeRe.MatchString(ind.Code) {
			return fmt.Errorf("%w: indicator[%d] invalid code %q", ErrInvalidReport, i, ind.Code)
		}
		isInfo, ok := knownIndicators[ind.Code]
		if !ok {
			return fmt.Errorf("%w: indicator[%d] unknown code %q", ErrInvalidReport, i, ind.Code)
		}
		if ind.Informational != isInfo {
			return fmt.Errorf("%w: indicator %s informational flag mismatch (got %v, want %v)", ErrInvalidReport, ind.Code, ind.Informational, isInfo)
		}
		for k, v := range ind.Facts {
			if len(v) > 512 {
				return fmt.Errorf("%w: indicator[%d] fact %q exceeds 512 bytes", ErrInvalidReport, i, k)
			}
		}
	}
	if len(r.ClaimedMeta.SDKVersion) > 64 {
		return fmt.Errorf("%w: sdk_version exceeds 64 characters", ErrInvalidReport)
	}
	if r.ClaimedMeta.ProtocolVersion != nil && *r.ClaimedMeta.ProtocolVersion < 0 {
		return fmt.Errorf("%w: protocol_version cannot be negative", ErrInvalidReport)
	}
	return nil
}

// VerifyWasmBytes verifies that the report's wasm_sha256 matches the sha256 of the given wasm bytes.
func (r *ScanReport) VerifyWasmBytes(wasmBytes []byte) error {
	sum := sha256.Sum256(wasmBytes)
	actual := hex.EncodeToString(sum[:])
	if r.WasmSHA256 != actual {
		return fmt.Errorf("%w: wasm_sha256 mismatch (report %q, wasm bytes %q)", ErrInvalidReport, r.WasmSHA256, actual)
	}
	return nil
}

// VerifyWasmSHA256 verifies that the report's wasm_sha256 matches the expected SHA-256 hex string.
func (r *ScanReport) VerifyWasmSHA256(expectedHex string) error {
	if !strings.EqualFold(r.WasmSHA256, expectedHex) {
		return fmt.Errorf("%w: wasm_sha256 mismatch (report %q, expected %q)", ErrInvalidReport, r.WasmSHA256, expectedHex)
	}
	return nil
}

// Transform converts a validated ScanReport into a detectors.Evidence record.
// The network parameter specifies the network scope, and asOf provides the
// observation timestamp.
func Transform(r *ScanReport, network entity.Network, asOf time.Time) (*detectors.Evidence, error) {
	if asOf.IsZero() {
		return nil, errors.New("scanevidence: as_of timestamp is required")
	}
	if network != entity.Public && network != entity.Testnet {
		return nil, fmt.Errorf("scanevidence: invalid network %q", network)
	}

	entityKey, err := entity.Canonical(network, entity.WasmHash, r.WasmSHA256)
	if err != nil {
		return nil, fmt.Errorf("scanevidence: canonical key failed: %w", err)
	}

	// Automated level ceiling:
	// Informational indicators never raise a level alone (stay at unknown).
	// If any non-informational indicator exists, level becomes suspicious.
	// Intel determines this directly from knownIndicators, not the report's claims.
	maxLevel := signal.Unknown
	var codes []string
	for _, ind := range r.Indicators {
		codes = append(codes, ind.Code)
		isInfo, ok := knownIndicators[ind.Code]
		if !ok || !isInfo {
			maxLevel = signal.Suspicious
		}
	}
	sort.Strings(codes)

	facts := []detectors.Fact{
		{Name: "wasm_sha256", Value: r.WasmSHA256},
		{Name: "ruleset_version", Value: r.RulesetVersion},
		{Name: "indicator_count", Value: strconv.Itoa(len(r.Indicators))},
		{Name: "indicators", Value: strings.Join(codes, ",")},
		{Name: "not_checked", Value: strings.Join(r.NotChecked, ",")},
		{Name: "spec_present", Value: strconv.FormatBool(r.ClaimedMeta.SpecPresent)},
	}

	if r.ClaimedMeta.SDKVersion != "" {
		facts = append(facts, detectors.Fact{Name: "claimed_sdk_version", Value: r.ClaimedMeta.SDKVersion})
	}
	if r.ClaimedMeta.ProtocolVersion != nil {
		facts = append(facts, detectors.Fact{
			Name:  "claimed_protocol_version",
			Value: strconv.Itoa(*r.ClaimedMeta.ProtocolVersion),
		})
	}

	ev := &detectors.Evidence{
		Detector:   Detector,
		Class:      string(Class),
		Category:   Category,
		Entity:     entityKey,
		MaxLevel:   maxLevel,
		Facts:      facts,
		ObservedAt: asOf,
	}

	if err := ev.Validate(); err != nil {
		return nil, fmt.Errorf("scanevidence: generated evidence failed validation: %w", err)
	}
	return ev, nil
}

// ToEvidenceNew packages a validated ScanReport into an evidence.New record for storage.
func ToEvidenceNew(r *ScanReport, rawPayload json.RawMessage, entityID int64, sourceID int16, asOf time.Time, ledgerSeq int64) (evidence.New, error) {
	if len(rawPayload) == 0 {
		var err error
		rawPayload, err = json.Marshal(r)
		if err != nil {
			return evidence.New{}, fmt.Errorf("scanevidence: marshal payload failed: %w", err)
		}
	}

	ev := evidence.New{
		EntityID:   entityID,
		SourceID:   sourceID,
		Detector:   Detector,
		Class:      Class,
		Category:   Category,
		Payload:    rawPayload,
		ObservedAt: asOf,
		LedgerSeq:  ledgerSeq,
	}
	if err := ev.Validate(); err != nil {
		return evidence.New{}, fmt.Errorf("scanevidence: invalid evidence.New: %w", err)
	}
	return ev, nil
}

// Store defines the minimum persistence operations needed to record scan evidence.
type Store interface {
	EnsureSource(ctx context.Context, name string, kind evidence.SourceKind) (int16, error)
	UpsertEntity(ctx context.Context, network entity.Network, typ entity.Type, key string, attrs json.RawMessage) (int64, error)
	AppendEvidence(ctx context.Context, n evidence.New) (int64, error)
	Recompute(ctx context.Context, entityID int64, asOf time.Time, rs verdict.Ruleset) (verdict.Verdict, bool, error)
}

// IngestResult summarizes the stored evidence and resulting verdict.
type IngestResult struct {
	WasmEntityID   int64
	EvidenceID     int64
	Verdict        verdict.Verdict
	VerdictChanged bool
}

// Ingest parses, validates, and stores a ScanReport, recomputing the WASM hash's verdict.
// expectedWasmSHA256 is the hash of the WASM Intel handed to the scan job; it is
// required, and a report about any other module is rejected.
func Ingest(
	ctx context.Context,
	s Store,
	rawReport []byte,
	expectedWasmSHA256 string,
	network entity.Network,
	asOf time.Time,
	ledgerSeq int64,
	rs verdict.Ruleset,
) (*IngestResult, error) {
	report, err := Parse(rawReport)
	if err != nil {
		return nil, err
	}
	if !sha256HexRe.MatchString(strings.ToLower(expectedWasmSHA256)) {
		return nil, fmt.Errorf("%w: expected wasm_sha256 is required", ErrInvalidReport)
	}
	if err := report.VerifyWasmSHA256(expectedWasmSHA256); err != nil {
		return nil, err
	}

	sourceID, err := s.EnsureSource(ctx, SourceName, evidence.Scan)
	if err != nil {
		return nil, fmt.Errorf("scanevidence: ensure source failed: %w", err)
	}

	attrs, _ := json.Marshal(map[string]any{
		"ruleset_version": report.RulesetVersion,
		"claimed_meta":    report.ClaimedMeta,
	})

	wasmEntityID, err := s.UpsertEntity(ctx, network, entity.WasmHash, report.WasmSHA256, attrs)
	if err != nil {
		return nil, fmt.Errorf("scanevidence: upsert entity failed: %w", err)
	}

	evNew, err := ToEvidenceNew(report, rawReport, wasmEntityID, sourceID, asOf, ledgerSeq)
	if err != nil {
		return nil, err
	}

	evID, err := s.AppendEvidence(ctx, evNew)
	if err != nil {
		return nil, fmt.Errorf("scanevidence: append evidence failed: %w", err)
	}

	v, changed, err := s.Recompute(ctx, wasmEntityID, asOf, rs)
	if err != nil {
		return nil, fmt.Errorf("scanevidence: recompute verdict failed: %w", err)
	}

	return &IngestResult{
		WasmEntityID:   wasmEntityID,
		EvidenceID:     evID,
		Verdict:        v,
		VerdictChanged: changed,
	}, nil
}

// IsInformational reports whether Intel treats indicator code as informational,
// and whether the code is known at all.
func IsInformational(code string) (informational, known bool) {
	informational, known = knownIndicators[code]
	return informational, known
}
