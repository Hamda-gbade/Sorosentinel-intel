package scanevidence_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/detectors/scanevidence"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/evidence"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/signal"
	"github.com/SoroSentinel/Sorosentinel-intel/internal/verdict"
)

const sampleValidJSON = `{
  "wasm_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "ruleset_version": "2026.10.1",
  "indicators": [
    {
      "code": "S-UPGRADEABLE",
      "informational": true
    },
    {
      "code": "S-SEP41-DEVIATION",
      "informational": true,
      "facts": {
        "missing": "transfer"
      }
    }
  ],
  "not_checked": [
    "NC-AUTH-CHECKS",
    "NC-RUNTIME-BEHAVIOR"
  ],
  "claimed_meta": {
    "spec_present": true,
    "sdk_version": "21.0.0",
    "protocol_version": 21
  }
}`

func TestParse_Valid(t *testing.T) {
	rep, err := scanevidence.Parse([]byte(sampleValidJSON))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if rep.WasmSHA256 != "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" {
		t.Errorf("wrong sha: %s", rep.WasmSHA256)
	}
	if len(rep.Indicators) != 2 {
		t.Errorf("expected 2 indicators, got %d", len(rep.Indicators))
	}
}

func TestParse_RejectsUnknownFields(t *testing.T) {
	badJSON := `{
		"wasm_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"ruleset_version": "2026.10.1",
		"indicators": [],
		"not_checked": ["NC-AUTH"],
		"claimed_meta": {"spec_present": true},
		"unrecognized_field": 123
	}`
	if _, err := scanevidence.Parse([]byte(badJSON)); err == nil {
		t.Fatal("expected error for unknown fields")
	}
}

func TestParse_ValidationErrors(t *testing.T) {
	tests := []struct {
		name string
		json string
	}{
		{"empty", ""},
		{"invalid sha256", strings.Replace(sampleValidJSON, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "bad-hash", 1)},
		{"invalid ruleset", strings.Replace(sampleValidJSON, "2026.10.1", "bad-version", 1)},
		{"empty not_checked", strings.Replace(sampleValidJSON, `"NC-AUTH-CHECKS",
    "NC-RUNTIME-BEHAVIOR"`, "", 1)},
		{"invalid indicator code syntax", strings.Replace(sampleValidJSON, "S-UPGRADEABLE", "lowercase-code", 1)},
		{"unknown indicator code", strings.Replace(sampleValidJSON, "S-UPGRADEABLE", "S-UNKNOWN-FEATURE", 1)},
		{"informational flag mismatch", strings.Replace(sampleValidJSON, `"code": "S-UPGRADEABLE",
      "informational": true`, `"code": "S-UPGRADEABLE",
      "informational": false`, 1)},
		{"trailing data after json", sampleValidJSON + " trailing-garbage"},
		{"trailing json after json", sampleValidJSON + " {}"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := scanevidence.Parse([]byte(tt.json)); err == nil {
				t.Errorf("case %q: expected validation error", tt.name)
			}
		})
	}
}

// TestScanEvidenceRejectsMalformedReports covers issue #152: malformed JSON and
// schema-invalid ScanReport payloads are rejected with ErrInvalidReport, and a
// rejected report stores no partial evidence rows.
func TestScanEvidenceRejectsMalformedReports(t *testing.T) {
	const goodHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	withoutField := func(field, line string) string {
		out := strings.Replace(sampleValidJSON, line, "", 1)
		if out == sampleValidJSON {
			t.Fatalf("helper: line for %s not found in sampleValidJSON", field)
		}
		return out
	}

	cases := []struct {
		name    string
		payload string
		wantMsg string
	}{
		{"empty payload", "", "empty payload"},
		{"malformed JSON", `{"wasm_sha256":`, "JSON decode failed"},
		{"not a JSON object", `[]`, "JSON decode failed"},
		{
			"missing wasm_sha256",
			withoutField("wasm_sha256", `"wasm_sha256": "`+goodHash+`",`+"\n"),
			`missing required field "wasm_sha256"`,
		},
		{
			"non-64-hex wasm_sha256",
			strings.Replace(sampleValidJSON, goodHash, "not-a-64-hex-hash", 1),
			"invalid wasm_sha256",
		},
		{
			"short wasm_sha256",
			strings.Replace(sampleValidJSON, goodHash, goodHash[:63], 1),
			"invalid wasm_sha256",
		},
		{
			"upper-case wasm_sha256",
			strings.Replace(sampleValidJSON, goodHash, strings.ToUpper(goodHash), 1),
			"invalid wasm_sha256",
		},
		{
			"missing ruleset_version",
			withoutField("ruleset_version", `"ruleset_version": "2026.10.1",`+"\n"),
			`missing required field "ruleset_version"`,
		},
		{
			"invalid ruleset_version",
			strings.Replace(sampleValidJSON, "2026.10.1", "v2", 1),
			"invalid ruleset_version",
		},
		{
			"empty not_checked",
			strings.Replace(sampleValidJSON, `"not_checked": [`+"\n"+`    "NC-AUTH-CHECKS",`+"\n"+`    "NC-RUNTIME-BEHAVIOR"`+"\n"+`  ]`, `"not_checked": []`, 1),
			"not_checked must have at least one entry",
		},
		{
			"invalid not_checked code",
			strings.Replace(sampleValidJSON, "NC-AUTH-CHECKS", "auth-checks", 1),
			"invalid not_checked code",
		},
		{
			"missing indicators",
			strings.Replace(sampleValidJSON, `  "indicators": [
    {
      "code": "S-UPGRADEABLE",
      "informational": true
    },
    {
      "code": "S-SEP41-DEVIATION",
      "informational": true,
      "facts": {
        "missing": "transfer"
      }
    }
  ],
`, "", 1),
			`missing required field "indicators"`,
		},
		{
			"missing claimed_meta",
			strings.Replace(sampleValidJSON, `,
  "claimed_meta": {
    "spec_present": true,
    "sdk_version": "21.0.0",
    "protocol_version": 21
  }`, "", 1),
			`missing required field "claimed_meta"`,
		},
		{
			"unknown schema version field",
			strings.Replace(sampleValidJSON, `"wasm_sha256":`, `"schema_version": "v2",`+"\n"+`  "wasm_sha256":`, 1),
			"JSON decode failed",
		},
		{
			"unknown indicator code",
			strings.Replace(sampleValidJSON, "S-UPGRADEABLE", "S-UNKNOWN", 1),
			"unknown code",
		},
		{"trailing data", sampleValidJSON + " junk", "trailing data"},
	}

	asOf := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := scanevidence.Parse([]byte(tc.payload))
			if !errors.Is(err, scanevidence.ErrInvalidReport) {
				t.Fatalf("Parse error = %v; want ErrInvalidReport", err)
			}
			if !strings.Contains(err.Error(), tc.wantMsg) {
				t.Fatalf("Parse error = %q; want it to contain %q", err.Error(), tc.wantMsg)
			}

			fs := newFakeStore()
			_, err = scanevidence.Ingest(context.Background(), fs, []byte(tc.payload), goodHash,
				entity.Public, asOf, 12345, verdict.V1)
			if !errors.Is(err, scanevidence.ErrInvalidReport) {
				t.Fatalf("Ingest error = %v; want ErrInvalidReport", err)
			}
			if len(fs.evidences) != 0 || len(fs.entities) != 0 || len(fs.sources) != 0 {
				t.Fatalf("invalid report wrote partial state: evidence=%d entities=%d sources=%d",
					len(fs.evidences), len(fs.entities), len(fs.sources))
			}
		})
	}
}

func TestTransform_InformationalCeiling(t *testing.T) {
	rep, err := scanevidence.Parse([]byte(sampleValidJSON))
	if err != nil {
		t.Fatal(err)
	}

	asOf := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	ev, err := scanevidence.Transform(rep, entity.Testnet, asOf)
	if err != nil {
		t.Fatalf("Transform failed: %v", err)
	}

	// All indicators are informational, so level stays Unknown
	if ev.MaxLevel != signal.Unknown {
		t.Errorf("expected level %s, got %s", signal.Unknown, ev.MaxLevel)
	}
	if ev.Entity != "testnet|wasm_hash|0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" {
		t.Errorf("wrong entity: %s", ev.Entity)
	}
}

func TestTransform_NonInformationalRaisesToSuspicious(t *testing.T) {
	withBadHash := strings.Replace(
		sampleValidJSON,
		`"code": "S-UPGRADEABLE",
      "informational": true`,
		`"code": "S-KNOWN-BAD-HASH",
      "informational": false`,
		1,
	)

	rep, err := scanevidence.Parse([]byte(withBadHash))
	if err != nil {
		t.Fatal(err)
	}

	asOf := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	ev, err := scanevidence.Transform(rep, entity.Public, asOf)
	if err != nil {
		t.Fatalf("Transform failed: %v", err)
	}

	// Automated indicator can support up to suspicious
	if ev.MaxLevel != signal.Suspicious {
		t.Errorf("expected level %s, got %s", signal.Suspicious, ev.MaxLevel)
	}
}

type fakeStore struct {
	sources   map[string]int16
	entities  map[string]int64
	evidences []evidence.New
	nextID    int64
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		sources:  make(map[string]int16),
		entities: make(map[string]int64),
	}
}

func (f *fakeStore) EnsureSource(_ context.Context, name string, _ evidence.SourceKind) (int16, error) {
	if id, ok := f.sources[name]; ok {
		return id, nil
	}
	id := int16(len(f.sources) + 1)
	f.sources[name] = id
	return id, nil
}

func (f *fakeStore) UpsertEntity(_ context.Context, network entity.Network, typ entity.Type, key string, _ json.RawMessage) (int64, error) {
	k := string(network) + ":" + string(typ) + ":" + key
	if id, ok := f.entities[k]; ok {
		return id, nil
	}
	f.nextID++
	f.entities[k] = f.nextID
	return f.nextID, nil
}

func (f *fakeStore) AppendEvidence(_ context.Context, n evidence.New) (int64, error) {
	f.nextID++
	f.evidences = append(f.evidences, n)
	return f.nextID, nil
}

func (f *fakeStore) Recompute(_ context.Context, entityID int64, asOf time.Time, _ verdict.Ruleset) (verdict.Verdict, bool, error) {
	return verdict.Verdict{
		EntityID: entityID,
		Level:    signal.Unknown,
		RuleID:   verdict.RuleInformationalAll,
		AsOf:     asOf,
	}, true, nil
}

func TestVerifyWasm(t *testing.T) {
	rep, err := scanevidence.Parse([]byte(sampleValidJSON))
	if err != nil {
		t.Fatal(err)
	}

	// Verify with expected SHA256 hex string
	if err := rep.VerifyWasmSHA256("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"); err != nil {
		t.Errorf("expected matching sha to succeed: %v", err)
	}
	if err := rep.VerifyWasmSHA256("1111111111111111111111111111111111111111111111111111111111111111"); err == nil {
		t.Error("expected mismatching sha to fail")
	}

	// Verify with raw bytes
	testBytes := []byte("contract bytecode")
	rep.WasmSHA256 = "5ba85d87d5091881c8ec3c0d77576a4038a43fc2174bb23b2bdbbb3c1055b34f"
	if err := rep.VerifyWasmBytes(testBytes); err != nil {
		t.Errorf("expected matching bytes sha to succeed: %v", err)
	}
	if err := rep.VerifyWasmBytes([]byte("different bytecode")); err == nil {
		t.Error("expected mismatching bytes to fail")
	}
}

func TestIngest_EndToEnd(t *testing.T) {
	fs := newFakeStore()
	asOf := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	const expectedWasm = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	// Mismatched expected wasm fails
	_, err := scanevidence.Ingest(
		context.Background(),
		fs,
		[]byte(sampleValidJSON),
		"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		entity.Public,
		asOf,
		12345,
		verdict.V1,
	)
	if err == nil {
		t.Fatal("expected error on mismatched wasm_sha256")
	}

	// A missing expected hash is refused, never treated as "skip the check".
	for _, missing := range []string{"", "not-a-hash"} {
		if _, err := scanevidence.Ingest(context.Background(), fs, []byte(sampleValidJSON), missing,
			entity.Public, asOf, 12345, verdict.V1); !errors.Is(err, scanevidence.ErrInvalidReport) {
			t.Fatalf("expected wasm_sha256 %q: got %v, want ErrInvalidReport", missing, err)
		}
	}
	if len(fs.evidences) != 0 {
		t.Fatalf("a refused report must store nothing, got %d evidence rows", len(fs.evidences))
	}
	if info, known := scanevidence.IsInformational("S-KNOWN-BAD-HASH"); info || !known {
		t.Fatal("S-KNOWN-BAD-HASH must be a known, level-raising indicator")
	}
	if _, known := scanevidence.IsInformational("S-MADE-UP"); known {
		t.Fatal("unknown codes must not be known")
	}

	res, err := scanevidence.Ingest(
		context.Background(),
		fs,
		[]byte(sampleValidJSON),
		expectedWasm,
		entity.Public,
		asOf,
		12345,
		verdict.V1,
	)
	if err != nil {
		t.Fatalf("Ingest failed: %v", err)
	}

	if res.WasmEntityID <= 0 {
		t.Errorf("invalid entity id: %d", res.WasmEntityID)
	}
	if res.EvidenceID <= 0 {
		t.Errorf("invalid evidence id: %d", res.EvidenceID)
	}
	if len(fs.evidences) != 1 {
		t.Fatalf("expected 1 evidence appended, got %d", len(fs.evidences))
	}

	ev := fs.evidences[0]
	if ev.Detector != evidence.DetectorContractScan {
		t.Errorf("wrong detector: %s", ev.Detector)
	}
	if ev.Class != evidence.ClassScan {
		t.Errorf("wrong class: %s", ev.Class)
	}
	if ev.LedgerSeq != 12345 {
		t.Errorf("wrong ledger seq: %d", ev.LedgerSeq)
	}
}
