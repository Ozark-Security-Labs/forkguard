// Copyright 2026 Ozark Security Labs
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package normalize

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/Ozark-Security-Labs/forkguard/internal/ingest/osv"
)

func TestNormalizeOSVSingleGitRange(t *testing.T) {
	raw := sampleVulnerability()
	advisory, fixCommits, err := NormalizeOSV(raw, sampleUpstream())
	if err != nil {
		t.Fatalf("NormalizeOSV() error = %v", err)
	}

	if advisory.Source != SourceOSV {
		t.Fatalf("Source = %q", advisory.Source)
	}
	if advisory.SourceID != raw.ID {
		t.Fatalf("SourceID = %q", advisory.SourceID)
	}
	if advisory.Summary != raw.Summary {
		t.Fatalf("Summary = %q", advisory.Summary)
	}
	if advisory.Severity != "HIGH" {
		t.Fatalf("Severity = %q", advisory.Severity)
	}
	if advisory.CVSSVector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" {
		t.Fatalf("CVSSVector = %q", advisory.CVSSVector)
	}
	if advisory.PublishedAt != raw.Published {
		t.Fatalf("PublishedAt = %v", advisory.PublishedAt)
	}
	if advisory.ModifiedAt != raw.Modified {
		t.Fatalf("ModifiedAt = %v", advisory.ModifiedAt)
	}
	var decoded osv.Vulnerability
	if err := json.Unmarshal([]byte(advisory.RawJSON), &decoded); err != nil {
		t.Fatalf("RawJSON did not decode: %v", err)
	}
	if len(fixCommits) != 1 {
		t.Fatalf("len(fixCommits) = %d, want 1", len(fixCommits))
	}
	if fixCommits[0].CommitSHA != "0123456789abcdef0123456789abcdef01234567" {
		t.Fatalf("CommitSHA = %q", fixCommits[0].CommitSHA)
	}
	if fixCommits[0].Confidence != ConfidenceExplicit {
		t.Fatalf("Confidence = %q", fixCommits[0].Confidence)
	}
}

func TestNormalizeOSVSeverityFallsBackToCVSSVector(t *testing.T) {
	raw := sampleVulnerability()
	raw.DatabaseSpecific = nil

	advisory, _, err := NormalizeOSV(raw, sampleUpstream())
	if err != nil {
		t.Fatalf("NormalizeOSV() error = %v", err)
	}
	if advisory.Severity != "CRITICAL" {
		t.Fatalf("Severity = %q, want CRITICAL", advisory.Severity)
	}
}

func TestNormalizeOSVMultipleGitRanges(t *testing.T) {
	raw := sampleVulnerability()
	raw.Affected[0].Ranges = append(raw.Affected[0].Ranges, osv.Range{
		Type: "GIT",
		Repo: "github.com/openssl/openssl",
		Events: []osv.RangeEvent{
			{Introduced: "0"},
			{Fixed: "abcdefabcdefabcdefabcdefabcdefabcdefabcd"},
		},
	})

	_, fixCommits, err := NormalizeOSV(raw, sampleUpstream())
	if err != nil {
		t.Fatalf("NormalizeOSV() error = %v", err)
	}
	if len(fixCommits) != 2 {
		t.Fatalf("len(fixCommits) = %d, want 2", len(fixCommits))
	}
}

func TestNormalizeOSVNoGitRanges(t *testing.T) {
	raw := sampleVulnerability()
	raw.Affected[0].Ranges = []osv.Range{{Type: "SEMVER", Events: []osv.RangeEvent{{Fixed: "1.2.3"}}}}

	_, fixCommits, err := NormalizeOSV(raw, sampleUpstream())
	if err != nil {
		t.Fatalf("NormalizeOSV() error = %v", err)
	}
	if len(fixCommits) != 0 {
		t.Fatalf("len(fixCommits) = %d, want 0", len(fixCommits))
	}
}

func TestNormalizeOSVNonMatchingRepo(t *testing.T) {
	raw := sampleVulnerability()
	raw.Affected[0].Ranges[0].Repo = "https://github.com/example/not-openssl"

	_, fixCommits, err := NormalizeOSV(raw, sampleUpstream())
	if err != nil {
		t.Fatalf("NormalizeOSV() error = %v", err)
	}
	if len(fixCommits) != 0 {
		t.Fatalf("len(fixCommits) = %d, want 0", len(fixCommits))
	}
}

func sampleUpstream() Upstream {
	return Upstream{Name: "github.com/openssl/openssl", CloneURL: "https://github.com/openssl/openssl.git"}
}

func sampleVulnerability() osv.Vulnerability {
	published := time.Date(2023, 3, 21, 12, 0, 0, 0, time.UTC)
	modified := time.Date(2023, 3, 22, 12, 0, 0, 0, time.UTC)
	return osv.Vulnerability{
		ID:        "CVE-2023-0464",
		Summary:   "OpenSSL sample vulnerability fixture",
		Published: published,
		Modified:  modified,
		Severity: []osv.Severity{{
			Type:  "CVSS_V3",
			Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		}},
		DatabaseSpecific: map[string]any{"severity": "HIGH"},
		Affected: []osv.Affected{{
			Ranges: []osv.Range{{
				Type: "GIT",
				Repo: "https://github.com/openssl/openssl",
				Events: []osv.RangeEvent{
					{Introduced: "0"},
					{Fixed: "0123456789abcdef0123456789abcdef01234567"},
				},
			}},
		}},
	}
}
