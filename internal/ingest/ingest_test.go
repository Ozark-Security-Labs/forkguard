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

package ingest

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/Ozark-Security-Labs/forkguard/internal/ingest/osv"
	"github.com/Ozark-Security-Labs/forkguard/internal/store"
)

func TestRunOSVIdempotent(t *testing.T) {
	ctx := context.Background()
	s, err := store.New(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("store.New() error = %v", err)
	}
	defer func() {
		if err := s.Close(); err != nil {
			t.Fatalf("Close() error = %v", err)
		}
	}()

	client := fakeOSVClient{vulns: []osv.Vulnerability{sampleVulnerability()}}
	first, err := RunOSV(ctx, s.DB(), client, "github.com/openssl/openssl")
	if err != nil {
		t.Fatalf("RunOSV() first error = %v", err)
	}
	second, err := RunOSV(ctx, s.DB(), client, "github.com/openssl/openssl")
	if err != nil {
		t.Fatalf("RunOSV() second error = %v", err)
	}

	if first.AdvisoriesProcessed != 1 || first.NewAdvisories != 1 || first.FixCommitsProcessed != 1 {
		t.Fatalf("first summary = %+v", first)
	}
	if second.AdvisoriesProcessed != 1 || second.NewAdvisories != 0 || second.FixCommitsProcessed != 1 {
		t.Fatalf("second summary = %+v", second)
	}
	assertCount(t, s.DB(), "advisories", 1)
	assertCount(t, s.DB(), "fix_commits", 1)
	assertCount(t, s.DB(), "advisory_upstreams", 1)

	var lastIngested sql.NullTime
	if err := s.DB().QueryRow(`SELECT last_ingested_at FROM upstreams WHERE name = ?`, "github.com/openssl/openssl").Scan(&lastIngested); err != nil {
		t.Fatalf("query last_ingested_at: %v", err)
	}
	if !lastIngested.Valid {
		t.Fatal("last_ingested_at was not set")
	}
}

func TestCloneURLForUpstream(t *testing.T) {
	if got := CloneURLForUpstream("github.com/openssl/openssl"); got != "https://github.com/openssl/openssl" {
		t.Fatalf("CloneURLForUpstream() = %q", got)
	}
	if got := CloneURLForUpstream("https://github.com/openssl/openssl"); got != "https://github.com/openssl/openssl" {
		t.Fatalf("CloneURLForUpstream() = %q", got)
	}
}

type fakeOSVClient struct {
	vulns []osv.Vulnerability
}

func (f fakeOSVClient) QueryByRepo(context.Context, string) ([]osv.Vulnerability, error) {
	return f.vulns, nil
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

func assertCount(t *testing.T, db *sql.DB, table string, want int64) {
	t.Helper()
	var got int64
	if err := db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&got); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	if got != want {
		t.Fatalf("count %s = %d, want %d", table, got, want)
	}
}
