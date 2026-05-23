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
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/Ozark-Security-Labs/forkguard/internal/ingest/osv"
)

const (
	// SourceOSV identifies advisories imported from OSV.dev.
	SourceOSV = "OSV"
	// ConfidenceExplicit marks fix commits explicitly declared by an advisory.
	ConfidenceExplicit = "EXPLICIT"
)

// Upstream identifies an upstream repository being ingested.
type Upstream struct {
	Name     string
	CloneURL string
}

// Advisory is ForkGuard's canonical advisory representation.
type Advisory struct {
	Source      string
	SourceID    string
	Summary     string
	Severity    string
	CVSSVector  string
	PublishedAt time.Time
	ModifiedAt  time.Time
	RawJSON     string
}

// FixCommit is ForkGuard's canonical fix commit representation.
type FixCommit struct {
	CommitSHA  string
	Confidence string
}

// NormalizeOSV converts an OSV vulnerability into ForkGuard advisory records.
//
//revive:disable-next-line:exported required by the milestone API contract
func NormalizeOSV(raw osv.Vulnerability, upstream Upstream) (Advisory, []FixCommit, error) {
	rawJSON, err := json.Marshal(raw)
	if err != nil {
		return Advisory{}, nil, fmt.Errorf("marshal raw OSV advisory: %w", err)
	}

	advisory := Advisory{
		Source:      SourceOSV,
		SourceID:    raw.ID,
		Summary:     firstNonEmpty(raw.Summary, raw.Details),
		Severity:    extractSeverity(raw),
		CVSSVector:  extractCVSSVector(raw),
		PublishedAt: raw.Published,
		ModifiedAt:  raw.Modified,
		RawJSON:     string(rawJSON),
	}

	fixCommits := make([]FixCommit, 0)
	seen := make(map[string]struct{})
	for _, affected := range raw.Affected {
		for _, affectedRange := range affected.Ranges {
			if !strings.EqualFold(affectedRange.Type, "GIT") || !repoMatches(affectedRange.Repo, upstream) {
				continue
			}
			for _, event := range affectedRange.Events {
				if event.Fixed == "" {
					continue
				}
				if _, ok := seen[event.Fixed]; ok {
					continue
				}
				seen[event.Fixed] = struct{}{}
				fixCommits = append(fixCommits, FixCommit{
					CommitSHA:  event.Fixed,
					Confidence: ConfidenceExplicit,
				})
			}
		}
	}

	return advisory, fixCommits, nil
}

func extractSeverity(raw osv.Vulnerability) string {
	if value, ok := raw.DatabaseSpecific["severity"].(string); ok {
		return value
	}
	if value, ok := raw.DatabaseSpecific["Severity"].(string); ok {
		return value
	}
	return ""
}

func extractCVSSVector(raw osv.Vulnerability) string {
	for _, severity := range raw.Severity {
		if strings.HasPrefix(strings.ToUpper(severity.Type), "CVSS") {
			return severity.Score
		}
	}
	return ""
}

func repoMatches(repo string, upstream Upstream) bool {
	candidate := canonicalRepo(repo)
	if candidate == "" {
		return false
	}
	return candidate == canonicalRepo(upstream.Name) || candidate == canonicalRepo(upstream.CloneURL)
}

func canonicalRepo(repo string) string {
	repo = strings.TrimSpace(repo)
	repo = strings.TrimSuffix(repo, "/")
	repo = strings.TrimSuffix(repo, ".git")
	if repo == "" {
		return ""
	}

	parsed, err := url.Parse(repo)
	if err == nil && parsed.Host != "" {
		return strings.ToLower(strings.Trim(parsed.Host+parsed.Path, "/"))
	}

	repo = strings.TrimPrefix(repo, "git@")
	repo = strings.Replace(repo, ":", "/", 1)
	repo = strings.Trim(repo, "/")
	return strings.ToLower(repo)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
