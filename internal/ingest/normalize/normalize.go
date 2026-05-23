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
	"math"
	"net/url"
	"strconv"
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
	if rating := cvssSeverity(extractCVSSVector(raw)); rating != "" {
		return rating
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

func cvssSeverity(vector string) string {
	score, ok := cvssV3BaseScore(vector)
	if !ok {
		return ""
	}
	switch {
	case score == 0:
		return "NONE"
	case score < 4:
		return "LOW"
	case score < 7:
		return "MEDIUM"
	case score < 9:
		return "HIGH"
	default:
		return "CRITICAL"
	}
}

func cvssV3BaseScore(vector string) (float64, bool) {
	if !strings.HasPrefix(vector, "CVSS:3.") {
		return 0, false
	}
	metrics := map[string]string{}
	for _, part := range strings.Split(vector, "/") {
		name, value, ok := strings.Cut(part, ":")
		if ok {
			metrics[name] = value
		}
	}

	av, ok := cvssMetric(metrics, "AV", map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2})
	if !ok {
		return 0, false
	}
	ac, ok := cvssMetric(metrics, "AC", map[string]float64{"L": 0.77, "H": 0.44})
	if !ok {
		return 0, false
	}
	ui, ok := cvssMetric(metrics, "UI", map[string]float64{"N": 0.85, "R": 0.62})
	if !ok {
		return 0, false
	}
	scope := metrics["S"]
	pr, ok := cvssPrivilegesRequired(metrics["PR"], scope)
	if !ok {
		return 0, false
	}
	confidentiality, ok := cvssMetric(metrics, "C", impactValues())
	if !ok {
		return 0, false
	}
	integrity, ok := cvssMetric(metrics, "I", impactValues())
	if !ok {
		return 0, false
	}
	availability, ok := cvssMetric(metrics, "A", impactValues())
	if !ok {
		return 0, false
	}

	impactSubScore := 1 - ((1 - confidentiality) * (1 - integrity) * (1 - availability))
	var impact float64
	switch scope {
	case "U":
		impact = 6.42 * impactSubScore
	case "C":
		impact = 7.52*(impactSubScore-0.029) - 3.25*math.Pow(impactSubScore-0.02, 15)
	default:
		return 0, false
	}
	if impact <= 0 {
		return 0, true
	}

	exploitability := 8.22 * av * ac * pr * ui
	if scope == "C" {
		return roundUp1Decimal(math.Min(1.08*(impact+exploitability), 10)), true
	}
	return roundUp1Decimal(math.Min(impact+exploitability, 10)), true
}

func cvssMetric(metrics map[string]string, name string, values map[string]float64) (float64, bool) {
	value, ok := values[metrics[name]]
	return value, ok
}

func cvssPrivilegesRequired(value string, scope string) (float64, bool) {
	if value == "N" {
		return 0.85, true
	}
	if scope == "U" {
		return cvssMetric(map[string]string{"PR": value}, "PR", map[string]float64{"L": 0.62, "H": 0.27})
	}
	if scope == "C" {
		return cvssMetric(map[string]string{"PR": value}, "PR", map[string]float64{"L": 0.68, "H": 0.5})
	}
	return 0, false
}

func impactValues() map[string]float64 {
	return map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
}

func roundUp1Decimal(value float64) float64 {
	rounded, err := strconv.ParseFloat(fmt.Sprintf("%.1f", math.Ceil(value*10)/10), 64)
	if err != nil {
		return value
	}
	return rounded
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
