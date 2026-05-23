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

// Package ingest orchestrates advisory ingestion into the ForkGuard store.
package ingest

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/Ozark-Security-Labs/forkguard/internal/ingest/normalize"
	"github.com/Ozark-Security-Labs/forkguard/internal/ingest/osv"
	"github.com/Ozark-Security-Labs/forkguard/internal/store/gen"
)

// OSVClient is the subset of the OSV client used by ingestion.
type OSVClient interface {
	QueryByRepo(ctx context.Context, repoURL string) ([]osv.Vulnerability, error)
}

// Summary describes the result of an ingest run.
type Summary struct {
	AdvisoriesProcessed int
	NewAdvisories       int
	FixCommitsProcessed int
}

// RunOSV fetches OSV records for an upstream and persists normalized results.
func RunOSV(ctx context.Context, db *sql.DB, client OSVClient, upstreamName string) (Summary, error) {
	if strings.TrimSpace(upstreamName) == "" {
		return Summary{}, errors.New("upstream is required")
	}

	queryURL := CloneURLForUpstream(upstreamName)
	vulns, err := client.QueryByRepo(ctx, queryURL)
	if err != nil {
		return Summary{}, fmt.Errorf("query OSV for %s: %w", queryURL, err)
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return Summary{}, fmt.Errorf("begin ingest transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()
	queries := gen.New(db).WithTx(tx)
	upstream, err := getOrCreateUpstream(ctx, queries, upstreamName)
	if err != nil {
		return Summary{}, err
	}

	summary := Summary{AdvisoriesProcessed: len(vulns)}
	for _, raw := range vulns {
		advisory, fixCommits, err := normalize.NormalizeOSV(raw, normalize.Upstream{
			Name:     upstream.Name,
			CloneURL: upstream.CloneUrl,
		})
		if err != nil {
			return Summary{}, err
		}

		isNew, err := advisoryIsNew(ctx, queries, advisory)
		if err != nil {
			return Summary{}, err
		}
		storedAdvisory, err := queries.UpsertAdvisory(ctx, gen.UpsertAdvisoryParams{
			Source:      advisory.Source,
			SourceID:    advisory.SourceID,
			Summary:     advisory.Summary,
			Severity:    nullableString(advisory.Severity),
			CvssVector:  nullableString(advisory.CVSSVector),
			PublishedAt: nullableTime(advisory.PublishedAt),
			ModifiedAt:  nullableTime(advisory.ModifiedAt),
			RawJson:     advisory.RawJSON,
		})
		if err != nil {
			return Summary{}, fmt.Errorf("upsert advisory %s: %w", advisory.SourceID, err)
		}
		if isNew {
			summary.NewAdvisories++
		}
		if err := queries.LinkAdvisoryToUpstream(ctx, gen.LinkAdvisoryToUpstreamParams{
			AdvisoryID: storedAdvisory.ID,
			UpstreamID: upstream.ID,
		}); err != nil {
			return Summary{}, fmt.Errorf("link advisory %s to upstream: %w", advisory.SourceID, err)
		}

		for _, fixCommit := range fixCommits {
			if _, err := queries.UpsertFixCommit(ctx, gen.UpsertFixCommitParams{
				AdvisoryID: storedAdvisory.ID,
				UpstreamID: upstream.ID,
				CommitSha:  fixCommit.CommitSHA,
				Confidence: fixCommit.Confidence,
			}); err != nil {
				return Summary{}, fmt.Errorf("upsert fix commit %s: %w", fixCommit.CommitSHA, err)
			}
			summary.FixCommitsProcessed++
		}
	}

	if err := queries.UpdateUpstreamIngestedAt(ctx, gen.UpdateUpstreamIngestedAtParams{
		ID:             upstream.ID,
		LastIngestedAt: sql.NullTime{Time: time.Now().UTC(), Valid: true},
	}); err != nil {
		return Summary{}, fmt.Errorf("update upstream last_ingested_at: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Summary{}, fmt.Errorf("commit ingest transaction: %w", err)
	}

	return summary, nil
}

func getOrCreateUpstream(ctx context.Context, queries *gen.Queries, name string) (gen.Upstream, error) {
	upstream, err := queries.GetUpstreamByName(ctx, name)
	if err == nil {
		return upstream, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return gen.Upstream{}, fmt.Errorf("get upstream %s: %w", name, err)
	}

	upstream, err = queries.CreateUpstream(ctx, gen.CreateUpstreamParams{
		Name:             name,
		CloneUrl:         CloneURLForUpstream(name),
		PackageEcosystem: sql.NullString{},
		PackageName:      sql.NullString{},
	})
	if err != nil {
		return gen.Upstream{}, fmt.Errorf("create upstream %s: %w", name, err)
	}

	return upstream, nil
}

// CloneURLForUpstream returns a URL suitable for querying and cloning an upstream.
func CloneURLForUpstream(name string) string {
	parsed, err := url.Parse(name)
	if err == nil && parsed.Scheme != "" {
		return name
	}

	return "https://" + strings.TrimPrefix(name, "https://")
}

func advisoryIsNew(ctx context.Context, queries *gen.Queries, advisory normalize.Advisory) (bool, error) {
	_, err := queries.GetAdvisoryBySourceID(ctx, gen.GetAdvisoryBySourceIDParams{
		Source:   advisory.Source,
		SourceID: advisory.SourceID,
	})
	if err == nil {
		return false, nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}

	return false, fmt.Errorf("get advisory %s: %w", advisory.SourceID, err)
}

func nullableString(value string) sql.NullString {
	return sql.NullString{String: value, Valid: value != ""}
}

func nullableTime(value time.Time) sql.NullTime {
	return sql.NullTime{Time: value, Valid: !value.IsZero()}
}
