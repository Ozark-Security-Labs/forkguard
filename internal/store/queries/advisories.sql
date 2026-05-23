-- name: UpsertAdvisory :one
INSERT INTO advisories (
    source,
    source_id,
    summary,
    severity,
    cvss_vector,
    published_at,
    modified_at,
    raw_json
) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (source, source_id) DO UPDATE SET
    summary = excluded.summary,
    severity = excluded.severity,
    cvss_vector = excluded.cvss_vector,
    published_at = excluded.published_at,
    modified_at = excluded.modified_at,
    raw_json = excluded.raw_json
RETURNING id, source, source_id, summary, severity, cvss_vector, published_at, modified_at, raw_json;

-- name: GetAdvisoryBySourceID :one
SELECT id, source, source_id, summary, severity, cvss_vector, published_at, modified_at, raw_json
FROM advisories
WHERE source = ? AND source_id = ?;

-- name: LinkAdvisoryToUpstream :exec
INSERT OR IGNORE INTO advisory_upstreams (advisory_id, upstream_id)
VALUES (?, ?);

-- name: ListAdvisoriesForUpstream :many
SELECT a.id, a.source, a.source_id, a.summary, a.severity, a.cvss_vector, a.published_at, a.modified_at, a.raw_json
FROM advisories AS a
JOIN advisory_upstreams AS au ON au.advisory_id = a.id
WHERE au.upstream_id = ?
ORDER BY a.source, a.source_id;
