-- name: UpsertFixCommit :one
INSERT INTO fix_commits (advisory_id, upstream_id, commit_sha, confidence)
VALUES (?, ?, ?, ?)
ON CONFLICT (advisory_id, upstream_id, commit_sha) DO UPDATE SET
    confidence = excluded.confidence
RETURNING id, advisory_id, upstream_id, commit_sha, confidence;

-- name: ListFixCommitsForAdvisoryAndUpstream :many
SELECT id, advisory_id, upstream_id, commit_sha, confidence
FROM fix_commits
WHERE advisory_id = ? AND upstream_id = ?
ORDER BY commit_sha;

-- name: CountFixCommitsByConfidence :many
SELECT confidence, COUNT(*) AS count
FROM fix_commits
GROUP BY confidence
ORDER BY confidence;
