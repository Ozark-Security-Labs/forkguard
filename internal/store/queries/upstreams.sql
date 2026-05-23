-- name: GetUpstreamByName :one
SELECT id, name, clone_url, package_ecosystem, package_name, last_ingested_at
FROM upstreams
WHERE name = ?;

-- name: CreateUpstream :one
INSERT INTO upstreams (name, clone_url, package_ecosystem, package_name)
VALUES (?, ?, ?, ?)
RETURNING id, name, clone_url, package_ecosystem, package_name, last_ingested_at;

-- name: UpdateUpstreamIngestedAt :exec
UPDATE upstreams
SET last_ingested_at = ?
WHERE id = ?;
