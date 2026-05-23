CREATE TABLE upstreams (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    clone_url TEXT NOT NULL,
    package_ecosystem TEXT,
    package_name TEXT,
    last_ingested_at DATETIME
);

CREATE TABLE forks (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    clone_url TEXT NOT NULL,
    upstream_id INTEGER NOT NULL,
    tracked_ref TEXT NOT NULL DEFAULT 'HEAD',
    FOREIGN KEY (upstream_id) REFERENCES upstreams(id) ON DELETE CASCADE
);

CREATE TABLE advisories (
    id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,
    source_id TEXT NOT NULL,
    summary TEXT NOT NULL,
    severity TEXT,
    cvss_vector TEXT,
    published_at DATETIME,
    modified_at DATETIME,
    raw_json TEXT NOT NULL,
    UNIQUE (source, source_id)
);

CREATE TABLE advisory_upstreams (
    advisory_id INTEGER NOT NULL,
    upstream_id INTEGER NOT NULL,
    PRIMARY KEY (advisory_id, upstream_id),
    FOREIGN KEY (advisory_id) REFERENCES advisories(id) ON DELETE CASCADE,
    FOREIGN KEY (upstream_id) REFERENCES upstreams(id) ON DELETE CASCADE
);

CREATE TABLE fix_commits (
    id INTEGER PRIMARY KEY,
    advisory_id INTEGER NOT NULL,
    upstream_id INTEGER NOT NULL,
    commit_sha TEXT NOT NULL,
    confidence TEXT NOT NULL,
    FOREIGN KEY (advisory_id) REFERENCES advisories(id) ON DELETE CASCADE,
    FOREIGN KEY (upstream_id) REFERENCES upstreams(id) ON DELETE CASCADE,
    UNIQUE (advisory_id, upstream_id, commit_sha)
);

CREATE TABLE scans (
    id INTEGER PRIMARY KEY,
    fork_id INTEGER NOT NULL,
    started_at DATETIME NOT NULL,
    finished_at DATETIME,
    fork_head_sha TEXT NOT NULL,
    upstream_head_sha TEXT NOT NULL,
    status TEXT NOT NULL,
    FOREIGN KEY (fork_id) REFERENCES forks(id) ON DELETE CASCADE
);

CREATE TABLE findings (
    id INTEGER PRIMARY KEY,
    scan_id INTEGER NOT NULL,
    advisory_id INTEGER NOT NULL,
    fix_commit_sha TEXT NOT NULL,
    status TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE,
    FOREIGN KEY (advisory_id) REFERENCES advisories(id) ON DELETE CASCADE
);
