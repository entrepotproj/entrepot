-- +goose Up
-- Processes running scan workers: which scanner types they take and the
-- scanner CLI versions they found, so administrators can see what runs
-- where and the scanner test can ask the workers that run the scans.
CREATE TABLE scan_workers (
    id                text PRIMARY KEY,
    host              text NOT NULL DEFAULT '',
    entrepot_version  text NOT NULL DEFAULT '',
    -- NULL: every type.
    scanner_types     text[],
    workers           integer NOT NULL DEFAULT 0,
    -- Scanner name -> {version, dbVersion, error, probedAt}.
    scanners          jsonb NOT NULL DEFAULT '{}',
    started_at        timestamptz NOT NULL DEFAULT now(),
    seen_at           timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE scan_workers;
