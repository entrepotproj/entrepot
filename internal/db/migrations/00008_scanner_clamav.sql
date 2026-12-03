-- +goose Up
-- ClamAV scanners (file content through clamav-rest).
ALTER TABLE scanners DROP CONSTRAINT IF EXISTS scanners_type_check;
ALTER TABLE scanners ADD CONSTRAINT scanners_type_check
    CHECK (type IN ('trivy', 'grype', 'webhook', 'metadefender', 'clamav'));

-- +goose Down
DELETE FROM scanners WHERE type = 'clamav';
ALTER TABLE scanners DROP CONSTRAINT IF EXISTS scanners_type_check;
ALTER TABLE scanners ADD CONSTRAINT scanners_type_check
    CHECK (type IN ('trivy', 'grype', 'webhook', 'metadefender'));
