-- +goose Up
-- An administrator's release of one component: downloads are not blocked
-- by scanning while it applies. It applies to the content it was made for
-- (content_rev) and until expires_at; changed content is gated again.
CREATE TABLE component_releases (
    component_id  uuid PRIMARY KEY REFERENCES components(id) ON DELETE CASCADE,
    content_rev   bigint NOT NULL,
    reason        text NOT NULL CHECK (reason <> ''),
    expires_at    timestamptz,
    created_by    text NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE component_releases;
