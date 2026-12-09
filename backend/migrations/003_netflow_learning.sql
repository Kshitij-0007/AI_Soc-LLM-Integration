CREATE TABLE netflow_review_batches (
    digest text PRIMARY KEY,
    source text NOT NULL,
    model_id uuid NOT NULL REFERENCES model_versions(model_id),
    feature_version text NOT NULL,
    reviewed_at timestamptz NOT NULL DEFAULT now(),
    total integer NOT NULL CHECK (total > 0),
    correct integer NOT NULL CHECK (correct BETWEEN 0 AND total),
    decision jsonb
);

CREATE TABLE netflow_pattern_memory (
    feature_version text NOT NULL,
    fingerprint text NOT NULL,
    features jsonb NOT NULL,
    reviewed_label text NOT NULL,
    last_batch text NOT NULL REFERENCES netflow_review_batches(digest),
    observations bigint NOT NULL CHECK (observations > 0),
    PRIMARY KEY (feature_version, fingerprint)
);

