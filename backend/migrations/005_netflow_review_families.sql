ALTER TABLE netflow_review_batches
    ADD COLUMN family_outcomes jsonb
    CHECK (jsonb_typeof(family_outcomes) = 'object');
