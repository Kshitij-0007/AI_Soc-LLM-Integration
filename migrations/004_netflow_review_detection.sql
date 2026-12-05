ALTER TABLE netflow_review_batches
    ADD COLUMN actual_attacks integer,
    ADD COLUMN detected_attacks integer,
    ADD COLUMN false_alerts integer,
    ADD CONSTRAINT netflow_review_detection_counts CHECK (
        num_nonnulls(actual_attacks, detected_attacks, false_alerts) = 0 OR (
            num_nonnulls(actual_attacks, detected_attacks, false_alerts) = 3
            AND actual_attacks BETWEEN 0 AND total
            AND detected_attacks BETWEEN 0 AND actual_attacks
            AND false_alerts BETWEEN 0 AND total - actual_attacks
        )
    );
