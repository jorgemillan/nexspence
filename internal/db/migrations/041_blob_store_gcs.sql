-- +goose Up
-- Google Cloud Storage adapter (spec 50): allow blob stores of type 'gcs'
-- alongside local/s3/group/azure. Replaces the constraint last rewritten by
-- 033; every widening has to be its own migration because an already-shipped
-- Up is never rewritten.
ALTER TABLE blob_stores DROP CONSTRAINT IF EXISTS blob_stores_type_check;
ALTER TABLE blob_stores ADD CONSTRAINT blob_stores_type_check
    CHECK (type IN ('local', 's3', 'group', 'azure', 'gcs'));

-- +goose Down
-- Back to the constraint of 033's Up, azure included — not to 033's Down,
-- which would leave every azure row outside the CHECK. NOT VALID for the same
-- reason as there: validating would abort the rollback on the first gcs row,
-- and rewriting one would point a store holding real blobs somewhere it never
-- was. Existing gcs rows stay as they are; new ones, and updates to the
-- existing ones, are rejected from here on.
ALTER TABLE blob_stores DROP CONSTRAINT IF EXISTS blob_stores_type_check;
ALTER TABLE blob_stores ADD CONSTRAINT blob_stores_type_check
    CHECK (type IN ('local', 's3', 'group', 'azure')) NOT VALID;
