-- +goose Up
-- Offline isolated executor state (additive, isolated_jobs only): the per-step sandbox generation,
-- the durable workload release fence, and the final success intent recorded before an output upload.
ALTER TABLE isolated_jobs ADD COLUMN sandbox_generation TEXT COLLATE "C" NOT NULL DEFAULT '';
ALTER TABLE isolated_jobs ADD COLUMN workload_released BIGINT NOT NULL DEFAULT 0;
ALTER TABLE isolated_jobs ADD COLUMN final_succeeded BIGINT NOT NULL DEFAULT 0;
ALTER TABLE isolated_jobs ADD COLUMN sink_key TEXT COLLATE "C" NOT NULL DEFAULT '';
ALTER TABLE isolated_jobs ADD COLUMN output_digest TEXT COLLATE "C" NOT NULL DEFAULT '';
ALTER TABLE isolated_jobs ADD COLUMN released_generation TEXT COLLATE "C" NOT NULL DEFAULT '';

-- Every sandbox generation ever begun, so a generation is never reused across steps or jobs.
CREATE TABLE isolated_sandbox_generations (
    sandbox_generation TEXT COLLATE "C" PRIMARY KEY,
    member_job_id      TEXT COLLATE "C" NOT NULL,
    created_at         TEXT COLLATE "C" NOT NULL
);

-- +goose Down
DROP TABLE isolated_sandbox_generations;
ALTER TABLE isolated_jobs DROP COLUMN released_generation;
ALTER TABLE isolated_jobs DROP COLUMN output_digest;
ALTER TABLE isolated_jobs DROP COLUMN sink_key;
ALTER TABLE isolated_jobs DROP COLUMN final_succeeded;
ALTER TABLE isolated_jobs DROP COLUMN workload_released;
ALTER TABLE isolated_jobs DROP COLUMN sandbox_generation;
