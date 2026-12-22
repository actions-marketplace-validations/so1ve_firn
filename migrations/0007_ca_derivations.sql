ALTER TABLE store_paths ADD COLUMN ca TEXT;

ALTER TABLE cache_stats ADD COLUMN main_build_traces INTEGER NOT NULL DEFAULT 0;
ALTER TABLE cache_stats ADD COLUMN pr_build_traces INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS build_traces (
    id               INTEGER PRIMARY KEY,
    owner_id         TEXT NOT NULL,
    scope            TEXT NOT NULL,
    drv_path         TEXT NOT NULL,
    output_name      TEXT NOT NULL,
    out_path         TEXT NOT NULL,
    out_store_hash   TEXT NOT NULL,
    signature        TEXT NOT NULL,
    created_at       INTEGER NOT NULL,
    last_accessed_at INTEGER NOT NULL,
    UNIQUE(scope, drv_path, output_name)
);

CREATE INDEX IF NOT EXISTS idx_build_traces_scope_accessed
    ON build_traces(scope, last_accessed_at);

CREATE INDEX IF NOT EXISTS idx_build_traces_owner
    ON build_traces(owner_id);

CREATE INDEX IF NOT EXISTS idx_build_traces_scope_out_hash
    ON build_traces(scope, out_store_hash);

CREATE TRIGGER IF NOT EXISTS trg_build_traces_insert_stats
AFTER INSERT ON build_traces
BEGIN
    UPDATE cache_stats
    SET main_build_traces = main_build_traces + (NEW.scope = 'main'),
        pr_build_traces = pr_build_traces + (NEW.scope != 'main')
    WHERE id = 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_build_traces_delete_stats
AFTER DELETE ON build_traces
BEGIN
    UPDATE cache_stats
    SET main_build_traces = main_build_traces - (OLD.scope = 'main'),
        pr_build_traces = pr_build_traces - (OLD.scope != 'main')
    WHERE id = 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_build_traces_update_scope_stats
AFTER UPDATE OF scope ON build_traces
WHEN OLD.scope != NEW.scope
BEGIN
    UPDATE cache_stats
    SET main_build_traces = main_build_traces + (NEW.scope = 'main') - (OLD.scope = 'main'),
        pr_build_traces = pr_build_traces + (NEW.scope != 'main') - (OLD.scope != 'main')
    WHERE id = 1;
END;
