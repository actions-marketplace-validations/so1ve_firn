ALTER TABLE blobs ADD COLUMN ref_count INTEGER NOT NULL DEFAULT 0;

UPDATE blobs
SET ref_count = (SELECT COUNT(*) FROM store_paths WHERE blob_id = blobs.id);

CREATE INDEX IF NOT EXISTS idx_blobs_unreferenced
    ON blobs(owner_id)
    WHERE ref_count = 0 AND gc_blocked = 0;

CREATE INDEX IF NOT EXISTS idx_blobs_owner_pkg_manifest
    ON blobs(owner_id, ghcr_package, manifest_digest);

CREATE INDEX IF NOT EXISTS idx_store_paths_scope_accessed
    ON store_paths(scope, last_accessed_at);

CREATE TABLE IF NOT EXISTS cache_stats (
    id                   INTEGER PRIMARY KEY CHECK (id = 1),
    main_paths           INTEGER NOT NULL DEFAULT 0,
    pr_paths             INTEGER NOT NULL DEFAULT 0,
    last_main_lru_at     INTEGER NOT NULL DEFAULT 0,
    last_orphan_sweep_at INTEGER NOT NULL DEFAULT 0
);

INSERT INTO cache_stats (id, main_paths, pr_paths, last_main_lru_at, last_orphan_sweep_at)
VALUES (
    1,
    (SELECT COUNT(*) FROM store_paths WHERE scope = 'main'),
    (SELECT COUNT(*) FROM store_paths WHERE scope != 'main'),
    0,
    0
)
ON CONFLICT(id) DO UPDATE SET
    main_paths = excluded.main_paths,
    pr_paths = excluded.pr_paths;

CREATE TABLE IF NOT EXISTS owner_stats (
    owner_id    TEXT PRIMARY KEY,
    total_blobs INTEGER NOT NULL DEFAULT 0,
    total_bytes INTEGER NOT NULL DEFAULT 0
);

INSERT INTO owner_stats (owner_id, total_blobs, total_bytes)
SELECT owner_id, COUNT(*), COALESCE(SUM(file_size), 0)
FROM blobs
GROUP BY owner_id
ON CONFLICT(owner_id) DO UPDATE SET
    total_blobs = excluded.total_blobs,
    total_bytes = excluded.total_bytes;

CREATE TRIGGER IF NOT EXISTS trg_store_paths_insert_stats
AFTER INSERT ON store_paths
BEGIN
    UPDATE blobs SET ref_count = ref_count + 1 WHERE id = NEW.blob_id;
    UPDATE cache_stats
    SET main_paths = main_paths + (NEW.scope = 'main'),
        pr_paths = pr_paths + (NEW.scope != 'main')
    WHERE id = 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_store_paths_delete_stats
AFTER DELETE ON store_paths
BEGIN
    UPDATE blobs SET ref_count = ref_count - 1 WHERE id = OLD.blob_id;
    UPDATE cache_stats
    SET main_paths = main_paths - (OLD.scope = 'main'),
        pr_paths = pr_paths - (OLD.scope != 'main')
    WHERE id = 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_store_paths_update_blob_stats
AFTER UPDATE OF blob_id ON store_paths
WHEN OLD.blob_id != NEW.blob_id
BEGIN
    UPDATE blobs SET ref_count = ref_count - 1 WHERE id = OLD.blob_id;
    UPDATE blobs SET ref_count = ref_count + 1 WHERE id = NEW.blob_id;
END;

CREATE TRIGGER IF NOT EXISTS trg_store_paths_update_scope_stats
AFTER UPDATE OF scope ON store_paths
WHEN OLD.scope != NEW.scope
BEGIN
    UPDATE cache_stats
    SET main_paths = main_paths + (NEW.scope = 'main') - (OLD.scope = 'main'),
        pr_paths = pr_paths + (NEW.scope != 'main') - (OLD.scope != 'main')
    WHERE id = 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_blobs_insert_stats
AFTER INSERT ON blobs
BEGIN
    INSERT INTO owner_stats (owner_id, total_blobs, total_bytes)
    VALUES (NEW.owner_id, 1, NEW.file_size)
    ON CONFLICT(owner_id) DO UPDATE SET
        total_blobs = owner_stats.total_blobs + 1,
        total_bytes = owner_stats.total_bytes + NEW.file_size;
END;

CREATE TRIGGER IF NOT EXISTS trg_blobs_delete_stats
AFTER DELETE ON blobs
BEGIN
    UPDATE owner_stats
    SET total_blobs = total_blobs - 1,
        total_bytes = total_bytes - OLD.file_size
    WHERE owner_id = OLD.owner_id;
END;

CREATE TRIGGER IF NOT EXISTS trg_blobs_update_size_stats
AFTER UPDATE OF file_size ON blobs
WHEN OLD.file_size != NEW.file_size
BEGIN
    UPDATE owner_stats
    SET total_bytes = total_bytes + (NEW.file_size - OLD.file_size)
    WHERE owner_id = NEW.owner_id;
END;
