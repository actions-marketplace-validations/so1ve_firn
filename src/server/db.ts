import { MAIN_SCOPE, prScope } from "../shared/format.ts";
import {
  buildTraceKeyString,
  storePathBasename,
} from "../shared/nix-format.ts";
import type {
  BlockedBlob,
  BuildTraceKey,
  OwnerStatusSummary,
  PrScopeSummary,
  StorePathSummary,
} from "../shared/protocol.ts";
import type { LoadedOwner } from "./config.ts";

export const TOUCH_THROTTLE_SECONDS = 86_400;

const SQL_BIND_CHUNK = 80;
const COMMIT_BATCH_SIZE = 40;
const EVICT_PAGE_SIZE = 1000;
const JSON_EACH_CHUNK = 5000;
const prScopeExpr = (prefix = "") =>
  `'pr:' || ${prefix}owner_id || ':' || ${prefix}repo || ':' || ${prefix}pr_number`;
const PR_SCOPE_EXPR = prScopeExpr();
const UNREFERENCED_MANIFESTS_SELECT = `SELECT id, manifest_digest AS manifestDigest
  FROM blobs
  WHERE owner_id = ?1
    AND ghcr_package = ?2
    AND ref_count = 0
    AND gc_blocked = 0
    AND ghcr_version_id IS NULL`;
const BLOB_SELECT =
  "b.id, b.owner_id AS ownerId, b.ghcr_package AS ghcrPackage, b.manifest_digest AS manifestDigest, b.blob_digest AS blobDigest, b.ghcr_version_id AS ghcrVersionId";

export type SqlParam = string | number | null;
export interface SqlStatement {
  sql: string;
  params?: readonly SqlParam[];
  wantRows?: boolean;
}
export interface SqlRunResult {
  changes: number;
  rows?: Record<string, unknown>[];
}
export interface StorePathKey {
  scope: string;
  storeHash: string;
}
export interface ScopedBuildTraceKey {
  scope: string;
  drvPath: string;
  outputName: string;
}
export interface CommitResult {
  committed: number;
  overwritten: StorePathKey[];
  overwrittenBuildTraces: ScopedBuildTraceKey[];
}

export interface SqlDatabase {
  readonly maxBindParams?: number;
  first: <T>(sql: string, params?: readonly SqlParam[]) => Promise<T | null>;
  all: <T>(sql: string, params?: readonly SqlParam[]) => Promise<T[]>;
  run: (sql: string, params?: readonly SqlParam[]) => Promise<SqlRunResult>;
  batch: (
    statements: readonly SqlStatement[],
  ) => Promise<readonly SqlRunResult[]>;
}

export interface CloseableSqlDatabase extends SqlDatabase {
  close: () => void;
}

export type D1Queryable = Pick<D1Database, "prepare" | "batch">;

export function d1Adapter(db: D1Queryable): SqlDatabase {
  const prepare = (sql: string, params: readonly SqlParam[] = []) =>
    params.length > 0 ? db.prepare(sql).bind(...params) : db.prepare(sql);

  return {
    first: <T>(sql: string, params?: readonly SqlParam[]) =>
      prepare(sql, params).first<T>(),
    all: async <T>(sql: string, params?: readonly SqlParam[]): Promise<T[]> =>
      (await prepare(sql, params).all<T>()).results,
    run: async (sql: string, params?: readonly SqlParam[]) => {
      const res = await prepare(sql, params).run();

      return {
        changes:
          res.results.length > 0 ? res.results.length : (res.meta.changes ?? 0),
      };
    },
    async batch(statements: readonly SqlStatement[]) {
      if (statements.length === 0) {
        return [];
      }
      const results = await db.batch(
        statements.map((s) => prepare(s.sql, s.params)),
      );

      return results.map((res, i) => ({
        changes:
          res.results.length > 0 ? res.results.length : (res.meta.changes ?? 0),
        ...(statements[i]?.wantRows
          ? { rows: res.results as Record<string, unknown>[] }
          : {}),
      }));
    },
  };
}

export interface BlobRecord {
  id: number;
  ownerId: string;
  ghcrPackage: string;
  manifestDigest: string;
  blobDigest: string;
  ghcrVersionId: number | null;
}

export interface StoredNarInfo {
  id: number;
  storePath: string;
  narHash: string;
  narSize: number;
  fileHash: string;
  fileSize: number;
  blobDigest: string;
  deriver: string | null;
  references: string[];
  ca: string | null;
  signature: string;
  lastAccessedAt: number;
}

export interface CommitRecord {
  ownerId: string;
  scope: string;
  prInfo: { repo: string; number: number } | null;
  ghcrPackage: string;
  manifestDigest: string;
  blobDigest: string;
  fileSize: number;
  storeHash: string;
  storePath: string;
  narHash: string;
  narSize: number;
  fileHash: string;
  deriver: string | null;
  references: string[];
  ca?: string | null;
  signature: string;
  now: number;
}

export interface BuildTraceCommitRecord {
  ownerId: string;
  scope: string;
  prInfo: { repo: string; number: number } | null;
  drvPath: string;
  outputName: string;
  outPath: string;
  outStoreHash: string;
  signature: string;
  now: number;
}

export interface StoredBuildTrace {
  id: number;
  drvPath: string;
  outputName: string;
  outPath: string;
  signature: string;
  lastAccessedAt: number;
}

export interface CacheStats {
  mainPaths: number;
  prPaths: number;
  mainBuildTraces: number;
  prBuildTraces: number;
  activePrs: number;
}

export interface GcScheduleState {
  lastMainLruAt: number;
  lastOrphanSweepAt: number;
}

export interface GcPackageCursor {
  nextOffset: number;
  scanStartedAt: number;
}

const bindChunk = (db: SqlDatabase): number =>
  db.maxBindParams ?? SQL_BIND_CHUNK;

function chunks<T>(items: readonly T[], size = SQL_BIND_CHUNK): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += size) {
    out.push(items.slice(i, i + size));
  }

  return out;
}

const placeholders = (count: number, offset = 1): string =>
  Array.from({ length: count }, (_, i) => `?${i + offset}`).join(", ");

export async function existingStoreHashes(
  db: SqlDatabase,
  scope: string,
  hashes: readonly string[],
): Promise<Set<string>> {
  const present = new Set<string>();
  const isMain = scope === MAIN_SCOPE;
  for (const chunk of chunks(hashes, bindChunk(db))) {
    const rows = await db.all<{ store_hash: string }>(
      isMain
        ? `SELECT store_hash FROM store_paths
           WHERE scope = 'main' AND store_hash IN (${placeholders(chunk.length)})`
        : `SELECT DISTINCT store_hash FROM store_paths
           WHERE scope IN (?1, 'main') AND store_hash IN (${placeholders(chunk.length, 2)})`,
      isMain ? chunk : [scope, ...chunk],
    );
    for (const row of rows) {
      present.add(row.store_hash);
    }
  }

  return present;
}

export async function existingBuildTraces(
  db: SqlDatabase,
  scope: string,
  keys: readonly BuildTraceKey[],
): Promise<Set<string>> {
  const present = new Set<string>();
  const isMain = scope === MAIN_SCOPE;
  const chunkSize = Math.max(
    1,
    Math.floor((bindChunk(db) - (isMain ? 0 : 1)) / 2),
  );
  for (const chunk of chunks(keys, chunkSize)) {
    const offset = isMain ? 1 : 2;
    const valueTuples = chunk
      .map((_, i) => `(?${offset + i * 2}, ?${offset + i * 2 + 1})`)
      .join(", ");
    const keyParams = chunk.flatMap((k) => [k.drv_path, k.output_name]);
    const rows = await db.all<{ drv_path: string; output_name: string }>(
      isMain
        ? `SELECT drv_path, output_name FROM build_traces
           WHERE scope = 'main' AND (drv_path, output_name) IN (VALUES ${valueTuples})`
        : `SELECT DISTINCT drv_path, output_name FROM build_traces
           WHERE scope IN (?1, 'main') AND (drv_path, output_name) IN (VALUES ${valueTuples})`,
      isMain ? keyParams : [scope, ...keyParams],
    );
    for (const row of rows) {
      present.add(buildTraceKeyString(row.drv_path, row.output_name));
    }
  }

  return present;
}

function setPrScopeUpsert(
  prUpserts: Map<string, SqlStatement>,
  ownerId: string,
  scope: string,
  prInfo: { repo: string; number: number } | null,
  now: number,
): void {
  if (!prInfo) {
    return;
  }
  prUpserts.set(scope, {
    sql: `INSERT INTO pr_scopes (owner_id, repo, pr_number, updated_at)
          VALUES (?1, ?2, ?3, ?4)
          ON CONFLICT(owner_id, repo, pr_number) DO UPDATE SET
            updated_at = excluded.updated_at
          WHERE updated_at < excluded.updated_at`,
    params: [ownerId, prInfo.repo, prInfo.number, now],
  });
}

export async function commitEntries(
  db: SqlDatabase,
  records: readonly CommitRecord[],
  touchThrottleSeconds: number = TOUCH_THROTTLE_SECONDS,
  buildTraces: readonly BuildTraceCommitRecord[] = [],
): Promise<CommitResult> {
  if (records.length === 0 && buildTraces.length === 0) {
    return { committed: 0, overwritten: [], overwrittenBuildTraces: [] };
  }

  const overwritten: StorePathKey[] = [];
  const seenOverwritten = new Set<string>();
  for (const recordChunk of chunks(records, COMMIT_BATCH_SIZE)) {
    const hashesByScope = new Map<string, Set<string>>();
    for (const r of recordChunk) {
      let hashes = hashesByScope.get(r.scope);
      if (!hashes) {
        hashes = new Set();
        hashesByScope.set(r.scope, hashes);
      }
      hashes.add(r.storeHash);
    }

    for (const [scope, hashSet] of hashesByScope) {
      for (const hashChunk of chunks([...hashSet], bindChunk(db))) {
        const existingRows = await db.all<{ storeHash: string }>(
          `SELECT store_hash AS storeHash FROM store_paths
           WHERE scope = ?1 AND store_hash IN (${placeholders(hashChunk.length, 2)})`,
          [scope, ...hashChunk],
        );
        for (const row of existingRows) {
          const key = `${scope}\0${row.storeHash}`;
          if (!seenOverwritten.has(key)) {
            seenOverwritten.add(key);
            overwritten.push({ scope, storeHash: row.storeHash });
          }
        }
      }
    }

    const blobUpserts = new Map<string, SqlStatement>();
    const pathUpserts: SqlStatement[] = [];
    const prUpserts = new Map<string, SqlStatement>();

    for (const r of recordChunk) {
      blobUpserts.set(`${r.ownerId}\0${r.ghcrPackage}\0${r.blobDigest}`, {
        sql: `INSERT INTO blobs (owner_id, ghcr_package, manifest_digest, blob_digest, file_size, created_at)
              VALUES (?1, ?2, ?3, ?4, ?5, ?6)
              ON CONFLICT(owner_id, ghcr_package, blob_digest) DO UPDATE SET
                manifest_digest = excluded.manifest_digest,
                file_size = excluded.file_size,
                ghcr_version_id = CASE
                  WHEN manifest_digest != excluded.manifest_digest THEN NULL
                  ELSE ghcr_version_id
                END,
                gc_blocked = 0,
                gc_block_reason = NULL
              WHERE manifest_digest != excluded.manifest_digest
                 OR file_size != excluded.file_size
                 OR gc_blocked != 0
                 OR gc_block_reason IS NOT NULL`,
        params: [
          r.ownerId,
          r.ghcrPackage,
          r.manifestDigest,
          r.blobDigest,
          r.fileSize,
          r.now,
        ],
      });
      pathUpserts.push({
        sql: `INSERT INTO store_paths (
                scope, store_hash, store_path, nar_hash, nar_size,
                file_hash, blob_id, deriver, references_json, ca, signature,
                created_at, last_accessed_at
              ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                (SELECT id FROM blobs WHERE owner_id = ?7 AND ghcr_package = ?8 AND blob_digest = ?9),
                ?10, ?11, ?12, ?13, ?14, ?14
              )
              ON CONFLICT(scope, store_hash) DO UPDATE SET
                store_path = excluded.store_path,
                nar_hash = excluded.nar_hash,
                nar_size = excluded.nar_size,
                file_hash = excluded.file_hash,
                blob_id = excluded.blob_id,
                deriver = excluded.deriver,
                references_json = excluded.references_json,
                ca = excluded.ca,
                signature = excluded.signature,
                last_accessed_at = excluded.last_accessed_at
              WHERE store_path != excluded.store_path
                 OR nar_hash != excluded.nar_hash
                 OR nar_size != excluded.nar_size
                 OR file_hash != excluded.file_hash
                 OR blob_id != excluded.blob_id
                 OR deriver IS NOT excluded.deriver
                 OR references_json != excluded.references_json
                 OR ca IS NOT excluded.ca
                 OR signature != excluded.signature
                 OR last_accessed_at <= excluded.last_accessed_at - MAX(1, ?15)`,
        params: [
          r.scope,
          r.storeHash,
          r.storePath,
          r.narHash,
          r.narSize,
          r.fileHash,
          r.ownerId,
          r.ghcrPackage,
          r.blobDigest,
          r.deriver,
          JSON.stringify(r.references),
          r.ca ?? null,
          r.signature,
          r.now,
          touchThrottleSeconds,
        ],
      });
      setPrScopeUpsert(prUpserts, r.ownerId, r.scope, r.prInfo, r.now);
    }

    await db.batch([
      ...blobUpserts.values(),
      ...pathUpserts,
      ...prUpserts.values(),
    ]);
  }

  const overwrittenBuildTraces: ScopedBuildTraceKey[] = [];
  const seenOverwrittenTraces = new Set<string>();
  const traceKeyChunkSize = Math.max(1, Math.floor((bindChunk(db) - 1) / 2));
  for (const traceChunk of chunks(buildTraces, COMMIT_BATCH_SIZE)) {
    const keysByScope = new Map<
      string,
      Map<string, { drvPath: string; outputName: string }>
    >();
    const traceUpserts: SqlStatement[] = [];
    const prUpserts = new Map<string, SqlStatement>();

    for (const t of traceChunk) {
      let scopeKeys = keysByScope.get(t.scope);
      if (!scopeKeys) {
        scopeKeys = new Map();
        keysByScope.set(t.scope, scopeKeys);
      }
      scopeKeys.set(buildTraceKeyString(t.drvPath, t.outputName), {
        drvPath: t.drvPath,
        outputName: t.outputName,
      });

      traceUpserts.push({
        sql: `INSERT INTO build_traces (
                owner_id, scope, drv_path, output_name, out_path, out_store_hash,
                signature, created_at, last_accessed_at
              ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)
              ON CONFLICT(scope, drv_path, output_name) DO UPDATE SET
                owner_id = excluded.owner_id,
                out_path = excluded.out_path,
                out_store_hash = excluded.out_store_hash,
                signature = excluded.signature,
                last_accessed_at = excluded.last_accessed_at
              WHERE owner_id != excluded.owner_id
                 OR out_path != excluded.out_path
                 OR out_store_hash != excluded.out_store_hash
                 OR signature != excluded.signature
                 OR last_accessed_at <= excluded.last_accessed_at - MAX(1, ?9)`,
        params: [
          t.ownerId,
          t.scope,
          t.drvPath,
          t.outputName,
          t.outPath,
          t.outStoreHash,
          t.signature,
          t.now,
          touchThrottleSeconds,
        ],
      });
      setPrScopeUpsert(prUpserts, t.ownerId, t.scope, t.prInfo, t.now);
    }

    for (const [scope, scopeKeys] of keysByScope) {
      for (const keyChunk of chunks(
        [...scopeKeys.values()],
        traceKeyChunkSize,
      )) {
        const valueTuples = keyChunk
          .map((_, i) => `(?${2 + i * 2}, ?${3 + i * 2})`)
          .join(", ");
        const keyParams = keyChunk.flatMap((k) => [k.drvPath, k.outputName]);
        const existingRows = await db.all<{
          drvPath: string;
          outputName: string;
        }>(
          `SELECT drv_path AS drvPath, output_name AS outputName FROM build_traces
           WHERE scope = ?1 AND (drv_path, output_name) IN (VALUES ${valueTuples})`,
          [scope, ...keyParams],
        );
        for (const row of existingRows) {
          const key = `${scope}\0${row.drvPath}\0${row.outputName}`;
          if (!seenOverwrittenTraces.has(key)) {
            seenOverwrittenTraces.add(key);
            overwrittenBuildTraces.push({
              scope,
              drvPath: row.drvPath,
              outputName: row.outputName,
            });
          }
        }
      }
    }

    await db.batch([...traceUpserts, ...prUpserts.values()]);
  }

  return { committed: records.length, overwritten, overwrittenBuildTraces };
}

export async function getNarInfo(
  db: SqlDatabase,
  scope: string,
  storeHash: string,
): Promise<StoredNarInfo | null> {
  const isMain = scope === MAIN_SCOPE;
  const row = await db.first<
    Omit<StoredNarInfo, "references"> & { references_json: string }
  >(
    `SELECT sp.id, sp.store_path AS storePath, sp.nar_hash AS narHash,
            sp.nar_size AS narSize, sp.file_hash AS fileHash,
            b.file_size AS fileSize, b.blob_digest AS blobDigest,
            sp.deriver, sp.references_json, sp.ca, sp.signature,
            sp.last_accessed_at AS lastAccessedAt
     FROM store_paths sp
     JOIN blobs b ON b.id = sp.blob_id
     WHERE ${
       isMain
         ? "sp.scope = 'main' AND sp.store_hash = ?1"
         : "sp.scope IN (?1, 'main') AND sp.store_hash = ?2 ORDER BY CASE WHEN sp.scope = ?1 THEN 0 ELSE 1 END"
     }
     LIMIT 1`,
    isMain ? [storeHash] : [scope, storeHash],
  );
  if (!row) {
    return null;
  }

  const { references_json, ...rest } = row;

  return { ...rest, references: JSON.parse(references_json) as string[] };
}

export function getBuildTrace(
  db: SqlDatabase,
  scope: string,
  drvPath: string,
  outputName: string,
): Promise<StoredBuildTrace | null> {
  const isMain = scope === MAIN_SCOPE;

  return db.first<StoredBuildTrace>(
    `SELECT id, drv_path AS drvPath, output_name AS outputName,
            out_path AS outPath, signature,
            last_accessed_at AS lastAccessedAt
     FROM build_traces
     WHERE ${
       isMain
         ? "scope = 'main' AND drv_path = ?1 AND output_name = ?2"
         : "scope IN (?1, 'main') AND drv_path = ?2 AND output_name = ?3 ORDER BY CASE WHEN scope = ?1 THEN 0 ELSE 1 END"
     }
     LIMIT 1`,
    isMain ? [drvPath, outputName] : [scope, drvPath, outputName],
  );
}

export interface DownloadBlobRecord extends BlobRecord {
  storePathId: number;
  lastAccessedAt: number;
}

export function getBlobForDownload(
  db: SqlDatabase,
  scope: string,
  blobDigest: string,
): Promise<DownloadBlobRecord | null> {
  const isMain = scope === MAIN_SCOPE;

  return db.first<DownloadBlobRecord>(
    `SELECT ${BLOB_SELECT}, sp.id AS storePathId, sp.last_accessed_at AS lastAccessedAt
     FROM blobs b
     JOIN store_paths sp ON sp.blob_id = b.id
     -- Unary + disqualifies scope indexes so SQLite always probes idx_store_paths_blob_id(blob_id)
     WHERE b.blob_digest = ?1 AND ${
       isMain
         ? "+sp.scope = 'main'"
         : "+sp.scope IN (?2, 'main') ORDER BY CASE WHEN sp.scope = ?2 THEN 0 ELSE 1 END"
     }
     LIMIT 1`,
    isMain ? [blobDigest] : [blobDigest, scope],
  );
}

async function touchTableAccessedThrottled(
  db: SqlDatabase,
  table: "store_paths" | "build_traces",
  id: number,
  now: number,
  touchThrottleSeconds: number,
): Promise<boolean> {
  const res = await db.run(
    `UPDATE ${table} SET last_accessed_at = ?1
     WHERE id = ?2 AND last_accessed_at < ?3`,
    [now, id, now - touchThrottleSeconds],
  );
  if (res.changes > 0) {
    return true;
  }
  const stillExists = await db.first<{ found: number }>(
    `SELECT 1 AS found FROM ${table} WHERE id = ?1`,
    [id],
  );

  return stillExists !== null;
}

export const touchAccessedThrottled = (
  db: SqlDatabase,
  id: number,
  now: number,
  touchThrottleSeconds: number = TOUCH_THROTTLE_SECONDS,
): Promise<boolean> =>
  touchTableAccessedThrottled(db, "store_paths", id, now, touchThrottleSeconds);

export const touchBuildTraceAccessedThrottled = (
  db: SqlDatabase,
  id: number,
  now: number,
  touchThrottleSeconds: number = TOUCH_THROTTLE_SECONDS,
): Promise<boolean> =>
  touchTableAccessedThrottled(
    db,
    "build_traces",
    id,
    now,
    touchThrottleSeconds,
  );

export interface DeletedEntries {
  paths: StorePathKey[];
  buildTraces: ScopedBuildTraceKey[];
}

export async function deletePrScope(
  db: SqlDatabase,
  ownerId: string,
  repo: string,
  prNumber: number,
): Promise<DeletedEntries> {
  const scope = prScope(ownerId, repo, prNumber);
  const [pathsRes, tracesRes] = await db.batch([
    {
      sql: "DELETE FROM store_paths WHERE scope = ?1 RETURNING scope, store_hash AS storeHash",
      params: [scope],
      wantRows: true,
    },
    {
      sql: "DELETE FROM build_traces WHERE scope = ?1 RETURNING scope, drv_path AS drvPath, output_name AS outputName",
      params: [scope],
      wantRows: true,
    },
    {
      sql: "DELETE FROM pr_scopes WHERE owner_id = ?1 AND repo = ?2 AND pr_number = ?3",
      params: [ownerId, repo, prNumber],
    },
  ]);

  return {
    paths: (pathsRes?.rows as unknown as StorePathKey[] | undefined) ?? [],
    buildTraces:
      (tracesRes?.rows as unknown as ScopedBuildTraceKey[] | undefined) ?? [],
  };
}

export async function evictExpiredPrScopes(
  db: SqlDatabase,
  cutoffTs: number,
  dryRun: boolean,
  evictedOut?: StorePathKey[],
  evictedTracesOut?: ScopedBuildTraceKey[],
): Promise<{ pathsRemoved: number; buildTracesRemoved: number }> {
  const hasExpired = await db.first<{ found: number }>(
    "SELECT 1 AS found FROM pr_scopes WHERE updated_at < ?1 LIMIT 1",
    [cutoffTs],
  );
  if (!hasExpired) {
    return { pathsRemoved: 0, buildTracesRemoved: 0 };
  }

  const expiredSubquery = `SELECT ${PR_SCOPE_EXPR} FROM pr_scopes WHERE updated_at < ?1`;
  if (dryRun) {
    const row = await db.first<{
      pathsRemoved: number;
      buildTracesRemoved: number;
    }>(
      `SELECT
         (SELECT COUNT(*) FROM store_paths WHERE scope IN (${expiredSubquery})) AS pathsRemoved,
         (SELECT COUNT(*) FROM build_traces WHERE scope IN (${expiredSubquery})) AS buildTracesRemoved`,
      [cutoffTs],
    );

    return row ?? { pathsRemoved: 0, buildTracesRemoved: 0 };
  }

  const wantPathRows = evictedOut !== undefined;
  const wantTraceRows = evictedTracesOut !== undefined;
  const [pathsRes, tracesRes] = await db.batch([
    {
      sql: `DELETE FROM store_paths WHERE scope IN (${expiredSubquery}) RETURNING ${wantPathRows ? "scope, store_hash AS storeHash" : "1"}`,
      params: [cutoffTs],
      wantRows: wantPathRows,
    },
    {
      sql: `DELETE FROM build_traces WHERE scope IN (${expiredSubquery}) RETURNING ${wantTraceRows ? "scope, drv_path AS drvPath, output_name AS outputName" : "1"}`,
      params: [cutoffTs],
      wantRows: wantTraceRows,
    },
    {
      sql: "DELETE FROM pr_scopes WHERE updated_at < ?1",
      params: [cutoffTs],
    },
  ]);
  if (evictedOut && pathsRes?.rows?.length) {
    evictedOut.push(...(pathsRes.rows as unknown as StorePathKey[]));
  }
  if (evictedTracesOut && tracesRes?.rows?.length) {
    evictedTracesOut.push(
      ...(tracesRes.rows as unknown as ScopedBuildTraceKey[]),
    );
  }

  return {
    pathsRemoved: pathsRes?.changes ?? 0,
    buildTracesRemoved: tracesRes?.changes ?? 0,
  };
}

export async function evictStaleMainBuildTraces(
  db: SqlDatabase,
  cutoffTs: number,
  dryRun: boolean,
  evictedMainHashes: readonly string[] = [],
  evictedTracesOut?: ScopedBuildTraceKey[],
): Promise<number> {
  let removed = 0;
  const wantRows = evictedTracesOut !== undefined;

  // Delete traces whose main store path was just evicted so no dangling .doi remains
  if (evictedMainHashes.length > 0) {
    const uniqueHashes = [...new Set(evictedMainHashes)];
    if (dryRun) {
      for (const hashChunk of chunks(uniqueHashes, bindChunk(db))) {
        const row = await db.first<{ count: number }>(
          `SELECT COUNT(*) AS count FROM build_traces
           WHERE scope = 'main' AND out_store_hash IN (${placeholders(hashChunk.length)})`,
          hashChunk,
        );
        removed += row?.count ?? 0;
      }
    } else {
      const statements: SqlStatement[] = chunks(
        uniqueHashes,
        bindChunk(db),
      ).map((hashChunk) => ({
        sql: `DELETE FROM build_traces
              WHERE scope = 'main' AND out_store_hash IN (${placeholders(hashChunk.length)})
              RETURNING ${wantRows ? "scope, drv_path AS drvPath, output_name AS outputName" : "1"}`,
        params: hashChunk,
        wantRows,
      }));
      for (const batch of chunks(statements)) {
        for (const res of await db.batch(batch)) {
          removed += res.changes;
          if (evictedTracesOut && res.rows?.length) {
            evictedTracesOut.push(
              ...(res.rows as unknown as ScopedBuildTraceKey[]),
            );
          }
        }
      }
    }
  }

  const staleCondition = `scope = 'main' AND last_accessed_at < ?1
    AND NOT EXISTS (
      SELECT 1 FROM store_paths sp
      WHERE sp.scope = 'main' AND sp.store_hash = build_traces.out_store_hash
    )`;
  const hasStale = await db.first<{ found: number }>(
    `SELECT 1 AS found FROM build_traces WHERE ${staleCondition} LIMIT 1`,
    [cutoffTs],
  );
  if (!hasStale) {
    return removed;
  }

  if (dryRun) {
    const row = await db.first<{ count: number }>(
      `SELECT COUNT(*) AS count FROM build_traces WHERE ${staleCondition}`,
      [cutoffTs],
    );

    return removed + (row?.count ?? 0);
  }

  const deleteChunkSize = Math.max(1, bindChunk(db) - 1);
  let lastId = 0;
  for (;;) {
    const page = await db.all<{ id: number }>(
      `SELECT id FROM build_traces
       WHERE ${staleCondition} AND id > ?2
       ORDER BY id
       LIMIT ?3`,
      [cutoffTs, lastId, EVICT_PAGE_SIZE],
    );
    if (page.length === 0) {
      break;
    }
    const pageIds = page.map((row) => row.id);
    const statements: SqlStatement[] = chunks(pageIds, deleteChunkSize).map(
      (idChunk) => ({
        sql: `DELETE FROM build_traces
              WHERE ${staleCondition} AND id IN (${placeholders(idChunk.length, 2)})
              RETURNING ${wantRows ? "scope, drv_path AS drvPath, output_name AS outputName" : "1"}`,
        params: [cutoffTs, ...idChunk],
        wantRows,
      }),
    );
    for (const batch of chunks(statements)) {
      for (const res of await db.batch(batch)) {
        removed += res.changes;
        if (evictedTracesOut && res.rows?.length) {
          evictedTracesOut.push(
            ...(res.rows as unknown as ScopedBuildTraceKey[]),
          );
        }
      }
    }
    if (page.length < EVICT_PAGE_SIZE) {
      break;
    }
    lastId = page.at(-1)!.id;
  }

  return removed;
}

export interface EvictMainPathsResult {
  removed: number;
  aborted: boolean;
  removedHashes: string[];
}

export async function evictStaleMainPaths(
  db: SqlDatabase,
  cutoffTs: number,
  dryRun: boolean,
  evictedOut?: StorePathKey[],
): Promise<EvictMainPathsResult> {
  const hasStale = await db.first<{ found: number }>(
    "SELECT 1 AS found FROM store_paths WHERE scope = 'main' AND last_accessed_at < ?1 LIMIT 1",
    [cutoffTs],
  );
  if (!hasStale) {
    return { removed: 0, aborted: false, removedHashes: [] };
  }

  const epochRow = await db.first<{ commitEpoch: number }>(
    "SELECT commit_epoch AS commitEpoch FROM cache_stats WHERE id = 1",
  );
  const commitEpoch = epochRow?.commitEpoch ?? 0;

  const nodes: {
    id: number;
    basename: string;
    lastAccessedAt: number;
    references: string[];
  }[] = [];
  interface MainPathRow {
    id: number;
    store_path: string;
    last_accessed_at: number;
    references_json: string;
  }
  // Keyset-page by immutable id so concurrent last_accessed_at touches cannot skip live roots
  let lastId = 0;
  for (;;) {
    const page: MainPathRow[] = await db.all<MainPathRow>(
      `SELECT id, store_path, last_accessed_at, references_json
       FROM store_paths
       WHERE scope = 'main' AND id > ?1
       ORDER BY id
       LIMIT ?2`,
      [lastId, EVICT_PAGE_SIZE],
    );
    for (const row of page) {
      nodes.push({
        id: row.id,
        basename: storePathBasename(row.store_path),
        lastAccessedAt: row.last_accessed_at,
        references: JSON.parse(row.references_json) as string[],
      });
    }
    if (page.length < EVICT_PAGE_SIZE) {
      break;
    }
    lastId = page.at(-1)!.id;
  }

  const byBasename = new Map(nodes.map((node, i) => [node.basename, i]));
  const liveRoots: { idx: number; ts: number }[] = [];
  for (const [i, node] of nodes.entries()) {
    if (node.lastAccessedAt >= cutoffTs) {
      liveRoots.push({ idx: i, ts: node.lastAccessedAt });
    }
  }

  // Active PR overlays depend on main paths without duplicating them; pin their transitive main deps
  const pinnedPrRoots = new Set<number>();
  let lastPrId = 0;
  const joinedPrScopeExpr = prScopeExpr("ps.");
  for (;;) {
    const prRows = await db.all<{ id: number; references_json: string }>(
      `SELECT sp.id, sp.references_json
       FROM pr_scopes ps
       JOIN store_paths sp ON sp.scope = ${joinedPrScopeExpr}
       WHERE sp.id > ?1
       ORDER BY sp.id
       LIMIT ?2`,
      [lastPrId, EVICT_PAGE_SIZE],
    );
    for (const prRow of prRows) {
      for (const ref of JSON.parse(prRow.references_json) as string[]) {
        const depIdx = byBasename.get(ref);
        if (
          depIdx !== undefined &&
          nodes[depIdx].lastAccessedAt < cutoffTs &&
          !pinnedPrRoots.has(depIdx)
        ) {
          pinnedPrRoots.add(depIdx);
          liveRoots.push({ idx: depIdx, ts: cutoffTs });
        }
      }
    }
    if (prRows.length < EVICT_PAGE_SIZE) {
      break;
    }
    lastPrId = prRows.at(-1)!.id;
  }

  liveRoots.sort((a, b) => b.ts - a.ts);

  const effectiveTs = new Float64Array(nodes.length);
  const visited = new Uint8Array(nodes.length);
  const queue: number[] = [];

  for (const root of liveRoots) {
    if (visited[root.idx] === 1) {
      continue;
    }
    visited[root.idx] = 1;
    effectiveTs[root.idx] = root.ts;
    queue.length = 0;
    queue.push(root.idx);

    for (const idx of queue) {
      for (const ref of nodes[idx].references) {
        const depIdx = byBasename.get(ref);
        if (depIdx !== undefined && visited[depIdx] === 0) {
          visited[depIdx] = 1;
          effectiveTs[depIdx] = root.ts;
          queue.push(depIdx);
        }
      }
    }
  }

  const victimIds: number[] = [];
  const victimHashes: string[] = [];
  const refreshedByTs = new Map<number, number[]>();
  for (const [i, node] of nodes.entries()) {
    if (visited[i] === 0) {
      victimIds.push(node.id);
      victimHashes.push(node.basename.slice(0, 32));
    } else if (
      node.lastAccessedAt < cutoffTs &&
      effectiveTs[i] > node.lastAccessedAt
    ) {
      let ids = refreshedByTs.get(effectiveTs[i]);
      if (!ids) {
        ids = [];
        refreshedByTs.set(effectiveTs[i], ids);
      }
      ids.push(node.id);
    }
  }

  if (dryRun || (victimIds.length === 0 && refreshedByTs.size === 0)) {
    return {
      removed: victimIds.length,
      aborted: false,
      removedHashes: dryRun ? victimHashes : [],
    };
  }

  const deleteStatements: SqlStatement[] = chunks(victimIds, bindChunk(db)).map(
    (chunk) => ({
      sql: `DELETE FROM store_paths
            WHERE id IN (${placeholders(chunk.length)})
              AND last_accessed_at < ?${chunk.length + 1}
              AND (SELECT commit_epoch FROM cache_stats WHERE id = 1) = ?${chunk.length + 2}
            RETURNING scope, store_hash AS storeHash`,
      params: [...chunk, cutoffTs, commitEpoch],
      wantRows: true,
    }),
  );
  const refreshStatements: SqlStatement[] = [];
  for (const [ts, ids] of refreshedByTs) {
    for (const chunk of chunks(ids, bindChunk(db))) {
      refreshStatements.push({
        sql: `UPDATE store_paths SET last_accessed_at = ?1 WHERE id IN (${placeholders(chunk.length, 2)}) AND last_accessed_at < ?1`,
        params: [ts, ...chunk],
      });
    }
  }

  let removed = 0;
  const removedHashes: string[] = [];
  for (const batch of chunks(deleteStatements)) {
    const results = await db.batch(batch);
    for (const res of results) {
      removed += res.changes;
      if (res.rows?.length) {
        const deletedKeys = res.rows as unknown as StorePathKey[];
        for (const key of deletedKeys) {
          removedHashes.push(key.storeHash);
        }
        if (evictedOut) {
          evictedOut.push(...deletedKeys);
        }
      }
    }
  }
  for (const batch of chunks(refreshStatements)) {
    await db.batch(batch);
  }

  let aborted = false;
  if (victimIds.length > 0 && removed < victimIds.length) {
    const afterEpoch = await db.first<{ commitEpoch: number }>(
      "SELECT commit_epoch AS commitEpoch FROM cache_stats WHERE id = 1",
    );
    aborted = (afterEpoch?.commitEpoch ?? 0) !== commitEpoch;
  }

  return { removed, aborted, removedHashes };
}

export async function countUnreferencedBlobs(
  db: SqlDatabase,
  ownerId: string,
): Promise<number> {
  const row = await db.first<{ count: number }>(
    `SELECT COUNT(*) AS count
     FROM blobs
     WHERE owner_id = ?1
       AND ref_count = 0
       AND gc_blocked = 0`,
    [ownerId],
  );

  return row?.count ?? 0;
}

export const listUnreferencedBlobs = (
  db: SqlDatabase,
  ownerId: string,
  limit?: number,
): Promise<BlobRecord[]> =>
  db.all<BlobRecord>(
    `SELECT ${BLOB_SELECT}
     FROM blobs b
     WHERE b.owner_id = ?1
       AND b.ref_count = 0
       AND b.gc_blocked = 0
     ORDER BY (b.ghcr_version_id IS NULL) ASC, b.id DESC${limit === undefined ? "" : "\n     LIMIT ?2"}`,
    limit === undefined ? [ownerId] : [ownerId, limit],
  );

export async function listUnreferencedBlobsByManifests(
  db: SqlDatabase,
  ownerId: string,
  ghcrPackage: string,
  digests: readonly string[],
): Promise<{ id: number; manifestDigest: string }[]> {
  if (digests.length === 0) {
    return [];
  }
  if (digests.length <= bindChunk(db)) {
    return db.all<{ id: number; manifestDigest: string }>(
      `${UNREFERENCED_MANIFESTS_SELECT}
         AND manifest_digest IN (${placeholders(digests.length, 3)})`,
      [ownerId, ghcrPackage, ...digests],
    );
  }

  // Use json_each for large digest sets to avoid hitting D1's per-invocation query cap
  const matches: { id: number; manifestDigest: string }[] = [];
  for (const chunk of chunks(digests, JSON_EACH_CHUNK)) {
    const rows = await db.all<{ id: number; manifestDigest: string }>(
      `${UNREFERENCED_MANIFESTS_SELECT}
         AND manifest_digest IN (SELECT value FROM json_each(?3))`,
      [ownerId, ghcrPackage, JSON.stringify(chunk)],
    );
    matches.push(...rows);
  }

  return matches;
}

export async function getOwnerGcPackageCursors(
  db: SqlDatabase,
  ownerId: string,
): Promise<Map<string, GcPackageCursor>> {
  const rows = await db.all<{
    ghcrPackage: string;
    nextOffset: number;
    scanStartedAt: number;
  }>(
    `SELECT ghcr_package AS ghcrPackage,
            next_offset AS nextOffset,
            scan_started_at AS scanStartedAt
     FROM gc_package_cursors
     WHERE owner_id = ?1`,
    [ownerId],
  );

  return new Map(
    rows.map(({ ghcrPackage, nextOffset, scanStartedAt }) => [
      ghcrPackage,
      { nextOffset, scanStartedAt },
    ]),
  );
}

export async function saveGcPackageCursor(
  db: SqlDatabase,
  ownerId: string,
  ghcrPackage: string,
  nextOffset: number,
  scanStartedAt: number,
): Promise<void> {
  await db.run(
    `INSERT INTO gc_package_cursors (owner_id, ghcr_package, next_offset, scan_started_at)
     VALUES (?1, ?2, ?3, ?4)
     ON CONFLICT(owner_id, ghcr_package) DO UPDATE SET
       next_offset = excluded.next_offset,
       scan_started_at = excluded.scan_started_at
     WHERE excluded.scan_started_at > scan_started_at
        OR (excluded.scan_started_at = scan_started_at
            AND excluded.next_offset != next_offset)`,
    [ownerId, ghcrPackage, nextOffset, scanStartedAt],
  );
}

export async function shiftGcPackageCursor(
  db: SqlDatabase,
  ownerId: string,
  ghcrPackage: string,
  deletedCount: number,
  scanStartedAt: number,
): Promise<void> {
  await db.run(
    `UPDATE gc_package_cursors
     SET next_offset = MAX(0, next_offset - ?3)
     WHERE owner_id = ?1
       AND ghcr_package = ?2
       AND scan_started_at = ?4
       AND next_offset > 0`,
    [ownerId, ghcrPackage, deletedCount, scanStartedAt],
  );
}

export async function deleteGcPackageCursor(
  db: SqlDatabase,
  ownerId: string,
  ghcrPackage: string,
): Promise<void> {
  await db.run(
    "DELETE FROM gc_package_cursors WHERE owner_id = ?1 AND ghcr_package = ?2",
    [ownerId, ghcrPackage],
  );
}

export async function listOwnerPackages(
  db: SqlDatabase,
  ownerId: string,
): Promise<string[]> {
  const rows = await db.all<{ ghcr_package: string }>(
    `WITH RECURSIVE pkgs(pkg) AS (
       SELECT MIN(ghcr_package) FROM blobs WHERE owner_id = ?1
       UNION ALL
       SELECT (
         SELECT MIN(ghcr_package) FROM blobs
         WHERE owner_id = ?1 AND ghcr_package > pkgs.pkg
       )
       FROM pkgs
       WHERE pkgs.pkg IS NOT NULL
     )
     SELECT pkg AS ghcr_package FROM pkgs WHERE pkg IS NOT NULL`,
    [ownerId],
  );

  return rows.map((row) => row.ghcr_package);
}

export async function existingManifestDigests(
  db: SqlDatabase,
  ownerId: string,
  ghcrPackage: string,
  digests: readonly string[],
): Promise<Set<string>> {
  const present = new Set<string>();
  for (const chunk of chunks(digests, bindChunk(db))) {
    const rows = await db.all<{ manifest_digest: string }>(
      `SELECT manifest_digest FROM blobs
       WHERE owner_id = ?1 AND ghcr_package = ?2
         AND manifest_digest IN (${placeholders(chunk.length, 3)})`,
      [ownerId, ghcrPackage, ...chunk],
    );
    for (const row of rows) {
      present.add(row.manifest_digest);
    }
  }

  return present;
}

export async function getBlobsEpoch(db: SqlDatabase): Promise<number> {
  const row = await db.first<{ blobsEpoch: number }>(
    "SELECT blobs_epoch AS blobsEpoch FROM cache_stats WHERE id = 1",
  );

  return row?.blobsEpoch ?? 0;
}

export async function getGcScheduleState(
  db: SqlDatabase,
): Promise<GcScheduleState> {
  const row = await db.first<GcScheduleState>(
    `SELECT last_main_lru_at AS lastMainLruAt,
            last_orphan_sweep_at AS lastOrphanSweepAt
     FROM cache_stats
     WHERE id = 1`,
  );

  return row ?? { lastMainLruAt: 0, lastOrphanSweepAt: 0 };
}

export async function recordGcScheduleState(
  db: SqlDatabase,
  updates: Partial<GcScheduleState>,
): Promise<void> {
  const sets: string[] = [];
  const params: SqlParam[] = [];
  if (updates.lastMainLruAt !== undefined) {
    params.push(updates.lastMainLruAt);
    sets.push(`last_main_lru_at = ?${params.length}`);
  }
  if (updates.lastOrphanSweepAt !== undefined) {
    params.push(updates.lastOrphanSweepAt);
    sets.push(`last_orphan_sweep_at = ?${params.length}`);
  }
  if (sets.length === 0) {
    return;
  }

  await db.run(
    `UPDATE cache_stats SET ${sets.join(", ")} WHERE id = 1`,
    params,
  );
}

export async function cacheBlobVersionIds(
  db: SqlDatabase,
  entries: readonly { blobId: number; versionId: number }[],
): Promise<number> {
  if (entries.length === 0) {
    return 0;
  }

  const statements: SqlStatement[] = entries.map(({ blobId, versionId }) => ({
    sql: "UPDATE blobs SET ghcr_version_id = ?1 WHERE id = ?2 AND ghcr_version_id IS NOT ?1",
    params: [versionId, blobId],
  }));

  let updated = 0;
  for (const chunk of chunks(statements)) {
    const results = await db.batch(chunk);
    for (const res of results) {
      updated += res.changes;
    }
  }

  return updated;
}

export async function deleteBlobsIfUnreferenced(
  db: SqlDatabase,
  blobIds: readonly number[],
): Promise<number> {
  if (blobIds.length === 0) {
    return 0;
  }

  const statements: SqlStatement[] = chunks(blobIds, bindChunk(db)).map(
    (chunk) => ({
      sql: `DELETE FROM blobs
            WHERE id IN (${placeholders(chunk.length)})
              AND ref_count = 0
              AND NOT EXISTS (SELECT 1 FROM store_paths WHERE blob_id = blobs.id)
            RETURNING 1`,
      params: chunk,
    }),
  );

  let deleted = 0;
  for (const batch of chunks(statements)) {
    const results = await db.batch(batch);
    for (const res of results) {
      deleted += res.changes;
    }
  }

  return deleted;
}

export async function markBlobGcBlocked(
  db: SqlDatabase,
  blobId: number,
  reason: string,
): Promise<void> {
  await db.run(
    `UPDATE blobs SET gc_blocked = 1, gc_block_reason = ?2
     WHERE id = ?1 AND (gc_blocked != 1 OR gc_block_reason IS NOT ?2)`,
    [blobId, reason],
  );
}

export async function cacheStats(db: SqlDatabase): Promise<CacheStats> {
  const row = await db.first<CacheStats>(
    `SELECT
       cs.main_paths AS mainPaths,
       cs.pr_paths AS prPaths,
       cs.main_build_traces AS mainBuildTraces,
       cs.pr_build_traces AS prBuildTraces,
       (SELECT COUNT(*) FROM pr_scopes) AS activePrs
     FROM cache_stats cs
     WHERE cs.id = 1`,
  );

  return (
    row ?? {
      mainPaths: 0,
      prPaths: 0,
      mainBuildTraces: 0,
      prBuildTraces: 0,
      activePrs: 0,
    }
  );
}

export async function listOwnerSummaries(
  db: SqlDatabase,
  owners: Iterable<LoadedOwner>,
): Promise<OwnerStatusSummary[]> {
  const sorted = [...owners].sort((a, b) => a.name.localeCompare(b.name));
  if (sorted.length === 0) {
    return [];
  }

  const [prRows, statRows, unrefRows, blockedRows] = await Promise.all([
    db.all<{ owner_id: string; count: number }>(
      "SELECT owner_id, COUNT(*) AS count FROM pr_scopes GROUP BY owner_id",
    ),
    db.all<{
      owner_id: string;
      total_blobs: number;
      total_bytes: number;
    }>("SELECT owner_id, total_blobs, total_bytes FROM owner_stats"),
    db.all<{ owner_id: string; count: number }>(
      `SELECT owner_id, COUNT(*) AS count
       FROM blobs
       WHERE ref_count = 0 AND gc_blocked = 0
       GROUP BY owner_id`,
    ),
    db.all<BlockedBlob & { owner_id: string }>(
      `SELECT owner_id, ghcr_package, manifest_digest, COALESCE(gc_block_reason, '') AS reason
       FROM blobs WHERE gc_blocked = 1
       ORDER BY ghcr_package, manifest_digest`,
    ),
  ]);

  const prsByOwner = new Map(prRows.map((r) => [r.owner_id, r.count]));
  const statsByOwner = new Map(statRows.map((r) => [r.owner_id, r]));
  const unrefByOwner = new Map(unrefRows.map((r) => [r.owner_id, r.count]));
  const blockedByOwner = Map.groupBy(blockedRows, (r) => r.owner_id);

  return sorted.map((owner) => {
    const totals = statsByOwner.get(owner.name);

    return {
      name: owner.name,
      owner_type: owner.ownerType,
      active_prs: prsByOwner.get(owner.name) ?? 0,
      total_blobs: totals?.total_blobs ?? 0,
      total_bytes: totals?.total_bytes ?? 0,
      unreferenced_blobs: unrefByOwner.get(owner.name) ?? 0,
      blocked_blobs: (blockedByOwner.get(owner.name) ?? []).map(
        ({ owner_id: _, ...blob }) => blob,
      ),
    };
  });
}

function buildWhere(clauses: readonly [sql: string, value: SqlParam][]): {
  where: string;
  params: SqlParam[];
} {
  const active: string[] = [];
  const params: SqlParam[] = [];
  for (const [sql, value] of clauses) {
    if (value !== null) {
      params.push(value);
      active.push(sql.replaceAll("?", `?${params.length}`));
    }
  }

  return {
    where: active.length > 0 ? `WHERE ${active.join(" AND ")}` : "",
    params,
  };
}

export type StorePathSort = "accessed" | "size";

export async function listStorePaths(
  db: SqlDatabase,
  ownerId: string | null,
  scope: string | null,
  limit: number,
  query: string | null = null,
  sort: StorePathSort = "accessed",
): Promise<StorePathSummary[]> {
  // When ordering by access time without narrower filters, disqualify blobs(owner_id) so SQLite scans idx_store_paths_accessed.
  const ownerClause =
    sort === "accessed" && scope === null && query === null
      ? "+b.owner_id = ?"
      : "b.owner_id = ?";
  const { where, params } = buildWhere([
    [ownerClause, ownerId],
    ["sp.scope = ?", scope],
    ["INSTR(LOWER(sp.store_path), LOWER(?)) > 0", query],
  ]);
  params.push(limit);

  return db.all<StorePathSummary>(
    `SELECT b.owner_id, sp.scope, sp.store_path, b.file_size, sp.last_accessed_at
     FROM store_paths sp
     JOIN blobs b ON b.id = sp.blob_id
     ${where}
     ORDER BY ${sort === "size" ? "b.file_size DESC" : "sp.last_accessed_at DESC"}, sp.id DESC
     LIMIT ?${params.length}`,
    params,
  );
}

export async function deleteStorePaths(
  db: SqlDatabase,
  filters: {
    ownerId: string | null;
    scope: string | null;
    storeHash: string | null;
    query: string | null;
  },
): Promise<DeletedEntries> {
  const { where: pathWhere, params: pathParams } = buildWhere([
    ["blob_id IN (SELECT id FROM blobs WHERE owner_id = ?)", filters.ownerId],
    ["scope = ?", filters.scope],
    ["store_hash = ?", filters.storeHash],
    ["INSTR(LOWER(store_path), LOWER(?)) > 0", filters.query],
  ]);
  const { where: traceWhere, params: traceParams } = buildWhere([
    ["owner_id = ?", filters.ownerId],
    ["scope = ?", filters.scope],
    ["out_store_hash = ?", filters.storeHash],
    ["INSTR(LOWER(out_path), LOWER(?)) > 0", filters.query],
  ]);
  const [pathsRes, tracesRes] = await db.batch([
    {
      sql: `DELETE FROM store_paths ${pathWhere} RETURNING scope, store_hash AS storeHash`,
      params: pathParams,
      wantRows: true,
    },
    {
      sql: `DELETE FROM build_traces ${traceWhere} RETURNING scope, drv_path AS drvPath, output_name AS outputName`,
      params: traceParams,
      wantRows: true,
    },
  ]);

  return {
    paths: (pathsRes?.rows as unknown as StorePathKey[] | undefined) ?? [],
    buildTraces:
      (tracesRes?.rows as unknown as ScopedBuildTraceKey[] | undefined) ?? [],
  };
}

export async function listPrScopes(
  db: SqlDatabase,
  ownerId: string | null,
): Promise<PrScopeSummary[]> {
  const { where, params } = buildWhere([["owner_id = ?", ownerId]]);

  return db.all<PrScopeSummary>(
    `SELECT owner_id, repo, pr_number, updated_at,
            (SELECT COUNT(*) FROM store_paths sp
             WHERE sp.scope = ${PR_SCOPE_EXPR}) AS path_count
     FROM pr_scopes
     ${where}
     ORDER BY updated_at DESC`,
    params,
  );
}
