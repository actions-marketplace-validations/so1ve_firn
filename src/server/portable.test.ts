import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";

import { createLogger } from "clerc";
import { describe, expect, it, vi } from "vitest";

import manifest from "../../package.json" with { type: "json" };
import {
  hasFloatingCaOutput,
  hasUnresolvedOutput,
  isFixedOutputDerivation,
  parseDerivationHeader,
} from "../cli/nix/derivation.ts";
import type { NixPathInfo } from "../cli/push.ts";
import {
  fetchWithRetry,
  filterReachableFromBuiltOutputs,
  groupByDependencyOrder,
  parseNixBuildTraceInfoJson,
  resolvePushInput,
  runBoundedCommand,
  runPush,
} from "../cli/push.ts";
import { resolveEnvWithFiles, startNodeServer } from "../entry/node.ts";
import { createWebApp } from "../entry/web.ts";
import { MAIN_SCOPE, formatDurationMs, prScope } from "../shared/format.ts";
import {
  SigningKeyPair,
  base64ToBytes,
  buildTraceFingerprint,
  drvPathBasename,
  normalizeReferences,
  renderBuildTraceDoi,
  renderNarInfo,
  storePathBasename,
  unixNow,
  validateContentAddress,
  validateOutputName,
} from "../shared/nix-format.ts";
import {
  DEFAULT_UPLOAD_CHUNK_SIZE,
  OciClient,
  OciHttpError,
} from "../shared/oci.ts";
import type { CommitRequest } from "../shared/protocol.ts";
import { createApp, isDatabaseOverloadedError } from "./app.ts";
import { loadConfig } from "./config.ts";
import { openLibsql, resolveLibsqlEndpoint } from "./db/libsql.ts";
import {
  applyMigrations,
  loadMigrations,
  openNodeSqlite,
} from "./db/sqlite.ts";
import type { ScopedBuildTraceKey, StorePathKey } from "./db.ts";
import {
  TOUCH_THROTTLE_SECONDS,
  cacheBlobVersionIds,
  cacheStats,
  commitEntries,
  deleteBlobsIfUnreferenced,
  deletePrScope,
  deleteStorePaths,
  evictExpiredPrScopes,
  evictStaleMainBuildTraces,
  evictStaleMainPaths,
  existingBuildTraces,
  existingStoreHashes,
  getBlobForDownload,
  getBuildTrace,
  getNarInfo,
  listStorePaths,
  listUnreferencedBlobs,
  markBlobGcBlocked,
  saveGcPackageCursor,
  shiftGcPackageCursor,
  touchBuildTraceAccessedThrottled,
} from "./db.ts";
import { createMockHranaServer } from "./hrana-test-helper.ts";

const execFileAsync = promisify(execFile);
const CLI_ENTRY = path.resolve(import.meta.dirname, "../cli/index.ts");

describe("portable Firn server & database adapters", () => {
  it("loads SQL migrations directly from migrations/*.sql", () => {
    const migrations = loadMigrations();

    expect(migrations.map((m) => m.name)).toEqual([
      "0001_init.sql",
      "0002_blob_version_id.sql",
      "0003_query_indexes.sql",
      "0004_drop_redundant_indexes.sql",
      "0005_gc_perf.sql",
      "0006_gc_cursors_and_epochs.sql",
      "0007_ca_derivations.sql",
    ]);
    expect(migrations.every((m) => m.statements.length > 0)).toBeTruthy();

    const perfMigration = migrations.find(
      (m) => m.name === "0005_gc_perf.sql",
    )!;

    expect(
      perfMigration.statements.some(
        (stmt) =>
          stmt.startsWith("CREATE TRIGGER") &&
          stmt.includes("UPDATE blobs SET ref_count") &&
          stmt.endsWith("END"),
      ),
    ).toBeTruthy();

    const gcMigration = migrations.find(
      (m) => m.name === "0006_gc_cursors_and_epochs.sql",
    )!;

    expect(
      gcMigration.statements.some((stmt) =>
        stmt.includes("idx_blobs_unreferenced"),
      ),
    ).toBeTruthy();
    expect(
      gcMigration.statements.some((stmt) =>
        stmt.includes("gc_package_cursors"),
      ),
    ).toBeTruthy();
    expect(
      gcMigration.statements.some((stmt) =>
        stmt.includes("idx_store_paths_scope_accessed"),
      ),
    ).toBeTruthy();
    expect(
      gcMigration.statements.some((stmt) =>
        stmt.includes("idx_store_paths_scope_id"),
      ),
    ).toBeTruthy();
    expect(
      gcMigration.statements.some((stmt) => stmt.includes("commit_epoch")),
    ).toBeTruthy();
    expect(
      gcMigration.statements.some((stmt) => stmt.includes("blobs_epoch")),
    ).toBeTruthy();

    const caMigration = migrations.find(
      (m) => m.name === "0007_ca_derivations.sql",
    )!;
    const caTriggers = caMigration.statements.filter((stmt) =>
      stmt.startsWith("CREATE TRIGGER"),
    );

    expect(caTriggers).toHaveLength(3);
  });

  it("runs full SQLite migrations, DB queries, and Hono app on Node 24 node:sqlite", async () => {
    const db = openNodeSqlite(":memory:");
    try {
      const firstRun = await applyMigrations(db);
      const secondRun = await applyMigrations(db);

      expect(firstRun).toEqual(loadMigrations().map((m) => m.name));
      expect(secondRun).toEqual([]);

      const indexes = await db.all<{ name: string }>(
        "SELECT name FROM sqlite_master WHERE type = 'index'",
      );
      const indexNames = indexes.map((idx) => idx.name);

      expect(indexNames).not.toContain("idx_store_paths_scope_hash");
      expect(indexNames).not.toContain("idx_blobs_owner");

      const mainKey = await SigningKeyPair.generate("cache.local-1");
      const prKey = await SigningKeyPair.generate("cache.local-pr-1");
      const config = await loadConfig(
        {
          PUBLIC_BASE_URL: "https://cache.local",
          OWNERS_JSON: JSON.stringify([
            { name: "so1ve", owner_type: "user", github_owner_id: 58_381_667 },
          ]),
          MAIN_SIGNING_KEY: mainKey.secretString(),
          PR_SIGNING_KEY: prKey.secretString(),
          ADMIN_TOKEN: "secret-admin-token",
        },
        { defaultMaxGcSubrequests: 10_000 },
      );

      expect(config.gc.maxSubrequests).toBe(10_000);

      const now = unixNow();
      const hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
      const manifestDigest = `sha256:${"a".repeat(64)}`;
      await commitEntries(db, [
        {
          ownerId: "so1ve",
          scope: MAIN_SCOPE,
          prInfo: null,
          ghcrPackage: "demo-cache",
          manifestDigest,
          blobDigest: "b".repeat(64),
          fileSize: 4096,
          storeHash: hash,
          storePath: `/nix/store/${hash}-demo-1.0`,
          narHash:
            "sha256:0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73",
          narSize: 8192,
          fileHash:
            "sha256:0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73",
          deriver: "demo-1.0.drv",
          references: [],
          signature: "cache.local-1:sig",
          now,
        },
      ]);

      await expect(cacheStats(db)).resolves.toEqual({
        mainPaths: 1,
        prPaths: 0,
        mainBuildTraces: 0,
        prBuildTraces: 0,
        activePrs: 0,
      });
      await expect(listStorePaths(db, "so1ve", null, 10)).resolves.toHaveLength(
        1,
      );

      const app = createApp(() => ({ db, config }));

      const dashRes = await app.fetch(new Request("https://cache.local/"));

      expect(dashRes.status).toBe(200);

      const dashHtml = await dashRes.text();

      expect(dashHtml).toContain("demo-1.0");
      expect(dashHtml).toContain("cache.local");

      const narinfoRes = await app.fetch(
        new Request(`https://cache.local/${hash}.narinfo`),
      );

      expect(narinfoRes.status).toBe(200);
      await expect(narinfoRes.text()).resolves.toContain(
        `StorePath: /nix/store/${hash}-demo-1.0`,
      );

      const statusRes = await app.fetch(
        new Request("https://cache.local/api/v1/admin/status", {
          headers: { Authorization: "Bearer secret-admin-token" },
        }),
      );

      expect(statusRes.status).toBe(200);

      const cachedBlob = await db.first<{ id: number }>("SELECT id FROM blobs");

      await expect(
        cacheBlobVersionIds(db, [{ blobId: cachedBlob!.id, versionId: 4242 }]),
      ).resolves.toBe(1);
      await expect(
        deleteStorePaths(db, {
          ownerId: "so1ve",
          scope: MAIN_SCOPE,
          storeHash: hash,
          query: null,
        }),
      ).resolves.toEqual({
        paths: [{ scope: MAIN_SCOPE, storeHash: hash }],
        buildTraces: [],
      });
      await expect(getNarInfo(db, MAIN_SCOPE, hash)).resolves.toBeNull();

      const unref = await listUnreferencedBlobs(db, "so1ve");

      expect(unref).toHaveLength(1);
      expect(unref[0]?.ghcrVersionId).toBe(4242);
      await expect(deleteBlobsIfUnreferenced(db, [unref[0].id])).resolves.toBe(
        1,
      );
      await expect(evictStaleMainPaths(db, now + 100, false)).resolves.toEqual({
        removed: 0,
        aborted: false,
        removedHashes: [],
      });
    } finally {
      db.close();
    }
  });

  it("resolves libsql endpoints, query tokens, TLS flags, subpaths, and rejects invalid URLs", () => {
    expect(resolveLibsqlEndpoint("libsql://firn-org.turso.io")).toEqual({
      url: "https://firn-org.turso.io",
      authToken: undefined,
    });
    expect(resolveLibsqlEndpoint("libsql://host:8080?tls=0")).toEqual({
      url: "http://host:8080",
      authToken: undefined,
    });
    expect(resolveLibsqlEndpoint("libsql://host:8080?tls=false")).toEqual({
      url: "http://host:8080",
      authToken: undefined,
    });
    expect(resolveLibsqlEndpoint("libsql://host:8080?tls=1")).toEqual({
      url: "https://host:8080",
      authToken: undefined,
    });
    expect(resolveLibsqlEndpoint("libsql://example.com?TLS=0")).toEqual({
      url: "http://example.com",
      authToken: undefined,
    });
    expect(resolveLibsqlEndpoint("ws://127.0.0.1:8080")).toEqual({
      url: "http://127.0.0.1:8080",
      authToken: undefined,
    });
    expect(resolveLibsqlEndpoint("wss://sqld.example.com/db")).toEqual({
      url: "https://sqld.example.com/db/",
      authToken: undefined,
    });
    expect(
      resolveLibsqlEndpoint("libsql://host:8080?tls=0&authToken=url-token"),
    ).toEqual({
      url: "http://host:8080",
      authToken: "url-token",
    });
    expect(
      resolveLibsqlEndpoint("https://sqld.example.com/ns?jwt=url-jwt&mode=ro"),
    ).toEqual({
      url: "https://sqld.example.com/ns/?mode=ro",
      authToken: "url-jwt",
    });
    expect(
      resolveLibsqlEndpoint(
        "libsql://host:8080?authToken=first-token&jwt=second-token",
      ),
    ).toEqual({
      url: "https://host:8080",
      authToken: "first-token",
    });
    expect(
      resolveLibsqlEndpoint(
        "libsql://firn-org.turso.io?authToken=url-token",
        "explicit-token",
      ),
    ).toEqual({
      url: "https://firn-org.turso.io",
      authToken: "explicit-token",
    });
    expect(
      resolveLibsqlEndpoint(
        "libsql://firn-org.turso.io?authToken=url-token",
        "  ",
      ),
    ).toEqual({
      url: "https://firn-org.turso.io",
      authToken: "url-token",
    });
    expect(resolveLibsqlEndpoint("http://127.0.0.1:8080")).toEqual({
      url: "http://127.0.0.1:8080",
      authToken: undefined,
    });

    expect(() => resolveLibsqlEndpoint("ftp://firn-org.turso.io")).toThrow(
      /unsupported LIBSQL_URL scheme/,
    );
    expect(() => resolveLibsqlEndpoint("secret-without-scheme")).toThrow(
      /expected a scheme/,
    );
    expect(() => resolveLibsqlEndpoint("secret-without-scheme")).not.toThrow(
      /secret-without-scheme/,
    );
    expect(() =>
      resolveLibsqlEndpoint("https://user:pass@sqld.example.com"),
    ).toThrow(/HTTP Basic credentials/);
    expect(() =>
      resolveLibsqlEndpoint("libsql://host:8080?tls=invalid"),
    ).toThrow(/unsupported libsql tls parameter/);

    // Non-DB HTTP 429s (e.g. GHCR / GitHub) must not be misclassified as database overload
    expect(
      isDatabaseOverloadedError(
        new Error("GitHub API failed (429): Too Many Requests"),
      ),
    ).toBeFalsy();
  });

  it("executes queries + batches over Hrana HTTP with single-roundtrip close, subpath prefix, and optional auth tokens", async () => {
    const backing = openNodeSqlite(":memory:");
    const hrana = createMockHranaServer(backing);
    const hranaFetch = (async (
      input: RequestInfo | URL,
      init?: RequestInit,
    ) => {
      const req = input instanceof Request ? input : new Request(input, init);
      if (!new URL(req.url).pathname.endsWith("/v2/pipeline")) {
        return new Response("not found", { status: 404 });
      }

      return hrana.handleRequest(req);
    }) as typeof globalThis.fetch;

    const mainKey = await SigningKeyPair.generate("cache.turso-1");
    const prKey = await SigningKeyPair.generate("cache.turso-pr-1");
    const libsql = openLibsql(
      "libsql://mock.turso.test",
      "test-jwt",
      hranaFetch,
    );
    try {
      const applied = await applyMigrations(libsql);

      expect(applied).toEqual(loadMigrations().map((m) => m.name));
      expect(hrana.getPipelineCalls()).toBeGreaterThan(0);
      expect(
        hrana.authHeaders.every((h) => h === "Bearer test-jwt"),
      ).toBeTruthy();

      const bulkHashes = Array.from({ length: 505 }, (_, i) =>
        String(i).padStart(32, "0"),
      );
      hrana.resetCounters();

      await expect(
        existingStoreHashes(libsql, MAIN_SCOPE, bulkHashes),
      ).resolves.toEqual(new Set());
      // Exactly 2 requests (not 4) proves close is pipelined into each query instead of a second fetch
      expect(hrana.getPipelineCalls()).toBe(2);

      const subpathSqld = openLibsql(
        "wss://sqld.example.com/db",
        undefined,
        hranaFetch,
      );
      try {
        hrana.authHeaders.length = 0;
        hrana.resetCounters();

        await expect(
          subpathSqld.first<{ name: string }>(
            "SELECT name FROM _firn_migrations LIMIT 1",
          ),
        ).resolves.not.toBeNull();
        expect(hrana.authHeaders).toEqual([null]);
        expect(hrana.requestPaths).toEqual(["/db/v2/pipeline"]);
        expect(hrana.getPipelineCalls()).toBe(1);
      } finally {
        subpathSqld.close();
      }

      const webApp = createWebApp(
        {
          LIBSQL_URL: "libsql://mock.turso.test",
          LIBSQL_AUTH_TOKEN: "test-jwt",
          PUBLIC_BASE_URL: "https://cache.turso",
          OWNERS_JSON: JSON.stringify([
            { name: "so1ve", owner_type: "user", github_owner_id: 1 },
          ]),
          MAIN_SIGNING_KEY: mainKey.secretString(),
          PR_SIGNING_KEY: prKey.secretString(),
        },
        hranaFetch,
      );
      try {
        const res = await webApp.fetch(
          new Request("https://cache.turso/api/v1/public-keys"),
        );

        expect(res.status).toBe(200);
        await expect(res.json()).resolves.toEqual({
          main_public_key: mainKey.publicString(),
          pr_public_key: prKey.publicString(),
        });
      } finally {
        webApp.close();
      }
    } finally {
      libsql.close();
      backing.close();
    }
  });

  it("loads *_FILE secrets and boots the self-hosted Node server cleanly", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "firn-node-test-"));
    try {
      const mainKey = await SigningKeyPair.generate("cache.self-1");
      const prKey = await SigningKeyPair.generate("cache.self-pr-1");
      const mainKeyFile = path.join(tmpDir, "main.key");
      const prKeyFile = path.join(tmpDir, "pr.key");
      fs.writeFileSync(mainKeyFile, `${mainKey.secretString()}\n`);
      fs.writeFileSync(prKeyFile, `${prKey.secretString()}\n`);

      const resolved = resolveEnvWithFiles({
        MAIN_SIGNING_KEY_FILE: mainKeyFile,
        PR_SIGNING_KEY_FILE: prKeyFile,
      });

      expect(resolved.MAIN_SIGNING_KEY).toBe(mainKey.secretString());
      expect(resolved.PR_SIGNING_KEY).toBe(prKey.secretString());

      const running = await startNodeServer({
        host: "127.0.0.1",
        port: 0,
        dbPath: path.join(tmpDir, "firn.db"),
        gcIntervalMinutes: 0,
        env: {
          PUBLIC_BASE_URL: "http://127.0.0.1",
          OWNERS_JSON: JSON.stringify([
            { name: "so1ve", owner_type: "user", github_owner_id: 1 },
          ]),
          MAIN_SIGNING_KEY_FILE: mainKeyFile,
          PR_SIGNING_KEY_FILE: prKeyFile,
        },
      });
      try {
        const base = `http://127.0.0.1:${running.port}`;
        const health = await fetch(`${base}/healthz`);

        expect(health.status).toBe(200);
        await expect(health.text()).resolves.toBe("ok\n");

        const keys = await fetch(`${base}/api/v1/public-keys`);

        expect(keys.status).toBe(200);
        await expect(keys.json()).resolves.toEqual({
          main_public_key: mainKey.publicString(),
          pr_public_key: prKey.publicString(),
        });

        const css = await fetch(`${base}/styles.css`);

        expect(css.status).toBe(200);
        expect(css.headers.get("content-type")).toContain("text/css");
        await expect(css.text()).resolves.toContain("--accent:");

        const js = await fetch(`${base}/app.js`);

        expect(js.status).toBe(200);
        expect(js.headers.get("content-type")).toContain("javascript");
        await expect(js.text()).resolves.toContain("firn_admin_token");

        const icon = await fetch(`${base}/favicon.svg`);

        expect(icon.status).toBe(200);
        expect(icon.headers.get("content-type")).toContain("image/svg+xml");
        await expect(icon.text()).resolves.toContain("<svg");
      } finally {
        await running.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("executes CLI help, completions, keygen, migrate, and flag validation", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "firn-cli-test-"));
    try {
      const secretPath = path.join(tmpDir, "secret.key");
      const publicPath = path.join(tmpDir, "public.key");
      const dbPath = path.join(tmpDir, "cli.db");
      fs.writeFileSync(secretPath, "stale", { mode: 0o644 });
      fs.chmodSync(secretPath, 0o644);

      const [
        versionOut,
        helpOut,
        pushHelpOut,
        serveHelpOut,
        migrateHelpOut,
        prHelpOut,
        zshComp,
        compInstallDryRun,
        keygenOut,
        migrateOut,
      ] = await Promise.all([
        execFileAsync(process.execPath, [CLI_ENTRY, "--version"]),
        execFileAsync(process.execPath, [CLI_ENTRY, "--help"]),
        execFileAsync(process.execPath, [CLI_ENTRY, "push", "--help"]),
        execFileAsync(process.execPath, [CLI_ENTRY, "serve", "--help"]),
        execFileAsync(process.execPath, [CLI_ENTRY, "migrate", "--help"]),
        execFileAsync(process.execPath, [CLI_ENTRY, "pr"]),
        execFileAsync(process.execPath, [CLI_ENTRY, "completions", "zsh"]),
        execFileAsync(process.execPath, [
          CLI_ENTRY,
          "completions",
          "install",
          "zsh",
          "--dry-run",
        ]),
        execFileAsync(process.execPath, [
          CLI_ENTRY,
          "keygen",
          "cache.cli-test-1",
          "-s",
          secretPath,
          "-p",
          publicPath,
        ]),
        execFileAsync(process.execPath, [CLI_ENTRY, "migrate", "--db", dbPath]),
      ]);

      expect(versionOut.stdout.trim()).toBe(`firn v${manifest.version}`);
      expect(helpOut.stdout).toContain("CACHE");
      expect(helpOut.stdout).toContain("ADMINISTRATION");
      expect(helpOut.stdout).toContain("SERVER");
      expect(helpOut.stdout).toContain("FIRN_SERVER");
      expect(pushHelpOut.stdout).toContain("--exclude-fods");
      expect(serveHelpOut.stdout).toContain("--libsql-auth-token");
      expect(serveHelpOut.stdout).toContain("LIBSQL_AUTH_TOKEN");
      expect(migrateHelpOut.stdout).toContain("--libsql-auth-token");
      expect(prHelpOut.stdout).toContain("ls");
      expect(prHelpOut.stdout).toContain("rm");
      expect(zshComp.stdout).toContain("#compdef firn");
      expect(zshComp.stdout).toContain("_files");
      expect(compInstallDryRun.stdout).toContain(
        "Dry run: would install zsh completions",
      );
      expect(keygenOut.stdout).toContain("cache.cli-test-1");
      expect(fs.readFileSync(publicPath, "utf8").trim()).toMatch(
        /^cache\.cli-test-1:/,
      );
      expect(fs.statSync(secretPath).mode & 0o777).toBe(0o600);
      expect(migrateOut.stdout).toContain("Applied 7 migration(s)");

      const runCliError = (
        args: string[],
        envOverrides: Record<string, string>,
      ) =>
        execFileAsync(process.execPath, [CLI_ENTRY, ...args], {
          env: {
            ...process.env,
            NO_COLOR: "1",
            ...envOverrides,
          },
        }).catch(
          (error: unknown) => error as { code?: number; stderr?: string },
        );

      const [missingFlagError, pushNoInputError, pushConflictError, jobsError] =
        await Promise.all([
          runCliError(["status"], { FIRN_SERVER: "", FIRN_ADMIN_TOKEN: "" }),
          runCliError(["push"], { FIRN_SERVER: "https://cache.local" }),
          runCliError(
            [
              "push",
              "--include-upstream",
              "--skip-signed-by",
              "foo:",
              "./result",
            ],
            { FIRN_SERVER: "https://cache.local" },
          ),
          runCliError(["push", "--jobs", "0", "./result"], {
            FIRN_SERVER: "https://cache.local",
          }),
        ]);

      expect(missingFlagError).toMatchObject({ code: 2 });
      expect(
        "stderr" in missingFlagError ? missingFlagError.stderr : "",
      ).toContain("FIRN_SERVER");
      expect(pushNoInputError).toMatchObject({ code: 2 });
      expect(
        "stderr" in pushNoInputError ? pushNoInputError.stderr : "",
      ).toContain("at least one");
      expect(pushConflictError).toMatchObject({ code: 2 });
      expect(
        "stderr" in pushConflictError ? pushConflictError.stderr : "",
      ).toContain("cannot be used together");
      expect(jobsError).toMatchObject({ code: 2 });
      expect("stderr" in jobsError ? jobsError.stderr : "").toContain(">= 1");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("streams OCI blobs in chunks, respects OCI-Chunk-Min-Length, recovers on retry, and cancels on error", async () => {
    const sha256Hex = (data: Uint8Array) =>
      createHash("sha256").update(data).digest("hex");

    async function* yieldSlices(
      data: Uint8Array,
      sliceSizes: readonly number[],
      failAfter?: number,
    ): AsyncGenerator<Uint8Array> {
      let pos = 0;
      let i = 0;
      while (pos < data.byteLength) {
        const size = sliceSizes[i % sliceSizes.length];
        i += 1;
        yield data.subarray(pos, Math.min(pos + size, data.byteLength));
        pos += size;
        if (failAfter !== undefined && pos >= failAfter) {
          throw new Error("simulated dump failure");
        }
      }
    }

    const originalFetch = globalThis.fetch;
    try {
      // 1. Small stream (< chunkSize): monolithic HEAD + POST + PUT, zero PATCH.
      {
        const payload = new Uint8Array([1, 2, 3, 4, 5, 6, 7]);
        const digestHex = sha256Hex(payload);
        const methods: string[] = [];
        let uploadedBody: Uint8Array | null = null;
        let uploadedDigest: string | null = null;
        let manifestSize = -1;

        vi.stubGlobal(
          "fetch",
          async (input: RequestInfo | URL, init?: RequestInit) => {
            const req = new Request(input, init);
            const url = new URL(req.url);
            methods.push(`${req.method} ${url.pathname}`);

            if (req.method === "HEAD") {
              // Empty config already exists; NAR blob does not.
              return new Response(null, {
                status: url.pathname.endsWith(digestHex) ? 404 : 200,
              });
            }
            if (req.method === "POST" && url.pathname.endsWith("/uploads/")) {
              return new Response(null, {
                status: 202,
                headers: { Location: "/v2/so1ve/demo/blobs/uploads/mono-1" },
              });
            }
            if (req.method === "PUT" && url.pathname.includes("/uploads/")) {
              uploadedDigest = url.searchParams.get("digest");
              uploadedBody = new Uint8Array(await req.arrayBuffer());

              return new Response(null, { status: 201 });
            }
            if (req.method === "PUT" && url.pathname.includes("/manifests/")) {
              const manifestJson = await req.json<{
                layers: { size: number; digest: string }[];
              }>();
              manifestSize = manifestJson.layers[0].size;

              return new Response(null, {
                status: 201,
                headers: {
                  "docker-content-digest": `sha256:${"1".repeat(64)}`,
                },
              });
            }

            throw new Error(`unexpected ${req.method} ${req.url}`);
          },
        );

        const oci = new OciClient("https://ghcr.mock");
        const result = await oci.uploadNarStream(
          "so1ve/demo",
          "tok",
          yieldSlices(payload, [3, 4]),
          () => digestHex,
          16,
        );

        expect(result).toEqual({
          manifestDigest: `sha256:${"1".repeat(64)}`,
          fileSize: payload.byteLength,
        });
        expect(uploadedDigest).toBe(`sha256:${digestHex}`);
        expect(uploadedBody).toEqual(payload);
        expect(manifestSize).toBe(payload.byteLength);
        expect(methods.some((m) => m.startsWith("PATCH"))).toBeFalsy();
      }

      // 2. Large stream (> chunkSize) with OCI-Chunk-Min-Length, 429 retry, 503->416 GET recovery, and token rotation.
      {
        const payload = Uint8Array.from({ length: 37 }, (_, i) => i + 1);
        const digestHex = sha256Hex(payload);
        const received: number[] = [];
        const patchRanges: string[] = [];
        const seenTokens = new Set<string>();
        let tokenCounter = 0;
        let patchStep = 0;
        let firstChunkFailedOnce = false;
        let secondChunkGhostAccepted = false;
        let finalPutLength: string | null = null;
        let finalPutDigest: string | null = null;
        let finalPutBodyBytes = -1;
        let allPatchLengthsMatched = true;
        let finalManifestSize = -1;

        vi.stubGlobal(
          "fetch",
          async (input: RequestInfo | URL, init?: RequestInit) => {
            const req = new Request(input, init);
            const url = new URL(req.url);
            const auth = req.headers.get("authorization");
            if (auth) {
              seenTokens.add(auth);
            }

            if (req.method === "HEAD") {
              return new Response(null, { status: 200 });
            }
            if (req.method === "POST" && url.pathname.endsWith("/uploads/")) {
              return new Response(null, {
                status: 202,
                headers: {
                  "Location": "/v2/so1ve/demo/blobs/uploads/sess-0",
                  "OCI-Chunk-Min-Length": "16",
                },
              });
            }
            if (req.method === "PATCH") {
              const range = req.headers.get("content-range")!;
              const body = new Uint8Array(await req.arrayBuffer());
              if (
                req.headers.get("content-length") !== String(body.byteLength)
              ) {
                allPatchLengthsMatched = false;
              }

              if (range === "0-15" && !firstChunkFailedOnce) {
                firstChunkFailedOnce = true;

                return new Response("retry-after: 1ms", { status: 429 });
              }
              if (range === "16-31") {
                if (!secondChunkGhostAccepted) {
                  secondChunkGhostAccepted = true;
                  received.push(...body);
                  patchRanges.push(range);
                  patchStep += 1;

                  return new Response("gateway timeout", { status: 503 });
                }

                return new Response("range already uploaded", { status: 416 });
              }

              received.push(...body);
              patchRanges.push(range);
              patchStep += 1;

              return new Response(null, {
                status: 202,
                headers: {
                  Location: `/v2/so1ve/demo/blobs/uploads/sess-${patchStep}`,
                  Range: `0-${received.length - 1}`,
                },
              });
            }
            if (req.method === "GET" && url.pathname.includes("/uploads/")) {
              return new Response(null, {
                status: 204,
                headers: {
                  Location: `/v2/so1ve/demo/blobs/uploads/sess-${patchStep}`,
                  Range: `0-${received.length - 1}`,
                },
              });
            }
            if (req.method === "PUT" && url.pathname.includes("/uploads/")) {
              finalPutLength = req.headers.get("content-length");
              finalPutDigest = url.searchParams.get("digest");
              finalPutBodyBytes = (await req.arrayBuffer()).byteLength;

              return new Response(null, { status: 201 });
            }
            if (req.method === "PUT" && url.pathname.includes("/manifests/")) {
              const manifestJson = await req.json<{
                layers: { size: number }[];
              }>();
              finalManifestSize = manifestJson.layers[0].size;

              return new Response(null, {
                status: 201,
                headers: {
                  "docker-content-digest": `sha256:${"2".repeat(64)}`,
                },
              });
            }

            throw new Error(`unexpected ${req.method} ${req.url}`);
          },
        );

        const oci = new OciClient("https://ghcr.mock");
        const result = await oci.uploadNarStream(
          "so1ve/demo",
          async () => {
            tokenCounter += 1;

            return `tok-${tokenCounter}`;
          },
          yieldSlices(payload, [5, 7, 3]),
          () => digestHex,
          8,
        );

        expect(result).toEqual({
          manifestDigest: `sha256:${"2".repeat(64)}`,
          fileSize: payload.byteLength,
        });
        expect(new Uint8Array(received)).toEqual(payload);
        expect(patchRanges).toEqual(["0-15", "16-31", "32-36"]);
        expect(allPatchLengthsMatched).toBeTruthy();
        expect(finalPutLength).toBe("0");
        expect(finalPutDigest).toBe(`sha256:${digestHex}`);
        expect(finalPutBodyBytes).toBe(0);
        expect(finalManifestSize).toBe(payload.byteLength);
        expect(seenTokens.size).toBeGreaterThan(3);
      }

      // 3. Exact chunk boundary (20 bytes with chunkSize 10) + mid-stream cancellation.
      {
        const payload = Uint8Array.from({ length: 20 }, (_, i) => i);
        const digestHex = sha256Hex(payload);
        const exactRanges: string[] = [];

        vi.stubGlobal(
          "fetch",
          async (input: RequestInfo | URL, init?: RequestInit) => {
            const req = new Request(input, init);
            const url = new URL(req.url);
            if (req.method === "HEAD") {
              return new Response(null, { status: 200 });
            }
            if (req.method === "POST") {
              return new Response(null, {
                status: 202,
                headers: { Location: "/v2/so1ve/demo/blobs/uploads/exact" },
              });
            }
            if (req.method === "PATCH") {
              exactRanges.push(req.headers.get("content-range")!);

              return new Response(null, {
                status: 202,
                headers: { Location: "/v2/so1ve/demo/blobs/uploads/exact" },
              });
            }
            if (req.method === "PUT" && url.pathname.includes("/uploads/")) {
              return new Response(null, { status: 201 });
            }
            if (req.method === "PUT" && url.pathname.includes("/manifests/")) {
              return new Response(null, {
                status: 201,
                headers: {
                  "docker-content-digest": `sha256:${"3".repeat(64)}`,
                },
              });
            }

            throw new Error(`unexpected ${req.method} ${req.url}`);
          },
        );

        const oci = new OciClient("https://ghcr.mock");
        const exact = await oci.uploadNarStream(
          "so1ve/demo",
          "tok",
          yieldSlices(payload, [10, 10]),
          () => digestHex,
          10,
        );

        expect(exact.fileSize).toBe(20);
        expect(exactRanges).toEqual(["0-9", "10-19"]);

        // Now verify mid-stream failure sends DELETE and never finalizes PUT.
        let cancelledUrl: string | null = null;
        let putCalled = false;
        vi.stubGlobal(
          "fetch",
          async (input: RequestInfo | URL, init?: RequestInit) => {
            const req = new Request(input, init);
            if (req.method === "POST") {
              return new Response(null, {
                status: 202,
                headers: { Location: "/v2/so1ve/demo/blobs/uploads/abort-1" },
              });
            }
            if (req.method === "PATCH") {
              return new Response(null, {
                status: 202,
                headers: { Location: "/v2/so1ve/demo/blobs/uploads/abort-2" },
              });
            }
            if (req.method === "DELETE") {
              cancelledUrl = req.url;

              return new Response(null, { status: 204 });
            }
            if (req.method === "PUT") {
              putCalled = true;

              return new Response(null, { status: 201 });
            }

            throw new Error(`unexpected ${req.method} ${req.url}`);
          },
        );

        await expect(
          oci.uploadNarStream(
            "so1ve/demo",
            "tok",
            yieldSlices(payload, [12, 8], 12),
            () => digestHex,
            10,
          ),
        ).rejects.toThrow("simulated dump failure");
        expect(cancelledUrl).toBe(
          "https://ghcr.mock/v2/so1ve/demo/blobs/uploads/abort-2",
        );
        expect(putCalled).toBeFalsy();
      }

      // 4. Default chunk size is 4 MiB (GHCR limit), and oversized PATCH 416 halves chunk size automatically.
      {
        expect(DEFAULT_UPLOAD_CHUNK_SIZE).toBe(4 * 1024 * 1024);

        const limit = 512 * 1024;
        const payload = Uint8Array.from(
          { length: 1200 * 1024 },
          (_, i) => i & 0xff,
        );
        const digestHex = sha256Hex(payload);
        const receivedChunks: Uint8Array[] = [];
        const acceptedRanges: string[] = [];

        vi.stubGlobal(
          "fetch",
          async (input: RequestInfo | URL, init?: RequestInit) => {
            const req = new Request(input, init);
            const url = new URL(req.url);
            if (req.method === "HEAD") {
              return new Response(null, { status: 200 });
            }
            if (req.method === "POST") {
              return new Response(null, {
                status: 202,
                headers: { Location: "/v2/so1ve/demo/blobs/uploads/adapt" },
              });
            }
            if (req.method === "PATCH") {
              const body = new Uint8Array(await req.arrayBuffer());
              if (body.byteLength > limit) {
                return new Response(
                  'REQUESTED_RANGE_NOT_SATISFIABLE "the request body is too large and exceeds the maximum permissible limit of 4.00MiB"',
                  { status: 416 },
                );
              }
              receivedChunks.push(body);
              acceptedRanges.push(req.headers.get("content-range")!);

              return new Response(null, {
                status: 202,
                headers: { Location: "/v2/so1ve/demo/blobs/uploads/adapt" },
              });
            }
            if (req.method === "PUT" && url.pathname.includes("/uploads/")) {
              return new Response(null, { status: 201 });
            }
            if (req.method === "PUT" && url.pathname.includes("/manifests/")) {
              return new Response(null, {
                status: 201,
                headers: {
                  "docker-content-digest": `sha256:${"4".repeat(64)}`,
                },
              });
            }

            throw new Error(`unexpected ${req.method} ${req.url}`);
          },
        );

        const oci = new OciClient("https://ghcr.mock");
        const adapted = await oci.uploadNarStream(
          "so1ve/demo",
          "tok",
          yieldSlices(payload, [600 * 1024]),
          () => digestHex,
          1024 * 1024,
        );

        expect(adapted.fileSize).toBe(payload.byteLength);
        expect(acceptedRanges).toEqual([
          "0-524287",
          "524288-1048575",
          "1048576-1228799",
        ]);
        expect(sha256Hex(Buffer.concat(receivedChunks))).toBe(digestHex);
      }
    } finally {
      vi.stubGlobal("fetch", originalFetch);
    }
  });

  it("orders commit batches in dependency order and keeps mutual reference cycles atomic", () => {
    function makeInfo(
      id: string,
      name: string,
      refs: readonly string[] = [],
    ): NixPathInfo {
      const hash = id.padStart(32, "0");

      return {
        path: `/nix/store/${hash}-${name}`,
        storeHash: hash,
        narSize: 100,
        deriver: null,
        ca: null,
        references: [...refs],
        signatures: [],
      };
    }

    const ref = (id: string, name: string) => `${id.padStart(32, "0")}-${name}`;

    // Intentionally give dependents lexicographically smaller hashes than dependencies.
    const app = makeInfo("1", "app", [
      ref("1", "app"), // self-reference
      ref("2", "lib"),
      ref("999", "already-cached"), // external reference
    ]);
    const lib = makeInfo("2", "lib", [ref("3", "cyc-a"), ref("4", "cyc-b")]);
    const cycA = makeInfo("3", "cyc-a", [ref("4", "cyc-b"), ref("5", "leaf")]);
    const cycB = makeInfo("4", "cyc-b", [ref("3", "cyc-a")]);
    const leaf = makeInfo("5", "leaf");

    const batches = groupByDependencyOrder([app, lib, cycA, cycB, leaf], 2);

    // Every dependency must appear in an earlier or equal batch.
    const batchOf = new Map<string, number>();
    for (const [idx, batch] of batches.entries()) {
      for (const item of batch) {
        batchOf.set(item.storeHash, idx);
      }
    }

    expect(batchOf.get(leaf.storeHash)!).toBeLessThan(
      batchOf.get(cycA.storeHash)!,
    );
    // Mutual cycle must never be split across batches.
    expect(batchOf.get(cycA.storeHash)).toBe(batchOf.get(cycB.storeHash));
    expect(batchOf.get(cycA.storeHash)!).toBeLessThan(
      batchOf.get(lib.storeHash)!,
    );
    expect(batchOf.get(lib.storeHash)!).toBeLessThanOrEqual(
      batchOf.get(app.storeHash)!,
    );

    // Deep linear chain (1500 nodes) runs iteratively without stack overflow.
    const deep: NixPathInfo[] = [];
    for (let i = 0; i < 1500; i += 1) {
      const id = String(i + 1);
      const nextId = String(i + 2);
      deep.push(
        makeInfo(id, `pkg-${i}`, i < 1499 ? [ref(nextId, `pkg-${i + 1}`)] : []),
      );
    }
    const deepBatches = groupByDependencyOrder(deep, 15);

    expect(deepBatches).toHaveLength(100);

    const flatHashes = deepBatches.flat().map((item) => item.storeHash);

    expect(flatHashes[0]).toBe("1500".padStart(32, "0"));
    expect(flatHashes.at(-1)).toBe("1".padStart(32, "0"));
  });

  it("keeps runtime FOD dependencies while dropping unreferenced FODs and copied sources", () => {
    const appHash = "1".padStart(32, "0");
    const runtimeFodHash = "2".padStart(32, "0");
    const buildFodHash = "3".padStart(32, "0");
    const copiedSourceHash = "4".padStart(32, "0");

    const app: NixPathInfo = {
      path: `/nix/store/${appHash}-app`,
      storeHash: appHash,
      narSize: 100,
      deriver: `${appHash}-app.drv`,
      ca: null,
      references: [`${runtimeFodHash}-runtime-fod`],
      signatures: [],
    };
    const runtimeFod: NixPathInfo = {
      path: `/nix/store/${runtimeFodHash}-runtime-fod`,
      storeHash: runtimeFodHash,
      narSize: 100,
      deriver: `${runtimeFodHash}-runtime-fod.drv`,
      ca: `fixed:r:sha256:${"a".repeat(64)}`,
      references: [],
      signatures: [],
    };
    const buildFod: NixPathInfo = {
      path: `/nix/store/${buildFodHash}-npm-deps`,
      storeHash: buildFodHash,
      narSize: 100,
      deriver: `${buildFodHash}-npm-deps.drv`,
      ca: `fixed:r:sha256:${"b".repeat(64)}`,
      references: [],
      signatures: [],
    };
    const copiedSource: NixPathInfo = {
      path: `/nix/store/${copiedSourceHash}-source`,
      storeHash: copiedSourceHash,
      narSize: 100,
      deriver: null,
      ca: null,
      references: [],
      signatures: [],
    };

    const filtered = filterReachableFromBuiltOutputs(
      [app, runtimeFod, buildFod, copiedSource],
      new Set([app.path, buildFod.path, copiedSource.path]),
    );

    expect(filtered.map((item) => item.path)).toEqual([
      app.path,
      runtimeFod.path,
    ]);
  });

  it("skips no-op D1 writes for unchanged blobs, pr_scopes, gc_blocked, and non-expired PR eviction", async () => {
    const db = openNodeSqlite(":memory:");
    try {
      await applyMigrations(db);

      const batchResults: number[][] = [];
      const runChanges: number[] = [];
      let writeCalls = 0;
      const trackedDb: typeof db = {
        first: (...args) => db.first(...args),
        all: (...args) => db.all(...args),
        async run(...args) {
          writeCalls += 1;
          const res = await db.run(...args);
          runChanges.push(res.changes);

          return res;
        },
        async batch(stmts) {
          writeCalls += 1;
          const res = await db.batch(stmts);
          batchResults.push(res.map((r) => r.changes));

          return res;
        },
        close: () => db.close(),
      };

      const zeroHash =
        "sha256:0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73";
      const scope = prScope("so1ve", "demo", 7);
      const baseRecord = {
        ownerId: "so1ve",
        scope,
        prInfo: { repo: "demo", number: 7 },
        ghcrPackage: "demo-cache",
        manifestDigest: `sha256:${"a".repeat(64)}`,
        blobDigest: "b".repeat(64),
        fileSize: 1024,
        narHash: zeroHash,
        narSize: 2048,
        fileHash: zeroHash,
        deriver: null,
        references: [],
        signature: "cache.local-pr-1:sig",
        now: 1000,
      };

      // Initial commit inserts blob, store_path, and pr_scope.
      await commitEntries(trackedDb, [
        {
          ...baseRecord,
          storeHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          storePath: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-first",
        },
      ]);

      expect(batchResults.at(-1)).toEqual([1, 1, 1]);

      // Second store path sharing the exact same blob at the same timestamp skips both blob and pr_scope writes.
      await commitEntries(trackedDb, [
        {
          ...baseRecord,
          storeHash: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
          storePath: "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-second",
        },
      ]);

      expect(batchResults.at(-1)).toEqual([0, 1, 0]);

      // markBlobGcBlocked skips duplicate writes with identical reason, updates when reason changes.
      const blobRow = await db.first<{ id: number }>("SELECT id FROM blobs");
      await markBlobGcBlocked(trackedDb, blobRow!.id, "5000 downloads");
      await markBlobGcBlocked(trackedDb, blobRow!.id, "5000 downloads");
      await markBlobGcBlocked(trackedDb, blobRow!.id, "new reason");

      expect(runChanges).toEqual([1, 0, 1]);

      // Re-committing clears gc_blocked on the blob.
      await commitEntries(trackedDb, [
        {
          ...baseRecord,
          storeHash: "cccccccccccccccccccccccccccccccc",
          storePath: "/nix/store/cccccccccccccccccccccccccccccccc-third",
          now: 1005,
        },
      ]);

      expect(batchResults.at(-1)).toEqual([1, 1, 1]);

      // Re-committing an unchanged store path within TOUCH_THROTTLE_SECONDS skips store_paths write.
      await commitEntries(trackedDb, [
        {
          ...baseRecord,
          storeHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          storePath: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-first",
          now: 1005,
        },
      ]);

      expect(batchResults.at(-1)).toEqual([0, 0, 0]);

      // Re-committing with changed metadata updates store_paths even within TOUCH_THROTTLE_SECONDS.
      await commitEntries(trackedDb, [
        {
          ...baseRecord,
          narSize: 4096,
          storeHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          storePath: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-first",
          now: 1005,
        },
      ]);

      expect(batchResults.at(-1)).toEqual([0, 1, 0]);

      // Re-committing after TOUCH_THROTTLE_SECONDS refreshes last_accessed_at.
      await commitEntries(trackedDb, [
        {
          ...baseRecord,
          narSize: 4096,
          storeHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          storePath: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-first",
          now: 1005 + TOUCH_THROTTLE_SECONDS,
        },
      ]);

      expect(batchResults.at(-1)).toEqual([0, 1, 1]);

      // cacheBlobVersionIds updates only when version changes.
      await expect(
        cacheBlobVersionIds(trackedDb, [
          { blobId: blobRow!.id, versionId: 777 },
        ]),
      ).resolves.toBe(1);
      await expect(
        cacheBlobVersionIds(trackedDb, [
          { blobId: blobRow!.id, versionId: 777 },
        ]),
      ).resolves.toBe(0);

      // evictExpiredPrScopes performs zero writes when nothing is expired.
      const writesBefore = writeCalls;

      await expect(
        evictExpiredPrScopes(trackedDb, 500, false),
      ).resolves.toEqual({
        pathsRemoved: 0,
        buildTracesRemoved: 0,
      });
      expect(writeCalls).toBe(writesBefore);

      // Dry-run and actual eviction on expired PR scope.
      const expiredCutoff = 2000 + TOUCH_THROTTLE_SECONDS;

      await expect(
        evictExpiredPrScopes(trackedDb, expiredCutoff, true),
      ).resolves.toEqual({ pathsRemoved: 3, buildTracesRemoved: 0 });
      expect(writeCalls).toBe(writesBefore);

      await expect(
        evictExpiredPrScopes(trackedDb, expiredCutoff, false),
      ).resolves.toEqual({ pathsRemoved: 3, buildTracesRemoved: 0 });
      expect(writeCalls).toBe(writesBefore + 1);
      await expect(
        evictExpiredPrScopes(trackedDb, expiredCutoff, false),
      ).resolves.toEqual({ pathsRemoved: 0, buildTracesRemoved: 0 });
    } finally {
      db.close();
    }
  });

  it("short-circuits evictStaleMainPaths when no store path is older than cutoff", async () => {
    const db = openNodeSqlite(":memory:");
    try {
      await applyMigrations(db);

      let mainScans = 0;
      const trackedDb: typeof db = {
        first: (...args) => db.first(...args),
        async all(sql, params) {
          if (sql.includes("WHERE scope = 'main'")) {
            mainScans += 1;
          }

          return db.all(sql, params);
        },
        run: (...args) => db.run(...args),
        batch: (...args) => db.batch(...args),
        close: () => db.close(),
      };

      const zeroHash =
        "sha256:0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73";
      const liveHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
      const staleHash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

      await commitEntries(trackedDb, [
        {
          ownerId: "so1ve",
          scope: MAIN_SCOPE,
          prInfo: null,
          ghcrPackage: "demo-cache",
          manifestDigest: `sha256:${"a".repeat(64)}`,
          blobDigest: "1".repeat(64),
          fileSize: 100,
          storeHash: liveHash,
          storePath: `/nix/store/${liveHash}-live`,
          narHash: zeroHash,
          narSize: 200,
          fileHash: zeroHash,
          deriver: null,
          references: [],
          signature: "cache.local-1:sig",
          now: 1000,
        },
      ]);

      await expect(evictStaleMainPaths(trackedDb, 500, false)).resolves.toEqual(
        { removed: 0, aborted: false, removedHashes: [] },
      );
      expect(mainScans).toBe(0);

      await commitEntries(trackedDb, [
        {
          ownerId: "so1ve",
          scope: MAIN_SCOPE,
          prInfo: null,
          ghcrPackage: "demo-cache",
          manifestDigest: `sha256:${"b".repeat(64)}`,
          blobDigest: "2".repeat(64),
          fileSize: 100,
          storeHash: staleHash,
          storePath: `/nix/store/${staleHash}-stale`,
          narHash: zeroHash,
          narSize: 200,
          fileHash: zeroHash,
          deriver: null,
          references: [],
          signature: "cache.local-1:sig",
          now: 200,
        },
      ]);

      // Stale PR paths must not defeat the main-scope short-circuit.
      const prHash = "cccccccccccccccccccccccccccccccc";
      await commitEntries(trackedDb, [
        {
          ownerId: "so1ve",
          scope: prScope("so1ve", "demo", 1),
          prInfo: { repo: "demo", number: 1 },
          ghcrPackage: "demo-cache",
          manifestDigest: `sha256:${"c".repeat(64)}`,
          blobDigest: "3".repeat(64),
          fileSize: 100,
          storeHash: prHash,
          storePath: `/nix/store/${prHash}-pr-stale`,
          narHash: zeroHash,
          narSize: 200,
          fileHash: zeroHash,
          deriver: null,
          references: [],
          signature: "cache.local-1:sig",
          now: 100,
        },
      ]);

      await expect(evictStaleMainPaths(trackedDb, 500, false)).resolves.toEqual(
        { removed: 1, aborted: false, removedHashes: [staleHash] },
      );
      expect(mainScans).toBe(1);
      await expect(
        getNarInfo(db, MAIN_SCOPE, liveHash),
      ).resolves.not.toBeNull();
      await expect(getNarInfo(db, MAIN_SCOPE, staleHash)).resolves.toBeNull();

      // Retained stale dependencies get bumped to their live root timestamp so subsequent runs short-circuit.
      const retainedDepHash = "dddddddddddddddddddddddddddddddd";
      const liveRootHash = "ffffffffffffffffffffffffffffffff";
      await commitEntries(trackedDb, [
        {
          ownerId: "so1ve",
          scope: MAIN_SCOPE,
          prInfo: null,
          ghcrPackage: "demo-cache",
          manifestDigest: `sha256:${"d".repeat(64)}`,
          blobDigest: "4".repeat(64),
          fileSize: 100,
          storeHash: retainedDepHash,
          storePath: `/nix/store/${retainedDepHash}-dep`,
          narHash: zeroHash,
          narSize: 200,
          fileHash: zeroHash,
          deriver: null,
          references: [],
          signature: "cache.local-1:sig",
          now: 200,
        },
        {
          ownerId: "so1ve",
          scope: MAIN_SCOPE,
          prInfo: null,
          ghcrPackage: "demo-cache",
          manifestDigest: `sha256:${"f".repeat(64)}`,
          blobDigest: "5".repeat(64),
          fileSize: 100,
          storeHash: liveRootHash,
          storePath: `/nix/store/${liveRootHash}-root`,
          narHash: zeroHash,
          narSize: 200,
          fileHash: zeroHash,
          deriver: null,
          references: [`${retainedDepHash}-dep`],
          signature: "cache.local-1:sig",
          now: 1000,
        },
      ]);

      await expect(evictStaleMainPaths(trackedDb, 500, false)).resolves.toEqual(
        { removed: 0, aborted: false, removedHashes: [] },
      );
      expect(mainScans).toBe(2);
      expect(
        (await getNarInfo(db, MAIN_SCOPE, retainedDepHash))?.lastAccessedAt,
      ).toBe(1000);

      // Next run short-circuits with zero full-table scans.
      await expect(evictStaleMainPaths(trackedDb, 500, false)).resolves.toEqual(
        { removed: 0, aborted: false, removedHashes: [] },
      );
      expect(mainScans).toBe(2);

      // Once the live root itself becomes stale, the entire closure expires together.
      await expect(
        evictStaleMainPaths(trackedDb, 1001, false),
      ).resolves.toMatchObject({ removed: 3, aborted: false });
    } finally {
      db.close();
    }
  });

  it("keeps hot queries on selective indexes without ANALYZE statistics", async () => {
    const db = openNodeSqlite(":memory:");
    try {
      await applyMigrations(db);

      const capturedPlans: string[] = [];
      const inspectDb: typeof db = {
        async first(sql, params) {
          const rows = await db.all<{ detail: string }>(
            `EXPLAIN QUERY PLAN ${sql}`,
            params,
          );
          capturedPlans.push(rows.map((r) => r.detail).join("\n"));

          return db.first(sql, params);
        },
        all: (...args) => db.all(...args),
        run: (...args) => db.run(...args),
        batch: (...args) => db.batch(...args),
        close: () => db.close(),
      };

      // Exercise the real production getBlobForDownload SQL for both main and PR scopes.
      await getBlobForDownload(inspectDb, MAIN_SCOPE, "0".repeat(64));
      await getBlobForDownload(
        inspectDb,
        prScope("so1ve", "demo", 1),
        "0".repeat(64),
      );

      expect(capturedPlans).toHaveLength(2);

      for (const plan of capturedPlans) {
        expect(plan).toContain("idx_blobs_digest");
        expect(plan).toContain("idx_store_paths_blob_id");
        expect(plan).not.toContain("idx_store_paths_scope_accessed");
      }

      // listStorePaths filtered by owner (sorted by accessed) must use idx_store_paths_accessed, not temp B-tree sort.
      const ownerPlans: string[] = [];
      const inspectAllDb: typeof db = {
        ...db,
        async all(sql, params) {
          const rows = await db.all<{ detail: string }>(
            `EXPLAIN QUERY PLAN ${sql}`,
            params,
          );
          ownerPlans.push(rows.map((r) => r.detail).join("\n"));

          return db.all(sql, params);
        },
      };
      await listStorePaths(inspectAllDb, "so1ve", null, 50, null, "accessed");
      await listStorePaths(
        inspectAllDb,
        null,
        MAIN_SCOPE,
        50,
        null,
        "accessed",
      );
      await listUnreferencedBlobs(inspectAllDb, "so1ve", 101);

      expect(ownerPlans).toHaveLength(3);
      expect(ownerPlans[0]).toContain("idx_store_paths_accessed");
      expect(ownerPlans[0]).not.toContain("USE TEMP B-TREE");
      expect(ownerPlans[1]).toContain("idx_store_paths_scope_accessed");
      expect(ownerPlans[1]).not.toContain("USE TEMP B-TREE");
      expect(ownerPlans[2]).toContain("idx_blobs_unreferenced");
      expect(ownerPlans[2]).not.toContain("USE TEMP B-TREE");
    } finally {
      db.close();
    }
  });

  it("matches literal substrings without LIKE wildcards, pins PR main deps, and clears stale ghcr_version_id", async () => {
    const db = openNodeSqlite(":memory:");
    try {
      await applyMigrations(db);
      const zeroHash =
        "sha256:0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73";
      const h1 = "11111111111111111111111111111111";
      const h2 = "22222222222222222222222222222222";
      const h3 = "33333333333333333333333333333333";
      const longSuffix = "x".repeat(60);

      await commitEntries(db, [
        {
          ownerId: "so1ve",
          scope: MAIN_SCOPE,
          prInfo: null,
          ghcrPackage: "demo-cache",
          manifestDigest: `sha256:${"1".repeat(64)}`,
          blobDigest: "1".repeat(64),
          fileSize: 100,
          storeHash: h1,
          storePath: `/nix/store/${h1}-lib_tools-${longSuffix}`,
          narHash: zeroHash,
          narSize: 100,
          fileHash: zeroHash,
          deriver: null,
          references: [],
          signature: "sig",
          now: 100,
        },
        {
          ownerId: "so1ve",
          scope: MAIN_SCOPE,
          prInfo: null,
          ghcrPackage: "demo-cache",
          manifestDigest: `sha256:${"2".repeat(64)}`,
          blobDigest: "2".repeat(64),
          fileSize: 100,
          storeHash: h2,
          storePath: `/nix/store/${h2}-lib-tools`,
          narHash: zeroHash,
          narSize: 100,
          fileHash: zeroHash,
          deriver: null,
          references: [],
          signature: "sig",
          now: 100,
        },
        {
          ownerId: "so1ve",
          scope: prScope("so1ve", "demo", 9),
          prInfo: { repo: "demo", number: 9 },
          ghcrPackage: "demo-cache",
          manifestDigest: `sha256:${"3".repeat(64)}`,
          blobDigest: "3".repeat(64),
          fileSize: 100,
          storeHash: h3,
          storePath: `/nix/store/${h3}-pr-app`,
          narHash: zeroHash,
          narSize: 100,
          fileHash: zeroHash,
          deriver: null,
          references: [`${h2}-lib-tools`],
          signature: "sig",
          now: 500,
        },
      ]);

      // Active PR pins its main dependency (h2) even though h2 is older than cutoff; h1 is evicted.
      await expect(evictStaleMainPaths(db, 300, false)).resolves.toEqual({
        removed: 1,
        aborted: false,
        removedHashes: [h1],
      });
      await expect(getNarInfo(db, MAIN_SCOPE, h1)).resolves.toBeNull();
      await expect(getNarInfo(db, MAIN_SCOPE, h2)).resolves.not.toBeNull();

      // Re-add h1 and test literal substring search & deletion (including >50 byte patterns and _).
      await commitEntries(db, [
        {
          ownerId: "so1ve",
          scope: MAIN_SCOPE,
          prInfo: null,
          ghcrPackage: "demo-cache",
          manifestDigest: `sha256:${"1".repeat(64)}`,
          blobDigest: "1".repeat(64),
          fileSize: 100,
          storeHash: h1,
          storePath: `/nix/store/${h1}-lib_tools-${longSuffix}`,
          narHash: zeroHash,
          narSize: 100,
          fileHash: zeroHash,
          deriver: null,
          references: [],
          signature: "sig",
          now: 500,
        },
      ]);

      const foundLong = await listStorePaths(
        db,
        "so1ve",
        MAIN_SCOPE,
        10,
        `lib_tools-${longSuffix}`,
      );

      expect(foundLong).toHaveLength(1);
      expect(foundLong[0]?.store_path).toContain("lib_tools");

      // Deleting with underscore must NOT remove lib-tools.
      await expect(
        deleteStorePaths(db, {
          ownerId: "so1ve",
          scope: MAIN_SCOPE,
          storeHash: null,
          query: "lib_tools",
        }),
      ).resolves.toEqual({
        paths: [{ scope: MAIN_SCOPE, storeHash: h1 }],
        buildTraces: [],
      });
      await expect(getNarInfo(db, MAIN_SCOPE, h1)).resolves.toBeNull();
      await expect(getNarInfo(db, MAIN_SCOPE, h2)).resolves.not.toBeNull();

      // Batch delete unreferenced blobs removes h1 blob but keeps h2 blob.
      const h1Blob = await db.first<{ id: number }>(
        "SELECT id FROM blobs WHERE blob_digest = ?1",
        ["1".repeat(64)],
      );
      const h2Blob = await db.first<{ id: number }>(
        "SELECT id FROM blobs WHERE blob_digest = ?1",
        ["2".repeat(64)],
      );

      await expect(
        deleteBlobsIfUnreferenced(db, [h1Blob!.id, h2Blob!.id]),
      ).resolves.toBe(1);

      // Recommitting same blob_digest under a new manifest_digest clears cached ghcr_version_id.
      await cacheBlobVersionIds(db, [{ blobId: h2Blob!.id, versionId: 999 }]);
      await commitEntries(db, [
        {
          ownerId: "so1ve",
          scope: MAIN_SCOPE,
          prInfo: null,
          ghcrPackage: "demo-cache",
          manifestDigest: `sha256:${"9".repeat(64)}`,
          blobDigest: "2".repeat(64),
          fileSize: 100,
          storeHash: h2,
          storePath: `/nix/store/${h2}-lib-tools`,
          narHash: zeroHash,
          narSize: 100,
          fileHash: zeroHash,
          deriver: null,
          references: [],
          signature: "sig",
          now: 600,
        },
      ]);

      const updatedBlob = await db.first<{ ghcr_version_id: number | null }>(
        "SELECT ghcr_version_id FROM blobs WHERE id = ?1",
        [h2Blob!.id],
      );

      expect(updatedBlob?.ghcr_version_id).toBeNull();
    } finally {
      db.close();
    }
  });

  it("validates shared formats, store path names, config secrets, and Node/Web startup guards", async () => {
    expect(formatDurationMs(59_949)).toBe("59.9s");
    expect(formatDurationMs(59_950)).toBe("1m0s");
    expect(formatDurationMs(119_500)).toBe("2m0s");

    const hashA = "a".repeat(32);
    const hashB = "b".repeat(32);
    for (const bad of [" ", "\n", "\r", "\0", "\u007F", "é", ";", ","]) {
      expect(() =>
        storePathBasename(`/nix/store/${hashA}-bad${bad}name`),
      ).toThrow(/invalid Nix store path/);
    }

    expect(
      normalizeReferences([
        `/nix/store/${hashB}-z`,
        `${hashA}-a`,
        `${hashB}-z`,
      ]),
    ).toEqual([`${hashA}-a`, `${hashB}-z`]);

    const mainKey = await SigningKeyPair.generate("cache.guard-1");
    const prKey = await SigningKeyPair.generate("cache.guard-pr-1");
    const baseEnv = {
      PUBLIC_BASE_URL: "https://cache.guard",
      OWNERS_JSON: JSON.stringify([
        { name: "so1ve", owner_type: "user", github_owner_id: 1 },
      ]),
      MAIN_SIGNING_KEY: mainKey.secretString(),
      PR_SIGNING_KEY: prKey.secretString(),
    };

    const trimmed = await loadConfig({
      ...baseEnv,
      GHCR_REGISTRY_URL: "  ",
      GITHUB_API_URL: "  ",
      GITHUB_OIDC_ISSUER: "  ",
    });

    expect(trimmed.registryUrl).toBe("https://ghcr.io");
    expect(trimmed.githubApiUrl).toBe("https://api.github.com");
    expect(trimmed.oidcIssuer).toBe(
      "https://token.actions.githubusercontent.com",
    );

    await expect(
      loadConfig({ ...baseEnv, MANUAL_TOKENS_JSON: "[]" }),
    ).rejects.toThrow(/must be an object/);

    for (const badTokens of ['{"so1ve":[null]}', '{"so1ve":[false]}']) {
      await expect(
        loadConfig({ ...baseEnv, MANUAL_TOKENS_JSON: badTokens }),
      ).rejects.toThrow(/entries must be strings/);
    }
    for (const [ownerPatch, pattern] of [
      [{ owner_type: "team" }, /invalid owner_type/],
      [{ github_owner_id: 0 }, /invalid github_owner_id/],
      [{ github_installation_id: 0 }, /invalid github_installation_id/],
      [{ package_template: "../{repo}" }, /invalid package_template/],
      [{ manual_push_package: "../bad" }, /invalid manual_push_package/],
    ] as const) {
      await expect(
        loadConfig({
          ...baseEnv,
          OWNERS_JSON: JSON.stringify([
            {
              name: "so1ve",
              owner_type: "user",
              github_owner_id: 1,
              ...ownerPatch,
            },
          ]),
        }),
      ).rejects.toThrow(pattern);
    }

    for (const [envPatch, pattern] of [
      [{ PORT: "8787abc" }, /invalid PORT/],
      [{ PORT: "70000" }, /invalid PORT/],
      [{ GC_INTERVAL_MINUTES: "-1" }, /invalid GC_INTERVAL_MINUTES/],
      [{ GC_INTERVAL_MINUTES: "10m" }, /invalid GC_INTERVAL_MINUTES/],
    ] as const) {
      await expect(
        startNodeServer({
          env: { ...baseEnv, ...envPatch },
          dbPath: ":memory:",
        }),
      ).rejects.toThrow(pattern);
    }

    const webApp = createWebApp({
      ...baseEnv,
      LIBSQL_URL: "libsql://close-race.turso.test",
    });
    const pendingReq = webApp.fetch(
      new Request("https://cache.guard/api/v1/public-keys"),
    );
    webApp.close();
    const closedRes = await pendingReq;

    expect(closedRes.status).toBe(500);
    await expect(closedRes.text()).resolves.toContain(
      "web app closed during initialization",
    );

    const recoveredRes = await webApp.fetch(
      new Request("https://cache.guard/api/v1/public-keys"),
    );

    expect(recoveredRes.status).toBe(200);

    webApp.close();
  });

  it("preserves SQLite batch error on auto-rollback and handles fetchWithRetry and OCI edge cases", async () => {
    const db = openNodeSqlite(":memory:");
    try {
      await db.run(
        "CREATE TABLE items (x INTEGER NOT NULL UNIQUE ON CONFLICT ROLLBACK)",
      );

      await expect(
        db.batch([
          { sql: "INSERT INTO items (x) VALUES (?1)", params: [1] },
          { sql: "INSERT INTO items (x) VALUES (?1)", params: [1] },
        ]),
      ).rejects.toThrow(/UNIQUE constraint failed/);
    } finally {
      db.close();
    }

    const originalFetch = globalThis.fetch;
    try {
      let attempt = 0;
      const seenAuths: (string | null)[] = [];
      vi.stubGlobal(
        "fetch",
        async (input: RequestInfo | URL, init?: RequestInit) => {
          const req = new Request(input, init);
          attempt += 1;
          seenAuths.push(req.headers.get("authorization"));
          if (attempt === 1) {
            return new Response("slow down", {
              status: 429,
              headers: { "Retry-After": "0" },
            });
          }

          return new Response("ok", { status: 200 });
        },
      );
      const retried = await fetchWithRetry("https://retry.mock/op", () => ({
        headers: { Authorization: `Bearer tok-${attempt + 1}` },
      }));

      expect(retried.status).toBe(200);
      expect(seenAuths).toEqual(["Bearer tok-1", "Bearer tok-2"]);

      for (const status of [400, 401, 403, 404]) {
        let calls = 0;
        vi.stubGlobal("fetch", async () => {
          calls += 1;

          return new Response("no", { status });
        });
        const res = await fetchWithRetry("https://retry.mock/no", {});

        expect(res.status).toBe(status);
        expect(calls).toBe(1);
      }

      vi.useFakeTimers();
      try {
        let calls = 0;
        vi.stubGlobal("fetch", async () => {
          calls += 1;

          return new Response("unavailable", {
            status: 503,
            headers: { "Retry-After": "0" },
          });
        });
        const exhaustedPromise = fetchWithRetry("https://retry.mock/down", {});
        await vi.runAllTimersAsync();
        const exhausted = await exhaustedPromise;

        expect(exhausted.status).toBe(503);
        expect(calls).toBe(6);

        let ociCalls = 0;
        vi.stubGlobal("fetch", async () => {
          ociCalls += 1;
          if (ociCalls === 1) {
            return new Response("rate limited", {
              status: 429,
              headers: { "Retry-After": "   " },
            });
          }

          return new Response(null, { status: 200 });
        });
        const oci = new OciClient("https://ghcr.mock");
        const redirectPromise = oci.resolveBlobRedirect(
          "so1ve/demo",
          "a".repeat(64),
          "tok",
        );
        await vi.advanceTimersByTimeAsync(10);

        expect(ociCalls).toBe(1);

        const redirectError = redirectPromise.then(
          () => null,
          (error: unknown) =>
            error instanceof Error ? error.message : String(error),
        );
        await vi.advanceTimersByTimeAsync(1000);

        await expect(redirectError).resolves.toMatch(/expected redirect/);
        expect(ociCalls).toBe(2);
      } finally {
        vi.useRealTimers();
      }

      const oci = new OciClient("https://ghcr.mock");
      for (const badManifest of [
        { layers: "not-an-array" },
        { layers: [{ digest: 123, size: 3 }] },
      ]) {
        vi.stubGlobal("fetch", async () => Response.json(badManifest));

        await expect(
          oci.verifyManifestAndBlob(
            "so1ve/demo",
            `sha256:${"a".repeat(64)}`,
            "b".repeat(64),
            3,
            "tok",
          ),
        ).rejects.toThrow(/does not reference layer/);
      }

      const payload = Uint8Array.from({ length: 15 }, (_, i) => i + 1);
      const digestHex = createHash("sha256").update(payload).digest("hex");
      const patchRanges: string[] = [];
      async function* twoChunks() {
        yield payload.subarray(0, 10);
        yield payload.subarray(10);
      }
      vi.stubGlobal(
        "fetch",
        async (input: RequestInfo | URL, init?: RequestInit) => {
          const req = new Request(input, init);
          const url = new URL(req.url);
          if (req.method === "HEAD") {
            return new Response(null, { status: 200 });
          }
          if (req.method === "POST") {
            return new Response(null, {
              status: 202,
              headers: { Location: "/v2/so1ve/demo/blobs/uploads/q" },
            });
          }
          if (req.method === "PATCH") {
            patchRanges.push(req.headers.get("content-range")!);

            return new Response(null, {
              status: 202,
              headers: { Location: "/v2/so1ve/demo/blobs/uploads/q" },
            });
          }
          if (req.method === "PUT" && url.pathname.includes("/uploads/")) {
            return new Response(null, { status: 201 });
          }
          if (req.method === "PUT" && url.pathname.includes("/manifests/")) {
            return new Response(null, {
              status: 201,
              headers: {
                "docker-content-digest": `  SHA256:${"ABCD".repeat(16)}  `,
              },
            });
          }

          throw new Error(`unexpected ${req.method} ${req.url}`);
        },
      );
      const uploaded = await oci.uploadNarStream(
        "so1ve/demo",
        "tok",
        twoChunks(),
        () => digestHex,
        10,
      );

      expect(patchRanges).toEqual(["0-9", "10-14"]);
      expect(uploaded.manifestDigest).toBe(`sha256:${"abcd".repeat(16)}`);
    } finally {
      vi.stubGlobal("fetch", originalFetch);
    }
  });

  it("handles Wave 2 DB epochs, chunked commits, cursor monotonicity, migration lock, retry errors, and OCI session cancel", async () => {
    const db = openNodeSqlite(":memory:");
    try {
      const [runA, runB] = await Promise.all([
        applyMigrations(db),
        applyMigrations(db),
      ]);

      expect(runA.length + runB.length).toBe(loadMigrations().length);
      await expect(
        db.first("SELECT * FROM _firn_migration_lock"),
      ).resolves.toBeNull();

      const zeroHash =
        "sha256:0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73";
      function makeEntry(index: number, now: number, narSize = 100) {
        const hash = String(index).padStart(32, "a");

        return {
          ownerId: "so1ve",
          scope: MAIN_SCOPE,
          prInfo: null,
          ghcrPackage: "chunk-cache",
          manifestDigest: `sha256:${String(index).padStart(64, "b")}`,
          blobDigest: String(index).padStart(64, "c"),
          fileSize: 100,
          storeHash: hash,
          storePath: `/nix/store/${hash}-pkg-${index}`,
          narHash: zeroHash,
          narSize,
          fileHash: zeroHash,
          deriver: null,
          references: [],
          signature: "sig",
          now,
        };
      }

      const initialBatch = Array.from({ length: 45 }, (_, i) =>
        makeEntry(i + 1, 1000),
      );
      const initialResult = await commitEntries(db, initialBatch);

      expect(initialResult).toEqual({
        committed: 45,
        overwritten: [],
        overwrittenBuildTraces: [],
      });

      // Same-second overwrite returns exact pre-existing key and excludes new insert
      const overwriteResult = await commitEntries(db, [
        makeEntry(1, 1000, 200),
        makeEntry(46, 1000),
      ]);

      expect(overwriteResult).toEqual({
        committed: 2,
        overwritten: [
          { scope: MAIN_SCOPE, storeHash: String(1).padStart(32, "a") },
        ],
        overwrittenBuildTraces: [],
      });

      // evictStaleMainPaths aborts delete when commit_epoch increments after closure read
      let bumped = false;
      const raceDb: typeof db = {
        ...db,
        async batch(stmts) {
          if (!bumped) {
            bumped = true;
            await commitEntries(db, [makeEntry(47, 5000)]);
          }

          return db.batch(stmts);
        },
      };

      await expect(evictStaleMainPaths(raceDb, 2000, false)).resolves.toEqual({
        removed: 0,
        aborted: true,
        removedHashes: [],
      });
      await expect(
        getNarInfo(db, MAIN_SCOPE, String(2).padStart(32, "a")),
      ).resolves.not.toBeNull();

      // saveGcPackageCursor ignores older scan_started_at; shiftGcPackageCursor checks scan_started_at
      await saveGcPackageCursor(db, "so1ve", "demo-cache", 200, 500);
      await saveGcPackageCursor(db, "so1ve", "demo-cache", 100, 400);
      await shiftGcPackageCursor(db, "so1ve", "demo-cache", 50, 400);

      await expect(
        db.first<{ next_offset: number; scan_started_at: number }>(
          "SELECT next_offset, scan_started_at FROM gc_package_cursors WHERE owner_id = 'so1ve' AND ghcr_package = 'demo-cache'",
        ),
      ).resolves.toEqual({ next_offset: 200, scan_started_at: 500 });

      await shiftGcPackageCursor(db, "so1ve", "demo-cache", 50, 500);

      await expect(
        db.first<{ next_offset: number }>(
          "SELECT next_offset FROM gc_package_cursors WHERE owner_id = 'so1ve' AND ghcr_package = 'demo-cache'",
        ),
      ).resolves.toEqual({ next_offset: 150 });

      // deletePrScope returns deleted StorePathKey[] atomically over mock Hrana (wantRows)
      const hrana = createMockHranaServer(db);
      const hranaFetch = (async (
        input: RequestInfo | URL,
        init?: RequestInit,
      ) =>
        hrana.handleRequest(
          input instanceof Request ? input : new Request(input, init),
        )) as typeof globalThis.fetch;
      const libsql = openLibsql(
        "libsql://mock.turso.test",
        undefined,
        hranaFetch,
      );
      try {
        const prHash = "d".repeat(32);
        const prDrv = `${"e".repeat(32)}-hrana-ca.drv`;
        const scope = prScope("so1ve", "demo", 12);
        await commitEntries(
          libsql,
          [
            {
              ...makeEntry(99, 1000),
              scope,
              prInfo: { repo: "demo", number: 12 },
              storeHash: prHash,
              storePath: `/nix/store/${prHash}-pr-item`,
            },
          ],
          TOUCH_THROTTLE_SECONDS,
          [
            {
              ownerId: "so1ve",
              scope,
              prInfo: { repo: "demo", number: 12 },
              drvPath: prDrv,
              outputName: "out",
              outPath: `/nix/store/${prHash}-pr-item`,
              outStoreHash: prHash,
              signature: "pr-key-1:sig",
              now: 1000,
            },
          ],
        );

        await expect(
          existingBuildTraces(libsql, scope, [
            { drv_path: prDrv, output_name: "out" },
          ]),
        ).resolves.toEqual(new Set([`${prDrv}^out`]));
        await expect(
          getBuildTrace(libsql, scope, prDrv, "out"),
        ).resolves.toMatchObject({ outPath: `/nix/store/${prHash}-pr-item` });
        await expect(
          deletePrScope(libsql, "so1ve", "demo", 12),
        ).resolves.toEqual({
          paths: [{ scope, storeHash: prHash }],
          buildTraces: [{ scope, drvPath: prDrv, outputName: "out" }],
        });

        // Also exercise evictStaleMainBuildTraces over Hrana
        const hranaStaleDrv = `${"f".repeat(32)}-hrana-stale.drv`;
        await commitEntries(libsql, [], TOUCH_THROTTLE_SECONDS, [
          {
            ownerId: "so1ve",
            scope: MAIN_SCOPE,
            prInfo: null,
            drvPath: hranaStaleDrv,
            outputName: "out",
            outPath: `/nix/store/${"9".repeat(32)}-orphan`,
            outStoreHash: "9".repeat(32),
            signature: "main-key-1:sig",
            now: 100,
          },
        ]);

        await expect(
          evictStaleMainBuildTraces(libsql, 500, false),
        ).resolves.toBe(1);
      } finally {
        libsql.close();
      }
    } finally {
      db.close();
    }

    const originalFetch = globalThis.fetch;
    try {
      vi.useFakeTimers();
      try {
        // fetchWithRetry retries transient network error and honors Retry-After > 15s
        let netCalls = 0;
        vi.stubGlobal("fetch", async () => {
          netCalls += 1;
          if (netCalls === 1) {
            throw new TypeError("fetch failed");
          }
          if (netCalls === 2) {
            return new Response("wait", {
              status: 429,
              headers: { "Retry-After": "30" },
            });
          }

          return new Response("ok", { status: 200 });
        });
        const retryPromise = fetchWithRetry("https://retry.mock/net", {});
        await vi.advanceTimersByTimeAsync(1000);

        expect(netCalls).toBe(2);

        await vi.advanceTimersByTimeAsync(28_000);

        expect(netCalls).toBe(2);

        await vi.advanceTimersByTimeAsync(2000);

        await expect(retryPromise).resolves.toMatchObject({ status: 200 });
        expect(netCalls).toBe(3);

        for (const mode of ["status", "network"] as const) {
          let calls = 0;
          const controller = new AbortController();
          const abortErr = new Error(`abort-${mode}`);
          vi.stubGlobal("fetch", async () => {
            calls += 1;
            if (mode === "network") {
              throw new TypeError("fetch failed");
            }

            return new Response("wait", {
              status: 429,
              headers: { "Retry-After": "60" },
            });
          });
          const abortedPromise = fetchWithRetry("https://retry.mock/abort", {
            signal: controller.signal,
          });
          for (let i = 0; i < 20 && vi.getTimerCount() === 0; i += 1) {
            await Promise.resolve();
          }

          expect(vi.getTimerCount()).toBe(1);

          controller.abort(abortErr);

          await expect(abortedPromise).rejects.toBe(abortErr);
          expect(calls).toBe(1);
          expect(vi.getTimerCount()).toBe(0);
        }

        // #putBlob cancels session on retryable PUT status, non-retryable PUT status, and fetch throw
        for (const [mode, expectError, minDeletes, minPuts] of [
          ["retryable", false, 1, 2],
          ["fatal", true, 1, 1],
          ["throw", true, 1, 1],
        ] as const) {
          let deletedSessions = 0;
          let putCalls = 0;
          vi.stubGlobal(
            "fetch",
            async (input: RequestInfo | URL, init?: RequestInit) => {
              const req = new Request(input, init);
              const url = new URL(req.url);
              if (req.method === "HEAD") {
                return new Response(null, { status: 404 });
              }
              if (req.method === "POST") {
                return new Response(null, {
                  status: 202,
                  headers: { Location: "/v2/so1ve/demo/blobs/uploads/s1" },
                });
              }
              if (req.method === "DELETE") {
                deletedSessions += 1;

                return new Response(null, { status: 204 });
              }
              if (req.method === "PUT" && url.pathname.includes("/uploads/")) {
                putCalls += 1;
                if (mode === "throw") {
                  throw new TypeError("socket reset");
                }
                if (mode === "fatal") {
                  return new Response("bad request", { status: 400 });
                }

                return putCalls === 1
                  ? new Response("busy", {
                      status: 503,
                      headers: { "Retry-After": "0" },
                    })
                  : new Response(null, { status: 201 });
              }
              if (
                req.method === "PUT" &&
                url.pathname.includes("/manifests/")
              ) {
                return new Response(null, {
                  status: 201,
                  headers: {
                    "docker-content-digest": `sha256:${"e".repeat(64)}`,
                  },
                });
              }

              throw new Error(`unexpected ${req.method} ${req.url}`);
            },
          );
          const oci = new OciClient("https://ghcr.mock");
          async function* oneChunk() {
            yield new Uint8Array([1, 2, 3]);
          }
          const uploadPromise = oci.uploadNarStream(
            "so1ve/demo",
            "tok",
            oneChunk(),
            () => "a".repeat(64),
          );
          const outcome = uploadPromise.then(
            () => null,
            (error: unknown) =>
              error instanceof Error ? error.message : String(error),
          );
          await vi.runAllTimersAsync();
          const errText = await outcome;

          expect(errText !== null).toBe(expectError);
          expect(putCalls).toBeGreaterThanOrEqual(minPuts);
          expect(deletedSessions).toBeGreaterThanOrEqual(minDeletes);
        }
      } finally {
        vi.useRealTimers();
      }

      const oci = new OciClient("https://ghcr.mock");
      vi.stubGlobal(
        "fetch",
        async () => new Response("denied", { status: 403 }),
      );

      await expect(
        oci.verifyManifestAndBlob(
          "so1ve/demo",
          `sha256:${"a".repeat(64)}`,
          "b".repeat(64),
          3,
          "tok",
        ),
      ).rejects.toSatisfy(
        (err: unknown) => err instanceof OciHttpError && err.status === 403,
      );

      vi.stubGlobal(
        "fetch",
        async () => new Response("missing", { status: 404 }),
      );

      await expect(
        oci.resolveBlobRedirect("so1ve/demo", "b".repeat(64), "tok"),
      ).rejects.toSatisfy(
        (err: unknown) => err instanceof OciHttpError && err.status === 404,
      );
    } finally {
      vi.stubGlobal("fetch", originalFetch);
    }
  });

  it("preserves a second runner's migration lock when the first runner loses ownership", async () => {
    const db = openNodeSqlite(":memory:");
    try {
      let hijacked = false;
      const hijackedDb: typeof db = {
        ...db,
        async run(sql, params) {
          if (!hijacked && sql.includes("UPDATE _firn_migration_lock")) {
            hijacked = true;
            await db.run(
              "UPDATE _firn_migration_lock SET owner = 'second-runner', expires_at = ?1 WHERE id = 1",
              [unixNow() + 60],
            );
          }

          return db.run(sql, params);
        },
      };

      await expect(applyMigrations(hijackedDb)).rejects.toThrow(
        /lost migration lock/,
      );
      await expect(
        db.first<{ owner: string }>(
          "SELECT owner FROM _firn_migration_lock WHERE id = 1",
        ),
      ).resolves.toEqual({ owner: "second-runner" });
    } finally {
      db.close();
    }
  });

  it("renders NarInfo CA field, validates CA/build-trace inputs, and verifies Ed25519 build trace signatures", async () => {
    const emptySha256 =
      "sha256:0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73";
    const hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const storePath = `/nix/store/${hash}-ca-hello`;
    const drvBase = `${"b".repeat(32)}-ca-hello.drv`;
    const narInfo = {
      storePath,
      url: `nar/${"1".repeat(64)}.nar.zst`,
      fileHash: emptySha256,
      fileSize: 512,
      narHash: emptySha256,
      narSize: 1024,
      references: [],
      deriver: drvBase,
      sig: "cache.local-1:sig",
    };

    expect(renderNarInfo(narInfo)).not.toContain("CA:");
    expect(
      renderNarInfo({ ...narInfo, ca: `fixed:r:${emptySha256}` }),
    ).toContain(`Sig: cache.local-1:sig\nCA: fixed:r:${emptySha256}\n`);

    for (const validCa of [
      `text:${emptySha256}`,
      `fixed:r:${emptySha256}`,
      `fixed:git:sha256:${"c".repeat(64)}`,
      "fixed:sha512:abc123",
    ]) {
      expect(() => validateContentAddress(validCa)).not.toThrow();
    }

    for (const invalidCa of [
      "",
      "text:sha256:too-short",
      `text:sha256:${"e".repeat(52)}`,
      "fixed:sha256:",
      `fixed:r:${emptySha256} extra`,
      `fixed:r:${emptySha256}\nInjected: 1`,
      "floating:sha256:abc",
    ]) {
      expect(() => validateContentAddress(invalidCa)).toThrow();
    }

    expect(drvPathBasename(`/nix/store/${drvBase}`)).toBe(drvBase);
    expect(drvPathBasename(drvBase)).toBe(drvBase);
    expect(() => drvPathBasename(`/nix/store/${hash}-not-a-drv`)).toThrow();
    expect(() => drvPathBasename(`/nix/store/${hash}/nested.drv`)).toThrow();

    for (const validOut of ["out", "dev", "doc-1_2+a.b?c=d"]) {
      expect(() => validateOutputName(validOut)).not.toThrow();
    }
    for (const invalidOut of ["", ".", "..", "out/sub", "out name"]) {
      expect(() => validateOutputName(invalidOut)).toThrow();
    }

    const fp = buildTraceFingerprint(`/nix/store/${drvBase}`, "out", storePath);

    expect(fp).toBe(
      JSON.stringify({
        key: { drvPath: drvBase, outputName: "out" },
        value: { outPath: `${hash}-ca-hello` },
      }),
    );

    const keyPair = await SigningKeyPair.generate("cache.local-1");
    const sig = await keyPair.signFingerprint(fp);
    const doi = renderBuildTraceDoi(storePath, sig);

    expect(doi.endsWith("\n")).toBeTruthy();

    const parsedDoi = JSON.parse(doi) as {
      outPath: string;
      signatures: { keyName: string; sig: string }[];
    };

    expect(parsedDoi.outPath).toBe(`${hash}-ca-hello`);
    expect(parsedDoi.signatures).toHaveLength(1);
    expect(parsedDoi.signatures[0]?.keyName).toBe("cache.local-1");

    const pubStr = keyPair.publicString();
    const pubBytes = base64ToBytes(pubStr.slice(pubStr.indexOf(":") + 1));
    const sigBytes = base64ToBytes(parsedDoi.signatures[0].sig);
    const cryptoKey = await crypto.subtle.importKey(
      "raw",
      pubBytes,
      "Ed25519",
      false,
      ["verify"],
    );

    await expect(
      crypto.subtle.verify(
        "Ed25519",
        cryptoKey,
        sigBytes,
        new TextEncoder().encode(fp),
      ),
    ).resolves.toBeTruthy();

    expect(() => renderBuildTraceDoi(storePath, "missing-colon")).toThrow();
    expect(() => renderBuildTraceDoi(storePath, ":empty-key")).toThrow();
  });

  it("parses Nix derivation headers with escapes, nested inputDrvs, and CA/FOD classifiers", () => {
    const inputAddressed = parseDerivationHeader(
      'Derive([("out","/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-app","","")],[("/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-dep.drv",["out"])],["/nix/store/cccccccccccccccccccccccccccccccc-src"],"x86_64-linux","/bin/sh",["-c","echo hi"],[("out","/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-app")])',
    );

    expect(inputAddressed).toEqual({
      outputs: [
        {
          name: "out",
          path: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-app",
          hashAlgo: "",
          hash: "",
        },
      ],
      hasInputDrvs: true,
      inputSrcs: ["/nix/store/cccccccccccccccccccccccccccccccc-src"],
    });
    expect(isFixedOutputDerivation(inputAddressed)).toBeFalsy();
    expect(hasFloatingCaOutput(inputAddressed)).toBeFalsy();

    const fod = parseDerivationHeader(
      'Derive([("out","/nix/store/dddddddddddddddddddddddddddddddd-src.tar.gz","r:sha256","0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73")],[],["/nix/store/ffffffffffffffffffffffffffffffff-builder.sh"],"builtin","builtin:fetchurl",[],{})',
    );

    expect(fod.hasInputDrvs).toBeFalsy();
    expect(isFixedOutputDerivation(fod)).toBeTruthy();
    expect(hasFloatingCaOutput(fod)).toBeFalsy();

    const floatingMulti = parseDerivationHeader(
      'Derive([("out","","r:sha256",""),("dev","","r:sha256","")],[("/nix/store/11111111111111111111111111111111-cc.drv",["out"])],[],"x86_64-linux","/bin/sh",[],[])',
    );

    expect(floatingMulti.outputs).toHaveLength(2);
    expect(hasFloatingCaOutput(floatingMulti)).toBeTruthy();
    expect(isFixedOutputDerivation(floatingMulti)).toBeFalsy();

    const resolvedDeferred = parseDerivationHeader(
      'Derive([("out","/nix/store/22222222222222222222222222222222-resolved","","")],[],["/nix/store/33333333333333333333333333333333-build-ca-tool"],"x86_64-linux","/bin/sh",[],[])',
    );

    expect(resolvedDeferred.hasInputDrvs).toBeFalsy();
    expect(resolvedDeferred.inputSrcs).toEqual([
      "/nix/store/33333333333333333333333333333333-build-ca-tool",
    ]);
    expect(isFixedOutputDerivation(resolvedDeferred)).toBeFalsy();
    expect(hasFloatingCaOutput(resolvedDeferred)).toBeFalsy();
    expect(hasUnresolvedOutput(resolvedDeferred)).toBeFalsy();

    const unresolvedDeferredIa = parseDerivationHeader(
      'Derive([("out","","","")],[("/nix/store/11111111111111111111111111111111-ca.drv",["out"])],[],"x86_64-linux","/bin/sh",[],[])',
    );

    expect(isFixedOutputDerivation(unresolvedDeferredIa)).toBeFalsy();
    expect(hasFloatingCaOutput(unresolvedDeferredIa)).toBeFalsy();
    expect(hasUnresolvedOutput(unresolvedDeferredIa)).toBeTruthy();

    // Dynamic derivations nest tuples/lists and quoted delimiters inside inputDrvs
    const nested = parseDerivationHeader(
      'Derive([("out","/nix/store/44444444444444444444444444444444-dyn","","")],[("/nix/store/55555555555555555555555555555555-gen.drv",(["out"],[("/nix/store/66666666666666666666666666666666-inner-\\"]\\").drv",["dev"])]))],["/nix/store/77777777777777777777777777777777-a\\"b\\\\c\\nd\\te\\rf\\x"],invalid-tail-skipped)',
    );

    expect(nested.hasInputDrvs).toBeTruthy();
    expect(nested.inputSrcs).toEqual([
      '/nix/store/77777777777777777777777777777777-a"b\\c\nd\te\rfx',
    ]);

    expect(() => parseDerivationHeader("not-a-derivation")).toThrow();
  });

  it("keeps floating CA roots in filterReachableFromBuiltOutputs and parses Nix 2.35 build-trace JSON", () => {
    const floatingHash = "1".padStart(32, "0");
    const runtimeFodHash = "2".padStart(32, "0");
    const unrefFodHash = "3".padStart(32, "0");
    const missingDrvFodHash = "4".padStart(32, "0");
    const caValue =
      "fixed:r:sha256:0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73";

    const floatingDrv = `${floatingHash}-floating-ca.drv`;
    const fodDrv = `${unrefFodHash}-fod.drv`;

    const floatingOut: NixPathInfo = {
      path: `/nix/store/${floatingHash}-floating-ca`,
      storeHash: floatingHash,
      narSize: 120,
      deriver: floatingDrv,
      ca: caValue,
      references: [`${runtimeFodHash}-runtime-fod`],
      signatures: [],
    };
    const runtimeFod: NixPathInfo = {
      path: `/nix/store/${runtimeFodHash}-runtime-fod`,
      storeHash: runtimeFodHash,
      narSize: 100,
      deriver: `${runtimeFodHash}-runtime-fod.drv`,
      ca: caValue,
      references: [],
      signatures: [],
    };
    const unrefFod: NixPathInfo = {
      path: `/nix/store/${unrefFodHash}-fod`,
      storeHash: unrefFodHash,
      narSize: 100,
      deriver: fodDrv,
      ca: caValue,
      references: [],
      signatures: [],
    };
    const missingDrvFod: NixPathInfo = {
      path: `/nix/store/${missingDrvFodHash}-missing-drv-fod`,
      storeHash: missingDrvFodHash,
      narSize: 100,
      deriver: `${missingDrvFodHash}-missing.drv`,
      ca: caValue,
      references: [],
      signatures: [],
    };

    const derivers = new Map([
      [
        floatingDrv,
        parseDerivationHeader(
          'Derive([("out","","r:sha256","")],[],[],"x86_64-linux","/bin/sh",[],[])',
        ),
      ],
      [
        fodDrv,
        parseDerivationHeader(
          `Derive([("out","${unrefFod.path}","r:sha256","deadbeef")],[],[],"builtin","builtin:fetchurl",[],[])`,
        ),
      ],
    ]);

    const filtered = filterReachableFromBuiltOutputs(
      [floatingOut, runtimeFod, unrefFod, missingDrvFod],
      new Set([floatingOut.path, missingDrvFod.path, unrefFod.path]),
      (deriver) => derivers.get(deriver) ?? null,
    );

    expect(filtered.map((item) => item.path)).toEqual([
      floatingOut.path,
      runtimeFod.path,
    ]);

    const drvBase = `${"a".repeat(32)}-ca-app.drv`;
    const outHash = "b".repeat(32);
    const outBase = `${outHash}-ca-app`;
    const traces = parseNixBuildTraceInfoJson(
      JSON.stringify([
        { opaquePath: `/nix/store/${"c".repeat(32)}-opaque` },
        {
          key: { drvPath: drvBase, outputName: "out" },
          value: {
            outPath: `/nix/store/${outBase}`,
            signatures: [
              { keyName: "cache.local-1", sig: "sigObj" },
              "other-key-1:sigStr",
            ],
          },
        },
      ]),
    );

    expect(traces).toEqual([
      {
        drvPath: `/nix/store/${drvBase}`,
        drvBasename: drvBase,
        outputName: "out",
        outPath: `/nix/store/${outBase}`,
        outStoreHash: outHash,
        signatures: ["cache.local-1:sigObj", "other-key-1:sigStr"],
      },
    ]);
  });

  it("commits, serves, PR-falls-back, and evicts build traces across Node SQLite and Hono routes", async () => {
    const db = openNodeSqlite(":memory:");
    try {
      await applyMigrations(db);

      let writeCalls = 0;
      const trackedDb: typeof db = {
        first: (...args) => db.first(...args),
        all: (...args) => db.all(...args),
        async run(...args) {
          writeCalls += 1;

          return db.run(...args);
        },
        async batch(stmts) {
          writeCalls += 1;

          return db.batch(stmts);
        },
        close: () => db.close(),
      };

      const mainKey = await SigningKeyPair.generate("cache.local-1");
      const prKey = await SigningKeyPair.generate("cache.local-pr-1");
      const config = await loadConfig({
        PUBLIC_BASE_URL: "https://cache.local",
        OWNERS_JSON: JSON.stringify([
          { name: "so1ve", owner_type: "user", github_owner_id: 58_381_667 },
        ]),
        MAIN_SIGNING_KEY: mainKey.secretString(),
        PR_SIGNING_KEY: prKey.secretString(),
      });

      const zeroHash =
        "sha256:0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73";
      const caValue = `fixed:r:${zeroHash}`;
      const mainOutHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
      const mainOutPath = `/nix/store/${mainOutHash}-ca-main`;
      const mainDrv = `${"1".repeat(32)}-ca-main.drv`;
      const mainBuildOnlyHash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
      const mainBuildOnlyPath = `/nix/store/${mainBuildOnlyHash}-build-only`;
      const mainBuildOnlyDrv = `${"2".repeat(32)}-build-only.drv`;
      const doublyStaleHash = "cccccccccccccccccccccccccccccccc";
      const doublyStalePath = `/nix/store/${doublyStaleHash}-doubly-stale`;
      const doublyStaleDrv = `${"3".repeat(32)}-doubly-stale.drv`;
      const prOutHash = "dddddddddddddddddddddddddddddddd";
      const prOutPath = `/nix/store/${prOutHash}-pr-ca`;
      const prDrv = `${"4".repeat(32)}-pr-ca.drv`;
      const scopePr = prScope("so1ve", "demo", 5);

      const mainTraceSig = await mainKey.signFingerprint(
        buildTraceFingerprint(mainDrv, "out", mainOutPath),
      );
      const buildOnlySig = await mainKey.signFingerprint(
        buildTraceFingerprint(mainBuildOnlyDrv, "out", mainBuildOnlyPath),
      );
      const doublyStaleSig = await mainKey.signFingerprint(
        buildTraceFingerprint(doublyStaleDrv, "out", doublyStalePath),
      );
      const prTraceSig = await prKey.signFingerprint(
        buildTraceFingerprint(prDrv, "out", prOutPath),
      );

      const makePrCommit = (prNumber: number) => ({
        ownerId: "so1ve",
        scope: prScope("so1ve", "demo", prNumber),
        prInfo: { repo: "demo", number: prNumber },
        ghcrPackage: "demo-cache",
        manifestDigest: `sha256:${"d".repeat(64)}`,
        blobDigest: "4".repeat(64),
        fileSize: 512,
        storeHash: prOutHash,
        storePath: prOutPath,
        narHash: zeroHash,
        narSize: 1024,
        fileHash: zeroHash,
        deriver: prDrv,
        references: [],
        ca: caValue,
        signature: "cache.local-pr-1:nar-sig",
        now: 1000,
      });

      await commitEntries(
        trackedDb,
        [
          {
            ownerId: "so1ve",
            scope: MAIN_SCOPE,
            prInfo: null,
            ghcrPackage: "demo-cache",
            manifestDigest: `sha256:${"a".repeat(64)}`,
            blobDigest: "1".repeat(64),
            fileSize: 512,
            storeHash: mainOutHash,
            storePath: mainOutPath,
            narHash: zeroHash,
            narSize: 1024,
            fileHash: zeroHash,
            deriver: mainDrv,
            references: [],
            ca: caValue,
            signature: "cache.local-1:nar-sig",
            now: 1000,
          },
          makePrCommit(5),
        ],
        TOUCH_THROTTLE_SECONDS,
        [
          {
            ownerId: "so1ve",
            scope: MAIN_SCOPE,
            prInfo: null,
            drvPath: mainDrv,
            outputName: "out",
            outPath: mainOutPath,
            outStoreHash: mainOutHash,
            signature: mainTraceSig,
            now: 100,
          },
          {
            ownerId: "so1ve",
            scope: MAIN_SCOPE,
            prInfo: null,
            drvPath: mainBuildOnlyDrv,
            outputName: "out",
            outPath: mainBuildOnlyPath,
            outStoreHash: mainBuildOnlyHash,
            signature: buildOnlySig,
            now: 1000,
          },
          {
            ownerId: "so1ve",
            scope: MAIN_SCOPE,
            prInfo: null,
            drvPath: doublyStaleDrv,
            outputName: "out",
            outPath: doublyStalePath,
            outStoreHash: doublyStaleHash,
            signature: doublyStaleSig,
            now: 100,
          },
          {
            ownerId: "so1ve",
            scope: scopePr,
            prInfo: { repo: "demo", number: 5 },
            drvPath: prDrv,
            outputName: "out",
            outPath: prOutPath,
            outStoreHash: prOutHash,
            signature: prTraceSig,
            now: 1000,
          },
        ],
      );

      await expect(cacheStats(trackedDb)).resolves.toEqual({
        mainPaths: 1,
        prPaths: 1,
        mainBuildTraces: 3,
        prBuildTraces: 1,
        activePrs: 1,
      });

      await expect(
        existingBuildTraces(trackedDb, scopePr, [
          { drv_path: mainDrv, output_name: "out" },
          { drv_path: prDrv, output_name: "out" },
          { drv_path: `${"9".repeat(32)}-missing.drv`, output_name: "out" },
        ]),
      ).resolves.toEqual(new Set([`${mainDrv}^out`, `${prDrv}^out`]));

      const app = createApp(() => ({ db: trackedDb, config }));

      const narinfoRes = await app.fetch(
        new Request(`https://cache.local/${mainOutHash}.narinfo`),
      );

      expect(narinfoRes.status).toBe(200);
      await expect(narinfoRes.text()).resolves.toContain(`CA: ${caValue}`);

      const mainDoiRes = await app.fetch(
        new Request(`https://cache.local/build-trace-v2/${mainDrv}/out.doi`),
      );

      expect(mainDoiRes.status).toBe(200);
      expect(mainDoiRes.headers.get("content-type")).toContain(
        "application/json",
      );
      expect(mainDoiRes.headers.get("cache-control")).toBe(
        "public, max-age=3600",
      );
      await expect(mainDoiRes.json()).resolves.toEqual({
        outPath: `${mainOutHash}-ca-main`,
        signatures: [
          {
            keyName: "cache.local-1",
            sig: mainTraceSig.slice(mainTraceSig.indexOf(":") + 1),
          },
        ],
      });

      // PR overlay falls back to main while PR-only traces stay hidden from main
      const fallbackRes = await app.fetch(
        new Request(
          `https://cache.local/pr/so1ve/demo/5/build-trace-v2/${mainDrv}/out.doi`,
        ),
      );

      expect(fallbackRes.status).toBe(200);

      const prOnlyOnMainRes = await app.fetch(
        new Request(`https://cache.local/build-trace-v2/${prDrv}/out.doi`),
      );

      expect(prOnlyOnMainRes.status).toBe(404);
      expect(prOnlyOnMainRes.headers.get("cache-control")).toBe("no-store");

      const prDoiRes = await app.fetch(
        new Request(
          `https://cache.local/pr/so1ve/demo/5/build-trace-v2/${prDrv}/out.doi`,
        ),
      );

      expect(prDoiRes.status).toBe(200);
      expect(prDoiRes.headers.get("cache-control")).toBe("public, max-age=300");

      const invalidOutputRes = await app.fetch(
        new Request(`https://cache.local/build-trace-v2/${mainDrv}/out`),
      );

      expect(invalidOutputRes.status).toBe(404);

      const storedPrTrace = await getBuildTrace(
        trackedDb,
        scopePr,
        prDrv,
        "out",
      );

      expect(storedPrTrace).not.toBeNull();
      expect(storedPrTrace!.lastAccessedAt).toBeGreaterThan(1000);

      const touchedAt = storedPrTrace!.lastAccessedAt;

      await expect(
        touchBuildTraceAccessedThrottled(
          trackedDb,
          storedPrTrace!.id,
          touchedAt + 50,
          100,
        ),
      ).resolves.toBeTruthy();

      await expect(
        getBuildTrace(trackedDb, scopePr, prDrv, "out"),
      ).resolves.toMatchObject({ lastAccessedAt: touchedAt });

      await expect(
        touchBuildTraceAccessedThrottled(
          trackedDb,
          storedPrTrace!.id,
          touchedAt + 200,
          100,
        ),
      ).resolves.toBeTruthy();

      await expect(
        getBuildTrace(trackedDb, scopePr, prDrv, "out"),
      ).resolves.toMatchObject({ lastAccessedAt: touchedAt + 200 });

      await expect(
        deletePrScope(trackedDb, "so1ve", "demo", 5),
      ).resolves.toEqual({
        paths: [{ scope: scopePr, storeHash: prOutHash }],
        buildTraces: [{ scope: scopePr, drvPath: prDrv, outputName: "out" }],
      });
      await expect(
        touchBuildTraceAccessedThrottled(
          trackedDb,
          storedPrTrace!.id,
          touchedAt + 400,
          100,
        ),
      ).resolves.toBeFalsy();
      await expect(
        getBuildTrace(trackedDb, scopePr, prDrv, "out"),
      ).resolves.toBeNull();
      await expect(cacheStats(trackedDb)).resolves.toMatchObject({
        prPaths: 0,
        prBuildTraces: 0,
      });

      // Expired PR scope eviction handles build_traces and preserves zero-write fast path
      const scopePr2 = prScope("so1ve", "demo", 6);
      await commitEntries(
        trackedDb,
        [makePrCommit(6)],
        TOUCH_THROTTLE_SECONDS,
        [
          {
            ownerId: "so1ve",
            scope: scopePr2,
            prInfo: { repo: "demo", number: 6 },
            drvPath: prDrv,
            outputName: "out",
            outPath: prOutPath,
            outStoreHash: prOutHash,
            signature: prTraceSig,
            now: 1000,
          },
        ],
      );

      const writesBeforePrEvict = writeCalls;
      const evictedPrPaths: StorePathKey[] = [];
      const evictedPrTraces: ScopedBuildTraceKey[] = [];

      await expect(
        evictExpiredPrScopes(
          trackedDb,
          500,
          false,
          evictedPrPaths,
          evictedPrTraces,
        ),
      ).resolves.toEqual({ pathsRemoved: 0, buildTracesRemoved: 0 });
      expect(writeCalls).toBe(writesBeforePrEvict);
      expect(evictedPrPaths).toEqual([]);
      expect(evictedPrTraces).toEqual([]);

      await expect(
        evictExpiredPrScopes(
          trackedDb,
          1001,
          true,
          evictedPrPaths,
          evictedPrTraces,
        ),
      ).resolves.toEqual({ pathsRemoved: 1, buildTracesRemoved: 1 });
      expect(writeCalls).toBe(writesBeforePrEvict);
      expect(evictedPrPaths).toEqual([]);
      expect(evictedPrTraces).toEqual([]);

      await expect(
        evictExpiredPrScopes(
          trackedDb,
          1001,
          false,
          evictedPrPaths,
          evictedPrTraces,
        ),
      ).resolves.toEqual({ pathsRemoved: 1, buildTracesRemoved: 1 });
      expect(writeCalls).toBe(writesBeforePrEvict + 1);
      expect(evictedPrPaths).toEqual([
        { scope: scopePr2, storeHash: prOutHash },
      ]);
      expect(evictedPrTraces).toEqual([
        { scope: scopePr2, drvPath: prDrv, outputName: "out" },
      ]);

      // evictStaleMainBuildTraces keeps main-store-backed and recently-accessed traces, evicting only doubly-stale rows
      const writesBeforeMainEvict = writeCalls;
      const evictedMainTraces: ScopedBuildTraceKey[] = [];

      await expect(
        evictStaleMainBuildTraces(trackedDb, 500, true, [], evictedMainTraces),
      ).resolves.toBe(1);
      expect(writeCalls).toBe(writesBeforeMainEvict);
      expect(evictedMainTraces).toEqual([]);

      await expect(
        evictStaleMainBuildTraces(trackedDb, 500, false, [], evictedMainTraces),
      ).resolves.toBe(1);
      expect(evictedMainTraces).toEqual([
        { scope: MAIN_SCOPE, drvPath: doublyStaleDrv, outputName: "out" },
      ]);
      await expect(
        getBuildTrace(trackedDb, MAIN_SCOPE, mainDrv, "out"),
      ).resolves.not.toBeNull();
      await expect(
        getBuildTrace(trackedDb, MAIN_SCOPE, mainBuildOnlyDrv, "out"),
      ).resolves.not.toBeNull();
      await expect(
        getBuildTrace(trackedDb, MAIN_SCOPE, doublyStaleDrv, "out"),
      ).resolves.toBeNull();

      const writesAfterMainEvict = writeCalls;

      await expect(
        evictStaleMainBuildTraces(trackedDb, 500, false),
      ).resolves.toBe(0);
      expect(writeCalls).toBe(writesAfterMainEvict);

      const newTraceDrv = `${"5".repeat(32)}-fresh-trace.drv`;
      const overwriteRes = await commitEntries(
        trackedDb,
        [],
        TOUCH_THROTTLE_SECONDS,
        [
          {
            ownerId: "so1ve",
            scope: MAIN_SCOPE,
            prInfo: null,
            drvPath: mainDrv,
            outputName: "out",
            outPath: mainOutPath,
            outStoreHash: mainOutHash,
            signature: `${mainTraceSig}-v2`,
            now: 1000,
          },
          {
            ownerId: "so1ve",
            scope: MAIN_SCOPE,
            prInfo: null,
            drvPath: newTraceDrv,
            outputName: "out",
            outPath: mainBuildOnlyPath,
            outStoreHash: mainBuildOnlyHash,
            signature: buildOnlySig,
            now: 1000,
          },
        ],
      );

      expect(overwriteRes).toEqual({
        committed: 0,
        overwritten: [],
        overwrittenBuildTraces: [
          { scope: MAIN_SCOPE, drvPath: mainDrv, outputName: "out" },
        ],
      });

      await expect(
        deleteStorePaths(trackedDb, {
          ownerId: "so1ve",
          scope: MAIN_SCOPE,
          storeHash: null,
          query: "build-only",
        }),
      ).resolves.toEqual({
        paths: [],
        buildTraces: [
          { scope: MAIN_SCOPE, drvPath: mainBuildOnlyDrv, outputName: "out" },
          { scope: MAIN_SCOPE, drvPath: newTraceDrv, outputName: "out" },
        ],
      });
      await expect(
        getBuildTrace(trackedDb, MAIN_SCOPE, mainBuildOnlyDrv, "out"),
      ).resolves.toBeNull();

      await expect(
        deleteStorePaths(trackedDb, {
          ownerId: "so1ve",
          scope: MAIN_SCOPE,
          storeHash: mainOutHash,
          query: null,
        }),
      ).resolves.toEqual({
        paths: [{ scope: MAIN_SCOPE, storeHash: mainOutHash }],
        buildTraces: [
          { scope: MAIN_SCOPE, drvPath: mainDrv, outputName: "out" },
        ],
      });
      await expect(
        getBuildTrace(trackedDb, MAIN_SCOPE, mainDrv, "out"),
      ).resolves.toBeNull();
    } finally {
      db.close();
    }
  });

  it("bounds stdout in runBoundedCommand and chunks overflow build traces in runPush", async () => {
    await expect(
      runBoundedCommand(
        process.execPath,
        ["-e", "process.stdout.write('hello')"],
        "test-nix",
        1024,
      ),
    ).resolves.toBe("hello");
    await expect(
      runBoundedCommand(
        process.execPath,
        ["-e", "process.stdout.write('x'.repeat(4096))"],
        "test-nix",
        1024,
      ),
    ).rejects.toThrow("test-nix stdout exceeded 1024 bytes");

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "firn-push-test-"));
    const binDir = path.join(tmpDir, "bin");
    fs.mkdirSync(binDir);

    const outHash = "a".repeat(32);
    const outPath = `/nix/store/${outHash}-ca-out`;
    const drvPath = `/nix/store/${"0".repeat(32)}-ca-root.drv`;
    const traces = Array.from({ length: 205 }, (_, i) => ({
      key: {
        drvPath: `${String(i).padStart(32, "0")}-trace-${i}.drv`,
        outputName: "out",
      },
      value: { outPath, signatures: [] },
    }));
    const pathInfoFile = path.join(tmpDir, "path-info.json");
    fs.writeFileSync(
      pathInfoFile,
      JSON.stringify([
        {
          path: outPath,
          narSize: 4,
          deriver: null,
          ca: null,
          references: [],
          signatures: [],
        },
      ]),
    );
    fs.writeFileSync(path.join(tmpDir, "traces.json"), JSON.stringify(traces));
    const fakeNixPath = path.join(binDir, "nix");
    fs.writeFileSync(
      fakeNixPath,
      [
        "#!/bin/sh",
        'dir="$(dirname "$0")"',
        'if [ "$1" = "path-info" ]; then',
        '  cat "$dir/../path-info.json"',
        "else",
        '  cat "$dir/../traces.json"',
        "fi",
        "",
      ].join("\n"),
      { mode: 0o755 },
    );
    const fakeNixStorePath = path.join(binDir, "nix-store");
    fs.writeFileSync(fakeNixStorePath, "#!/bin/sh\nprintf 'data'\n", {
      mode: 0o755,
    });

    const originalPath = process.env.PATH;
    const originalFetch = globalThis.fetch;
    const realRealpathSync = fs.realpathSync;
    const realLstatSync = fs.lstatSync;
    const dummyStats = realLstatSync(pathInfoFile);
    const realpathSpy = vi
      .spyOn(fs, "realpathSync")
      .mockImplementation((target, options) =>
        target === "/nix/store"
          ? "/nix/store"
          : realRealpathSync(target, options),
      );
    const lstatSpy = vi
      .spyOn(fs, "lstatSync")
      .mockImplementation((target: fs.PathLike, options?: fs.StatOptions) =>
        target === drvPath ? dummyStats : realLstatSync(target, options),
      );

    const commitBodies: CommitRequest[] = [];
    let uploadSeq = 0;

    try {
      process.env.PATH = `${binDir}${path.delimiter}${originalPath ?? ""}`;
      vi.stubGlobal(
        "fetch",
        async (input: RequestInfo | URL, init?: RequestInit) => {
          const req = new Request(input, init);
          const url = new URL(req.url);
          if (
            req.method === "POST" &&
            url.pathname === "/api/v1/uploads/plan"
          ) {
            return Response.json({
              owner: "so1ve",
              scope: MAIN_SCOPE,
              registry: "https://ghcr.mock",
              ghcr_repository: "so1ve/demo",
              ghcr_token: "push-tok",
              missing: [outHash],
              missing_build_traces: traces.map((trace) => ({
                drv_path: trace.key.drvPath,
                output_name: trace.key.outputName,
              })),
            });
          }
          if (
            req.method === "POST" &&
            url.pathname === "/api/v1/uploads/commit"
          ) {
            const body = await req.json<CommitRequest>();
            commitBodies.push(body);

            return Response.json({
              owner: "so1ve",
              scope: MAIN_SCOPE,
              committed: body.entries.length,
              committed_build_traces: body.build_traces?.length ?? 0,
            });
          }
          if (url.origin === "https://ghcr.mock") {
            if (req.method === "HEAD") {
              return new Response(null, { status: 404 });
            }
            if (req.method === "POST" && url.pathname.endsWith("/uploads/")) {
              uploadSeq += 1;

              return new Response(null, {
                status: 202,
                headers: {
                  Location: `/v2/so1ve/demo/blobs/uploads/u-${uploadSeq}`,
                },
              });
            }
            if (req.method === "PUT" && url.pathname.includes("/uploads/")) {
              return new Response(null, { status: 201 });
            }
            if (req.method === "PUT" && url.pathname.includes("/manifests/")) {
              return new Response(null, {
                status: 201,
                headers: {
                  "docker-content-digest": `sha256:${"1".repeat(64)}`,
                },
              });
            }
          }

          throw new Error(`unexpected ${req.method} ${req.url}`);
        },
      );

      await runPush({
        server: "https://cache.local",
        owner: "so1ve",
        token: "tok",
        skipSignedBy: [],
        jobs: 1,
        zstdLevel: 1,
        paths: [drvPath],
        log: createLogger({ level: "silent" }),
      });

      expect(commitBodies).toHaveLength(2);
      expect(commitBodies[0].entries).toHaveLength(1);
      expect(commitBodies[0].build_traces).toHaveLength(200);
      expect(commitBodies[1].entries).toHaveLength(0);
      expect(commitBodies[1].build_traces).toHaveLength(5);
    } finally {
      realpathSpy.mockRestore();
      lstatSpy.mockRestore();
      if (originalPath === undefined) {
        delete process.env.PATH;
      } else {
        process.env.PATH = originalPath;
      }
      globalThis.fetch = originalFetch;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("parses .drv^output queries and store paths in resolvePushInput", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "firn-push-input-"));
    const drvBasename = `${"a".repeat(32)}-demo.drv`;
    const drvPath = `/nix/store/${drvBasename}`;
    const storePath = `/nix/store/${"b".repeat(32)}-demo`;
    const realpathSpy = vi
      .spyOn(fs, "realpathSync")
      .mockImplementation((target) => {
        const str = String(target);
        if (str === "/nix/store") {
          return "/nix/store";
        }

        return str;
      });
    const lstatSpy = vi.spyOn(fs, "lstatSync").mockImplementation((target) => {
      const str = String(target);
      if (str === drvPath || str === storePath) {
        return { isSymbolicLink: () => false } as fs.Stats;
      }

      throw new Error(`ENOENT: ${str}`);
    });
    try {
      expect(resolvePushInput(`${drvPath}^out`)).toEqual({
        kind: "drv-query",
        drvBasename,
        query: `${drvPath}^out`,
      });
      expect(resolvePushInput(`${drvPath}^out,dev`)).toEqual({
        kind: "drv-query",
        drvBasename,
        query: `${drvPath}^out,dev`,
      });
      expect(resolvePushInput(`${drvPath}^*`)).toEqual({
        kind: "drv-query",
        drvBasename,
        query: `${drvPath}^*`,
      });
      expect(resolvePushInput(drvPath)).toEqual({
        kind: "drv-query",
        drvBasename,
        query: `${drvPath}^*`,
      });
      expect(resolvePushInput(storePath)).toEqual({
        kind: "store-path",
        path: storePath,
      });
      expect(() => resolvePushInput(`${drvPath}^`)).toThrow();
      expect(() => resolvePushInput(`${drvPath}^bad/out`)).toThrow();
      expect(() => resolvePushInput(`${storePath}^out`)).toThrow();
    } finally {
      realpathSpy.mockRestore();
      lstatSpy.mockRestore();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
