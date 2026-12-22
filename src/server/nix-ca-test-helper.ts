import { execFile, execFileSync } from "node:child_process";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";

import { serve } from "@hono/node-server";

import { SigningKeyPair, unixNow } from "../shared/nix-format.ts";
import { createApp } from "./app.ts";
import type { LoadedConfig } from "./config.ts";
import { loadConfig } from "./config.ts";
import { applyMigrations, openNodeSqlite } from "./db/sqlite.ts";
import type { CloseableSqlDatabase } from "./db.ts";

export const execFileAsync = promisify(execFile);
export const maxExecBufferBytes = 8 * 1024 * 1024;

const emptyConfigDigest =
  "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";

export interface RecordedRequest {
  method: string;
  pathname: string;
}

export interface MockBackendStats {
  blobUploadCount: number;
  cdnGetCount: number;
  uploadedNarBlobs: string[];
  uploadedManifests: string[];
}

export interface MockBackend {
  url: string;
  stats: MockBackendStats;
  clearStorage: () => void;
  resetCounters: () => void;
  close: () => Promise<void>;
}

export interface LiveFirnOptions {
  manualToken?: string;
  mainNarinfoMaxAge?: string;
}

export interface LiveFirnHarness {
  firnUrl: string;
  backend: MockBackend;
  db: CloseableSqlDatabase;
  mainKey: SigningKeyPair;
  prKey: SigningKeyPair;
  firnRequests: RecordedRequest[];
  clearRequests: () => void;
  clearDb: () => Promise<unknown>;
  close: () => Promise<void>;
}

export function hasLiveNixCaSupport(): boolean {
  const required = process.env.FIRN_REQUIRE_NIX_CA === "1";
  try {
    const features = execFileSync(
      "nix",
      ["config", "show", "experimental-features"],
      { encoding: "utf8", timeout: 10_000 },
    ).trim();
    const enabled = new Set(features.split(/\s+/));
    if (!enabled.has("nix-command") || !enabled.has("ca-derivations")) {
      if (required) {
        throw new Error(
          `FIRN_REQUIRE_NIX_CA=1 requires nix-command and ca-derivations (features: ${features})`,
        );
      }

      return false;
    }
    execFileSync("nix", ["store", "build-trace", "--help"], {
      encoding: "utf8",
      timeout: 10_000,
    });

    return true;
  } catch (error) {
    if (required) {
      throw error;
    }

    return false;
  }
}

// Nix rejects symlinked parent directories for local?root stores (e.g. /tmp on macOS)
export const createTempWorkDir = (prefix: string): string =>
  fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));

export async function removeDirWritable(target: string): Promise<void> {
  if (!fs.existsSync(target)) {
    return;
  }
  await execFileAsync("chmod", ["-R", "u+w", target]).catch(() => {});
  fs.rmSync(target, { recursive: true, force: true });
}

export function writePureCaExpr(
  exprPath: string,
  nonce: string,
  body: string,
): void {
  const expr = `
let
  system = builtins.currentSystem;
  nonce = ${JSON.stringify(nonce)};
  mkCa = { name, script, mode ? "recursive", outputs ? [ "out" ], extra ? {} }:
    derivation ({
      inherit name system outputs;
      builder = "/bin/sh";
      args = [ "-c" script ];
      __contentAddressed = true;
      outputHashMode = mode;
      outputHashAlgo = "sha256";
      FIRN_NONCE = nonce;
    } // extra);
${body}
`;
  fs.writeFileSync(exprPath, expr);
}

const base64Url = (input: Buffer | string): string =>
  Buffer.from(input)
    .toString("base64")
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");

async function readRequestBody(req: http.IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }

  return Buffer.concat(chunks);
}

const closeHttpServer = (server: {
  close: (callback: (error?: Error) => void) => void;
  closeAllConnections?: () => void;
}): Promise<void> =>
  new Promise((resolve, reject) => {
    server.close((error) => (error ? reject(error) : resolve()));
    server.closeAllConnections?.();
  });

async function startMockBackend(
  getAudience: () => string,
): Promise<MockBackend & { rsaPrivateKeyPem: string }> {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  const rsaPrivateKeyPem = String(
    privateKey.export({ type: "pkcs8", format: "pem" }),
  );
  const publicJwk = {
    ...publicKey.export({ format: "jwk" }),
    kid: "firn-e2e-kid",
    alg: "RS256",
    use: "sig",
  };
  const blobs = new Map<string, Buffer>();
  const manifests = new Map<string, Buffer>();
  const uploads = new Map<string, Buffer[]>();
  const stats: MockBackendStats = {
    blobUploadCount: 0,
    cdnGetCount: 0,
    uploadedNarBlobs: [],
    uploadedManifests: [],
  };
  let uploadSeq = 0;
  let origin = "";

  function resetCounters(): void {
    stats.blobUploadCount = 0;
    stats.cdnGetCount = 0;
    stats.uploadedNarBlobs.length = 0;
    stats.uploadedManifests.length = 0;
  }

  function clearStorage(): void {
    blobs.clear();
    manifests.clear();
    uploads.clear();
    resetCounters();
  }

  function signOidcJwt(scope: "main" | "pr"): string {
    const header = base64Url(
      JSON.stringify({ alg: "RS256", typ: "JWT", kid: "firn-e2e-kid" }),
    );
    const now = unixNow();
    const payload = base64Url(
      JSON.stringify({
        iss: origin,
        aud: getAudience(),
        iat: now,
        exp: now + 300,
        repository_owner_id: "58381667",
        repository: "so1ve/firn",
        ref: scope === "main" ? "refs/heads/main" : "refs/pull/42/merge",
        event_name: scope === "main" ? "push" : "pull_request",
      }),
    );
    const signingInput = `${header}.${payload}`;
    const signature = sign("RSA-SHA256", Buffer.from(signingInput), privateKey);

    return `${signingInput}.${base64Url(signature)}`;
  }

  const server = http.createServer((req, res) => {
    void (async () => {
      const reqUrl = new URL(req.url ?? "/", origin);
      const { pathname } = reqUrl;
      const method = req.method ?? "GET";

      if (method === "GET" && pathname === "/.well-known/jwks") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ keys: [publicJwk] }));

        return;
      }

      if (
        method === "GET" &&
        (pathname === "/oidc/main" || pathname === "/oidc/pr")
      ) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            value: signOidcJwt(pathname === "/oidc/main" ? "main" : "pr"),
          }),
        );

        return;
      }

      if (
        method === "POST" &&
        pathname.startsWith("/app/installations/") &&
        pathname.endsWith("/access_tokens")
      ) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ token: "mock-install-token" }));

        return;
      }

      if (method === "GET" && pathname === "/token") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ token: "mock-oci-token" }));

        return;
      }

      if (method === "GET" && pathname.startsWith("/cdn/blobs/")) {
        const key = decodeURIComponent(pathname.slice("/cdn/blobs/".length));
        const blob = blobs.get(key);
        if (!blob) {
          res.writeHead(404);
          res.end("not found");

          return;
        }
        stats.cdnGetCount += 1;
        res.writeHead(200, {
          "Content-Type": "application/octet-stream",
          "Content-Length": String(blob.byteLength),
        });
        res.end(blob);

        return;
      }

      if (!pathname.startsWith("/v2/")) {
        res.writeHead(404);
        res.end(`unhandled ${method} ${pathname}`);

        return;
      }

      const rest = pathname.slice("/v2/".length);
      const uploadsMarker = "/blobs/uploads/";
      if (method === "POST" && rest.endsWith(uploadsMarker)) {
        const repo = rest.slice(0, -uploadsMarker.length);
        uploadSeq += 1;
        const id = String(uploadSeq);
        uploads.set(`${repo}\0${id}`, []);
        res.writeHead(202, {
          Location: `/v2/${repo}/blobs/uploads/${id}`,
        });
        res.end();

        return;
      }

      const uploadsIdx = rest.indexOf(uploadsMarker);
      if (uploadsIdx !== -1) {
        const repo = rest.slice(0, uploadsIdx);
        const id = rest.slice(uploadsIdx + uploadsMarker.length);
        const sessionKey = `${repo}\0${id}`;
        if (method === "PATCH") {
          const chunks = uploads.get(sessionKey);
          if (!chunks) {
            res.writeHead(404);
            res.end("upload session not found");

            return;
          }
          chunks.push(await readRequestBody(req));
          res.writeHead(202, { Location: pathname });
          res.end();

          return;
        }
        if (method === "PUT") {
          const chunks = uploads.get(sessionKey) ?? [];
          const tail = await readRequestBody(req);
          if (tail.byteLength > 0) {
            chunks.push(tail);
          }
          const payload = Buffer.concat(chunks);
          uploads.delete(sessionKey);
          const digest = reqUrl.searchParams.get("digest") ?? "";
          const actualDigest = `sha256:${createHash("sha256").update(payload).digest("hex")}`;
          if (digest !== actualDigest) {
            res.writeHead(400);
            res.end(`digest mismatch: expected ${digest}, got ${actualDigest}`);

            return;
          }
          blobs.set(`${repo}\0${digest}`, payload);
          stats.blobUploadCount += 1;
          if (digest !== emptyConfigDigest) {
            stats.uploadedNarBlobs.push(digest);
          }
          res.writeHead(201, { "Docker-Content-Digest": actualDigest });
          res.end();

          return;
        }
        if (method === "DELETE") {
          uploads.delete(sessionKey);
          res.writeHead(204);
          res.end();

          return;
        }
      }

      const blobsMarker = "/blobs/";
      const blobsIdx = rest.indexOf(blobsMarker);
      if (blobsIdx !== -1) {
        const repo = rest.slice(0, blobsIdx);
        const digest = rest.slice(blobsIdx + blobsMarker.length).toLowerCase();
        const blobKey = `${repo}\0${digest}`;
        const blob = blobs.get(blobKey);
        if (!blob) {
          res.writeHead(404);
          res.end("blob not found");

          return;
        }
        if (method === "HEAD") {
          res.writeHead(200, {
            "Content-Length": String(blob.byteLength),
            "Docker-Content-Digest": digest,
          });
          res.end();

          return;
        }
        if (method === "GET") {
          res.writeHead(307, {
            Location: `${origin}/cdn/blobs/${encodeURIComponent(blobKey)}`,
          });
          res.end();

          return;
        }
      }

      const manifestsMarker = "/manifests/";
      const manifestsIdx = rest.indexOf(manifestsMarker);
      if (manifestsIdx !== -1) {
        const repo = rest.slice(0, manifestsIdx);
        const ref = rest.slice(manifestsIdx + manifestsMarker.length);
        if (method === "PUT") {
          const payload = await readRequestBody(req);
          const digest = `sha256:${createHash("sha256").update(payload).digest("hex")}`;
          manifests.set(`${repo}\0${ref}`, payload);
          manifests.set(`${repo}\0${digest}`, payload);
          stats.uploadedManifests.push(digest);
          res.writeHead(201, { "Docker-Content-Digest": digest });
          res.end();

          return;
        }
        if (method === "GET") {
          const manifest = manifests.get(`${repo}\0${ref}`);
          if (!manifest) {
            res.writeHead(404);
            res.end("manifest not found");

            return;
          }
          res.writeHead(200, {
            "Content-Type": "application/vnd.oci.image.manifest.v1+json",
            "Content-Length": String(manifest.byteLength),
          });
          res.end(manifest);

          return;
        }
      }

      res.writeHead(404);
      res.end(`unhandled ${method} ${pathname}`);
    })().catch((error: unknown) => {
      res.writeHead(500);
      res.end(error instanceof Error ? error.message : String(error));
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.listen(0, "127.0.0.1", () => resolve());
    server.once("error", reject);
  });

  const addr = server.address();
  if (!addr || typeof addr === "string") {
    throw new Error("mock backend failed to bind TCP port");
  }
  origin = `http://127.0.0.1:${addr.port}`;

  return {
    url: origin,
    rsaPrivateKeyPem,
    stats,
    clearStorage,
    resetCounters,
    close: () => closeHttpServer(server),
  };
}

export async function createLiveFirnHarness(
  options: LiveFirnOptions = {},
): Promise<LiveFirnHarness> {
  const [mainKey, prKey] = await Promise.all([
    SigningKeyPair.generate("firn-test-main-1"),
    SigningKeyPair.generate("firn-test-pr-1"),
  ]);

  let firnUrl = "";
  const backend = await startMockBackend(() => firnUrl);
  let db: CloseableSqlDatabase | null = null;
  let server: ReturnType<typeof serve> | null = null;
  try {
    const liveDb = openNodeSqlite(":memory:");
    db = liveDb;
    await applyMigrations(liveDb);

    const firnRequests: RecordedRequest[] = [];
    const pendingWaitUntil = new Set<Promise<unknown>>();
    let config!: LoadedConfig;

    const app = createApp(() => ({
      db: liveDb,
      config,
      waitUntil(promise) {
        pendingWaitUntil.add(promise);
        function done() {
          pendingWaitUntil.delete(promise);
        }
        promise.then(done, done);
      },
    }));

    const liveServer = await new Promise<ReturnType<typeof serve>>(
      (resolve, reject) => {
        const instance = serve(
          {
            hostname: "127.0.0.1",
            port: 0,
            fetch(req, env) {
              firnRequests.push({
                method: req.method,
                pathname: new URL(req.url).pathname,
              });

              return app.fetch(req, env);
            },
          },
          () => resolve(instance),
        );
        instance.once("error", reject);
      },
    );
    server = liveServer;
    const addr = liveServer.address();
    if (!addr || typeof addr === "string") {
      throw new Error("Firn test server failed to bind TCP port");
    }
    firnUrl = `http://127.0.0.1:${addr.port}`;

    config = await loadConfig({
      PUBLIC_BASE_URL: firnUrl,
      GHCR_REGISTRY_URL: backend.url,
      GITHUB_OIDC_ISSUER: backend.url,
      MAIN_SIGNING_KEY: mainKey.secretString(),
      PR_SIGNING_KEY: prKey.secretString(),
      ...(options.mainNarinfoMaxAge !== undefined && {
        MAIN_NARINFO_MAX_AGE: options.mainNarinfoMaxAge,
      }),
      ...(options.manualToken !== undefined && {
        GITHUB_API_URL: backend.url,
        GITHUB_APP_ID: "12345",
        GITHUB_APP_PRIVATE_KEY: backend.rsaPrivateKeyPem,
        MANUAL_TOKENS_JSON: JSON.stringify({ so1ve: [options.manualToken] }),
      }),
      OWNERS_JSON: JSON.stringify([
        {
          name: "so1ve",
          owner_type: "user",
          github_owner_id: 58_381_667,
          ...(options.manualToken !== undefined && {
            github_installation_id: 98_765,
          }),
        },
      ]),
    });

    return {
      firnUrl,
      backend,
      db: liveDb,
      mainKey,
      prKey,
      firnRequests,
      clearRequests() {
        firnRequests.length = 0;
      },
      clearDb: () =>
        liveDb.batch([
          { sql: "DELETE FROM build_traces" },
          { sql: "DELETE FROM store_paths" },
          { sql: "DELETE FROM blobs" },
        ]),
      async close() {
        await closeHttpServer(liveServer);
        await Promise.allSettled(pendingWaitUntil);
        await backend.close();
        liveDb.close();
      },
    };
  } catch (error) {
    if (server) {
      await closeHttpServer(server);
    }
    await backend.close();
    db?.close();

    throw error;
  }
}
