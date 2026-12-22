import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { Transform } from "node:stream";
import { constants as zlibConstants, createZstdCompress } from "node:zlib";

import type { Logger } from "clerc";
import { ClercError, createLogger } from "clerc";

import {
  parseRetryAfterMs,
  readBody,
  sleep,
  stripTrailingSlash,
} from "../shared/format.ts";
import {
  buildTraceKeyString,
  drvPathBasename,
  encodeHex,
  formatSha256NixBase32,
  normalizeReferences,
  storeHashFromPath,
  storePathBasename,
  validateOutputName,
} from "../shared/nix-format.ts";
import { DEFAULT_UPLOAD_CHUNK_SIZE, OciClient } from "../shared/oci.ts";
import type {
  BuildTraceKey,
  CommitBuildTraceEntry,
  CommitEntry,
  CommitRequest,
  CommitResponse,
  PlanRequest,
  PlanResponse,
} from "../shared/protocol.ts";
import { formatBytes, formatDurationMs, formatStorePath } from "./format.ts";
import type { ParsedDerivationHeader } from "./nix/derivation.ts";
import {
  hasFloatingCaOutput,
  hasUnresolvedOutput,
  isFixedOutputDerivation,
  parseDerivationHeader,
} from "./nix/derivation.ts";

const COMMIT_BATCH_SIZE = 15;
const PLAN_BATCH_SIZE = 2000;
const TOKEN_REFRESH_MS = 180_000;
const pathInfoBatchSize = 500;
const buildTraceQueryBatchSize = 200;
const commitBuildTraceBatchSize = 200;
const maxHttpRetries = 5;
const baseRetryDelayMs = 200;
const maxRetryDelayMs = 15_000;
const maxRetryAfterMs = 120_000;
const maxStderrBytes = 8192;
const maxNixStdoutBytes = 64 * 1024 * 1024;
const killEscalationMs = 5000;
const retryableStatuses = new Set([408, 429, 500, 502, 503, 504]);
const storePrefix = "/nix/store/";

const isAbortError = (error: unknown): boolean =>
  error instanceof Error && error.name === "AbortError";

function appendBoundedStderr(current: string, chunk: Buffer): string {
  const next = current + chunk.toString("utf8");

  return next.length > maxStderrBytes ? next.slice(-maxStderrBytes) : next;
}

const parseRetryDelayMs = (response: Response, attempt: number): number =>
  parseRetryAfterMs(response.headers.get("retry-after"), maxRetryAfterMs) ??
  backoffDelayMs(attempt);

function backoffDelayMs(attempt: number): number {
  const exp = Math.min(baseRetryDelayMs * 2 ** attempt, maxRetryDelayMs);

  return Math.min(
    exp + Math.floor(Math.random() * Math.min(exp, 500)),
    maxRetryDelayMs,
  );
}

export async function fetchWithRetry(
  url: string,
  init: RequestInit | (() => Promise<RequestInit> | RequestInit),
): Promise<Response> {
  for (let attempt = 0; ; attempt += 1) {
    const requestInit = typeof init === "function" ? await init() : init;
    let response: Response;
    try {
      response = await fetch(url, requestInit);
    } catch (error) {
      if (
        requestInit.signal?.aborted ||
        isAbortError(error) ||
        attempt >= maxHttpRetries
      ) {
        throw error;
      }
      await sleep(backoffDelayMs(attempt), requestInit.signal);

      continue;
    }
    if (!retryableStatuses.has(response.status) || attempt >= maxHttpRetries) {
      return response;
    }
    await response.body?.cancel();
    await sleep(parseRetryDelayMs(response, attempt), requestInit.signal);
  }
}

export interface PushOptions {
  server: string;
  owner?: string;
  token?: string;
  excludeUnreferencedFods?: boolean;
  skipSignedBy: string[];
  jobs: number;
  zstdLevel: number;
  paths: string[];
  readStdin?: () => Promise<string>;
  log?: Logger;
}

export interface NixPathInfo {
  path: string;
  storeHash: string;
  narSize: number;
  deriver: string | null;
  ca: string | null;
  references: string[];
  signatures: string[];
}

export interface NixBuildTraceInfo {
  drvPath: string;
  drvBasename: string;
  outputName: string;
  outPath: string;
  outStoreHash: string;
  signatures: string[];
}

interface RawPathInfo {
  path?: string;
  narSize: number;
  deriver?: string | null;
  ca?: string | null;
  references?: string[];
  signatures?: string[];
}

interface RawBuildTraceSignature {
  keyName: string;
  sig: string;
}

interface RawBuildTraceEntry {
  opaquePath?: string;
  key?: {
    drvPath: string;
    outputName: string;
  };
  value?: {
    outPath: string;
    signatures?: (RawBuildTraceSignature | string)[];
  };
}

type AuthMode =
  | { kind: "manual"; getBearer: () => Promise<string> }
  | { kind: "oidc"; getBearer: () => Promise<string>; githubToken: string };

export class PushHttpError extends Error {
  public readonly status: number;
  public readonly body: string;
  public readonly code: string | null;

  constructor(url: string, status: number, body: string, code: string | null) {
    super(`request to ${url} failed (${status}): ${body}`);
    this.status = status;
    this.body = body;
    this.code = code;
  }
}

export function parseNixPathInfoJson(raw: string): NixPathInfo[] {
  const parsed = JSON.parse(raw) as
    Record<string, RawPathInfo | null> | RawPathInfo[];
  const entries: [string, RawPathInfo][] = Array.isArray(parsed)
    ? parsed.map((item) => {
        if (!item.path) {
          throw new Error("path-info array item missing `path` field");
        }

        return [item.path, item];
      })
    : Object.entries(parsed).filter(
        (pair): pair is [string, RawPathInfo] => pair[1] !== null,
      );

  return entries
    .map(([storePath, item]) => ({
      path: storePath,
      storeHash: storeHashFromPath(storePath),
      narSize: item.narSize,
      deriver: item.deriver ?? null,
      ca: item.ca ?? null,
      references: normalizeReferences(item.references ?? []),
      signatures: item.signatures ?? [],
    }))
    .sort((a, b) => a.path.localeCompare(b.path));
}

const ensureStorePathPrefix = (pathOrBasename: string): string =>
  pathOrBasename.startsWith(storePrefix)
    ? pathOrBasename
    : `${storePrefix}${pathOrBasename}`;

const hasSkippedSignature = (
  signatures: readonly string[],
  skipPrefixes: readonly string[],
): boolean =>
  skipPrefixes.length > 0 &&
  signatures.some((sig) =>
    skipPrefixes.some((prefix) => sig.startsWith(prefix)),
  );

const toPlanBuildTrace = (trace: NixBuildTraceInfo): BuildTraceKey => ({
  drv_path: trace.drvBasename,
  output_name: trace.outputName,
});

const toCommitBuildTrace = (
  trace: NixBuildTraceInfo,
): CommitBuildTraceEntry => ({
  drv_path: trace.drvBasename,
  output_name: trace.outputName,
  out_path: trace.outPath,
});

function parseBuildTraceEntries(raw: string): {
  traces: NixBuildTraceInfo[];
  opaquePaths: string[];
} {
  const parsed: unknown = JSON.parse(raw);
  if (!Array.isArray(parsed)) {
    throw new TypeError("build-trace info JSON must be an array");
  }

  const traces: NixBuildTraceInfo[] = [];
  const opaquePaths: string[] = [];
  for (const entry of parsed as RawBuildTraceEntry[]) {
    if (entry.opaquePath !== undefined && entry.key === undefined) {
      opaquePaths.push(ensureStorePathPrefix(entry.opaquePath));

      continue;
    }
    if (
      !entry.key?.drvPath ||
      !entry.key?.outputName ||
      !entry.value?.outPath
    ) {
      throw new Error("build-trace info item missing `key` or `value` fields");
    }

    const drvBasename = drvPathBasename(entry.key.drvPath);
    validateOutputName(entry.key.outputName);
    const outBasename = storePathBasename(
      ensureStorePathPrefix(entry.value.outPath),
    );
    const signatures = (entry.value.signatures ?? []).map((sig) =>
      typeof sig === "string" ? sig : `${sig.keyName}:${sig.sig}`,
    );

    traces.push({
      drvPath: `${storePrefix}${drvBasename}`,
      drvBasename,
      outputName: entry.key.outputName,
      outPath: `${storePrefix}${outBasename}`,
      outStoreHash: outBasename.slice(0, 32),
      signatures,
    });
  }

  return { traces, opaquePaths };
}

export const parseNixBuildTraceInfoJson = (raw: string): NixBuildTraceInfo[] =>
  parseBuildTraceEntries(raw).traces;

function isDirectStorePath(filePath: string): boolean {
  if (!filePath.startsWith(storePrefix)) {
    return false;
  }
  const rest = filePath.slice(storePrefix.length);

  return rest.length > 0 && !rest.includes("/");
}

function canonicalizeParent(filePath: string): string {
  const abs = path.resolve(filePath);
  const base = path.basename(abs);
  if (!base || base === "." || base === "..") {
    return fs.realpathSync(abs);
  }

  return path.join(fs.realpathSync(path.dirname(abs)), base);
}

export function resolveInputPath(input: string): string {
  let current = canonicalizeParent(input);
  for (let hops = 0; hops < 40; hops += 1) {
    if (isDirectStorePath(current)) {
      fs.lstatSync(current);

      return current;
    }
    if (!fs.lstatSync(current).isSymbolicLink()) {
      return fs.realpathSync(current);
    }
    current = canonicalizeParent(
      path.resolve(path.dirname(current), fs.readlinkSync(current)),
    );
  }

  return fs.realpathSync(current);
}

export type ResolvedPushInput =
  | { kind: "store-path"; path: string }
  | { kind: "drv-query"; drvBasename: string; query: string };

export function resolvePushInput(item: string): ResolvedPushInput {
  const caretIdx = item.lastIndexOf("^");
  if (caretIdx !== -1 && !fs.existsSync(item)) {
    const drvPart = item.slice(0, caretIdx);
    const outputsPart = item.slice(caretIdx + 1);
    if (outputsPart !== "*") {
      for (const name of outputsPart.split(",")) {
        validateOutputName(name);
      }
    }
    const resolvedDrv = resolveInputPath(drvPart);

    return {
      kind: "drv-query",
      drvBasename: drvPathBasename(resolvedDrv),
      query: `${resolvedDrv}^${outputsPart}`,
    };
  }

  const resolved = resolveInputPath(item);
  if (resolved.endsWith(".drv")) {
    return {
      kind: "drv-query",
      drvBasename: drvPathBasename(resolved),
      query: `${resolved}^*`,
    };
  }

  return { kind: "store-path", path: resolved };
}

async function collectInputs(options: PushOptions): Promise<{
  storePaths: string[];
  drvQueries: string[];
  explicitDrvBasenames: Set<string>;
}> {
  const raw = [...options.paths];
  if (options.readStdin) {
    const input = await options.readStdin();
    for (const line of input.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (trimmed) {
        raw.push(trimmed);
      }
    }
  }

  const storePaths = new Set<string>();
  const drvQueries = new Set<string>();
  const explicitDrvBasenames = new Set<string>();
  for (const item of raw) {
    const resolved = resolvePushInput(item);
    if (resolved.kind === "drv-query") {
      explicitDrvBasenames.add(resolved.drvBasename);
      drvQueries.add(resolved.query);
    } else {
      storePaths.add(resolved.path);
    }
  }

  return {
    storePaths: [...storePaths].sort(),
    drvQueries: [...drvQueries].sort(),
    explicitDrvBasenames,
  };
}

function createCachedToken(
  fetchToken: () => Promise<string>,
  initial?: string,
): () => Promise<string> {
  let cached = initial ?? "";
  let issuedAt = initial ? Date.now() : 0;
  let pending: Promise<string> | null = null;

  return () => {
    if (cached && Date.now() - issuedAt < TOKEN_REFRESH_MS) {
      return Promise.resolve(cached);
    }
    pending ??= fetchToken()
      .then((token) => {
        cached = token;
        issuedAt = Date.now();

        return token;
      })
      .finally(() => {
        pending = null;
      });

    return pending;
  };
}

function resolveAuth(serverUrl: string, options: PushOptions): AuthMode {
  if (options.token) {
    const bearer = options.token;

    return { kind: "manual", getBearer: async () => bearer };
  }

  const requestUrl = process.env.ACTIONS_ID_TOKEN_REQUEST_URL;
  const requestToken = process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (!requestUrl || !requestToken) {
    throw new ClercError("No authentication credentials found", {
      code: "ERR_MISSING_AUTH",
      hints: [
        "Pass --token / FIRN_TOKEN for manual pushes",
        "Or run in GitHub Actions with `permissions: { id-token: write, packages: write }`",
      ],
    });
  }
  const githubToken = process.env.GITHUB_TOKEN;
  if (!githubToken) {
    throw new ClercError(
      "GITHUB_TOKEN is required for GitHub Actions OIDC push",
      {
        code: "ERR_MISSING_AUTH",
        hints: [
          "Expose GITHUB_TOKEN with `packages: write` permission in the workflow step",
        ],
      },
    );
  }

  return {
    kind: "oidc",
    getBearer: createCachedToken(async () => {
      const sep = requestUrl.includes("?") ? "&" : "?";
      const res = await fetchWithRetry(
        `${requestUrl}${sep}audience=${encodeURIComponent(serverUrl)}`,
        { headers: { Authorization: `Bearer ${requestToken}` } },
      );
      if (!res.ok) {
        throw new Error(
          `GitHub Actions OIDC token request failed (${res.status}): ${await readBody(res)}`,
        );
      }

      return (await res.json<{ value: string }>()).value;
    }),
    githubToken,
  };
}

async function postJson<TResp>(
  url: string,
  getBearer: () => Promise<string>,
  body: unknown,
): Promise<TResp> {
  const payload = JSON.stringify(body);
  const response = await fetchWithRetry(url, async () => ({
    method: "POST",
    headers: {
      "Authorization": `Bearer ${await getBearer()}`,
      "Content-Type": "application/json",
    },
    body: payload,
  }));
  if (!response.ok) {
    throw new PushHttpError(
      url,
      response.status,
      await readBody(response),
      response.headers.get("x-firn-error"),
    );
  }

  return await response.json();
}

export function groupByDependencyOrder(
  items: readonly NixPathInfo[],
  batchSize: number = COMMIT_BATCH_SIZE,
): NixPathInfo[][] {
  if (items.length === 0) {
    return [];
  }

  const ordered = [...items].sort((a, b) => a.path.localeCompare(b.path));
  const byHash = new Map<string, number>();
  for (const [idx, item] of ordered.entries()) {
    byHash.set(item.storeHash, idx);
  }

  // Edges point dependent -> dependency so Tarjan emits dependencies first.
  const deps: number[][] = ordered.map((item, idx) => {
    const edges: number[] = [];
    for (const ref of item.references) {
      const depIdx = byHash.get(ref.slice(0, 32));
      if (depIdx !== undefined && depIdx !== idx) {
        edges.push(depIdx);
      }
    }
    edges.sort((a, b) => a - b);

    return edges;
  });

  const n = ordered.length;
  const index = new Int32Array(n).fill(-1);
  const lowlink = new Int32Array(n);
  const onStack = new Uint8Array(n);
  const tarjanStack: number[] = [];
  const sccs: NixPathInfo[][] = [];
  let nextIndex = 0;

  for (let start = 0; start < n; start += 1) {
    if (index[start] !== -1) {
      continue;
    }

    const frames: [number, number][] = [[start, 0]];
    index[start] = nextIndex;
    lowlink[start] = nextIndex;
    nextIndex += 1;
    tarjanStack.push(start);
    onStack[start] = 1;

    while (frames.length > 0) {
      const frame = frames.at(-1)!;
      const v = frame[0];
      const edges = deps[v];

      if (frame[1] < edges.length) {
        const w = edges[frame[1]];
        frame[1] += 1;

        if (index[w] === -1) {
          index[w] = nextIndex;
          lowlink[w] = nextIndex;
          nextIndex += 1;
          tarjanStack.push(w);
          onStack[w] = 1;
          frames.push([w, 0]);
        } else if (onStack[w] === 1 && index[w] < lowlink[v]) {
          lowlink[v] = index[w];
        }
      } else {
        frames.pop();
        if (frames.length > 0) {
          const parent = frames.at(-1)![0];
          if (lowlink[v] < lowlink[parent]) {
            lowlink[parent] = lowlink[v];
          }
        }

        if (lowlink[v] === index[v]) {
          const component: NixPathInfo[] = [];
          while (true) {
            const w = tarjanStack.pop()!;
            onStack[w] = 0;
            component.push(ordered[w]);
            if (w === v) {
              break;
            }
          }
          component.sort((a, b) => a.path.localeCompare(b.path));
          sccs.push(component);
        }
      }
    }
  }

  // Pack SCCs into commit batches without splitting any cyclic component.
  const batches: NixPathInfo[][] = [];
  let current: NixPathInfo[] = [];
  for (const scc of sccs) {
    if (current.length > 0 && current.length + scc.length > batchSize) {
      batches.push(current);
      current = [];
    }
    current.push(...scc);
    if (current.length >= batchSize) {
      batches.push(current);
      current = [];
    }
  }
  if (current.length > 0) {
    batches.push(current);
  }

  return batches;
}

async function uploadCompressedNar(
  oci: OciClient,
  repository: string,
  getPushToken: () => Promise<string>,
  info: NixPathInfo,
  zstdLevel: number,
  signal?: AbortSignal,
) {
  if (signal?.aborted) {
    throw signal.reason ?? new Error("upload aborted");
  }

  const child = spawn("nix-store", ["--dump", info.path], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  const compressor = createZstdCompress({
    params: { [zlibConstants.ZSTD_c_compressionLevel]: zstdLevel },
  });

  const narHasher = createHash("sha256");
  const fileHasher = createHash("sha256");
  let narSize = 0;
  let stderr = "";
  let childExited = false;
  let killTimer: ReturnType<typeof setTimeout> | undefined;

  const narMeter = new Transform({
    transform(chunk: Buffer, _encoding, callback) {
      narHasher.update(chunk);
      narSize += chunk.length;
      callback(null, chunk);
    },
  });

  child.stderr.on("data", (chunk: Buffer) => {
    stderr = appendBoundedStderr(stderr, chunk);
  });
  child.stdout.on("error", (err) => narMeter.destroy(err));
  narMeter.on("error", (err) => compressor.destroy(err));

  const childDone = new Promise<void>((resolve, reject) => {
    child.on("error", (err) => {
      childExited = true;
      clearTimeout(killTimer);
      narMeter.destroy(err);
      compressor.destroy(err);
      reject(err);
    });
    child.on("close", (code, exitSignal) => {
      childExited = true;
      clearTimeout(killTimer);
      if (code === 0) {
        resolve();
      } else {
        const detail =
          code === null ? `killed by ${exitSignal}` : `exited with ${code}`;
        reject(
          new Error(
            `nix-store --dump ${info.path} ${detail}: ${stderr.trim()}`,
          ),
        );
      }
    });
  });
  childDone.catch(() => {});

  function cleanup() {
    narMeter.destroy();
    compressor.destroy();
    child.stdout.destroy();
    if (!childExited) {
      child.kill();
      if (!killTimer) {
        killTimer = setTimeout(() => {
          if (!childExited) {
            child.kill("SIGKILL");
          }
        }, killEscalationMs);
        killTimer.unref();
      }
    }
  }
  const onAbort = () => cleanup();
  signal?.addEventListener("abort", onAbort, { once: true });

  child.stdout.pipe(narMeter).pipe(compressor);

  let fileSha256: Buffer | null = null;
  async function* compressedChunks(): AsyncGenerator<Uint8Array> {
    for await (const chunk of compressor as AsyncIterable<Buffer>) {
      if (signal?.aborted) {
        throw signal.reason ?? new Error("upload aborted");
      }
      fileHasher.update(chunk);
      yield chunk;
    }
    if (signal?.aborted) {
      throw signal.reason ?? new Error("upload aborted");
    }
    await childDone;
    if (narSize !== info.narSize) {
      throw new Error(
        `NAR size mismatch for ${info.path}: nix path-info reported ${info.narSize}, dump produced ${narSize}`,
      );
    }
    fileSha256 = fileHasher.digest();
  }

  try {
    const { manifestDigest, fileSize } = await oci.uploadNarStream(
      repository,
      getPushToken,
      compressedChunks(),
      () => encodeHex(fileSha256!),
      DEFAULT_UPLOAD_CHUNK_SIZE,
      signal,
    );

    return {
      narSha256: narHasher.digest(),
      narSize,
      fileSha256: fileSha256!,
      fileSize,
      manifestDigest,
    };
  } catch (error) {
    cleanup();
    await childDone.catch(() => {});

    throw error;
  } finally {
    signal?.removeEventListener("abort", onAbort);
  }
}

async function mapWithConcurrency<T, R>(
  items: readonly T[],
  concurrency: number,
  fn: (item: T, signal: AbortSignal) => Promise<R>,
): Promise<R[]> {
  const results: R[] = Array.from({ length: items.length });
  const controller = new AbortController();
  let nextIndex = 0;
  let hasError = false;
  let firstError: unknown;

  await Promise.all(
    Array.from(
      { length: Math.min(Math.max(1, concurrency), items.length) },
      async () => {
        while (!hasError && nextIndex < items.length) {
          const idx = nextIndex++;
          try {
            results[idx] = await fn(items[idx], controller.signal);
          } catch (error) {
            if (!hasError) {
              hasError = true;
              firstError = error;
              controller.abort(error);
            }
          }
        }
      },
    ),
  );
  if (hasError) {
    throw firstError;
  }

  return results;
}

export function filterReachableFromBuiltOutputs(
  closure: readonly NixPathInfo[],
  rootPaths: ReadonlySet<string>,
  readDeriver?: (deriver: string) => ParsedDerivationHeader | null,
): NixPathInfo[] {
  const byBasename = new Map(
    closure.map((item) => [item.path.slice(storePrefix.length), item]),
  );
  const keep = new Set<string>();
  const queue: NixPathInfo[] = [];

  for (const item of closure) {
    if (!rootPaths.has(item.path) || item.deriver === null) {
      continue;
    }
    if (item.ca?.startsWith("fixed:")) {
      const drv = readDeriver?.(item.deriver) ?? null;
      if (drv === null || isFixedOutputDerivation(drv)) {
        continue;
      }
    }
    keep.add(item.path);
    queue.push(item);
  }
  for (const current of queue) {
    for (const ref of current.references) {
      const dep = byBasename.get(ref);
      if (dep && !keep.has(dep.path)) {
        keep.add(dep.path);
        queue.push(dep);
      }
    }
  }

  return closure.filter((item) => keep.has(item.path));
}

function createMemoizedDeriverReader(): (
  deriver: string,
) => ParsedDerivationHeader | null {
  const cache = new Map<string, ParsedDerivationHeader | null>();

  return (deriver: string): ParsedDerivationHeader | null => {
    let basename: string;
    try {
      basename = drvPathBasename(deriver);
    } catch {
      return null;
    }
    if (cache.has(basename)) {
      return cache.get(basename)!;
    }

    const fullPath = `${storePrefix}${basename}`;
    let parsed: ParsedDerivationHeader | null = null;
    if (fs.existsSync(fullPath)) {
      try {
        parsed = parseDerivationHeader(fs.readFileSync(fullPath, "utf8"));
      } catch {
        parsed = null;
      }
    }
    cache.set(basename, parsed);

    return parsed;
  };
}

export async function runBoundedCommand(
  command: string,
  args: readonly string[],
  label: string,
  maxStdoutBytes: number = maxNixStdoutBytes,
): Promise<string> {
  const child = spawn(command, [...args], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stderr = "";
  child.stderr.on("data", (chunk: Buffer) => {
    stderr = appendBoundedStderr(stderr, chunk);
  });

  let overflowError: Error | null = null;
  const chunks: Buffer[] = [];
  let stdoutBytes = 0;
  const childDone = new Promise<void>((resolve, reject) => {
    child.on("error", reject);
    child.on("close", (code, exitSignal) => {
      if (overflowError) {
        reject(overflowError);

        return;
      }
      if (code === 0) {
        resolve();
      } else {
        const detail =
          code === null ? `killed by ${exitSignal}` : `exited with ${code}`;
        reject(new Error(`${label} ${detail}: ${stderr.trim()}`));
      }
    });
  });
  childDone.catch(() => {});

  for await (const chunk of child.stdout as AsyncIterable<Buffer>) {
    stdoutBytes += chunk.byteLength;
    if (stdoutBytes > maxStdoutBytes) {
      overflowError = new Error(
        `${label} stdout exceeded ${maxStdoutBytes} bytes`,
      );
      child.kill("SIGKILL");
      child.stdout.destroy();

      break;
    }
    chunks.push(chunk);
  }
  await childDone;

  return Buffer.concat(chunks, stdoutBytes).toString("utf8");
}

const runNixCommand = (args: readonly string[], label: string) =>
  runBoundedCommand("nix", args, label);

async function queryNixPathInfo(
  paths: readonly string[],
  recursive = true,
): Promise<NixPathInfo[]> {
  if (paths.length === 0) {
    return [];
  }

  // Batch path-info calls to stay under OS ARG_MAX limits on large closures
  const byPath = new Map<string, NixPathInfo>();
  for (let i = 0; i < paths.length; i += pathInfoBatchSize) {
    const stdout = await runNixCommand(
      [
        "path-info",
        "--json",
        ...(recursive ? ["--recursive"] : []),
        ...paths.slice(i, i + pathInfoBatchSize),
      ],
      "nix path-info",
    );
    for (const info of parseNixPathInfoJson(stdout)) {
      byPath.set(info.path, info);
    }
  }

  return [...byPath.values()].sort((a, b) => a.path.localeCompare(b.path));
}

async function queryBuildTracesBatch(
  queries: readonly string[],
  ignoreErrors: boolean,
): Promise<{ traces: NixBuildTraceInfo[]; opaquePaths: string[] }> {
  if (queries.length === 0) {
    return { traces: [], opaquePaths: [] };
  }

  const traces: NixBuildTraceInfo[] = [];
  const opaquePaths: string[] = [];
  async function appendBatch(batch: readonly string[]) {
    const stdout = await runNixCommand(
      [
        "store",
        "build-trace",
        "info",
        "--extra-experimental-features",
        "nix-command ca-derivations",
        "--offline",
        "--json",
        ...batch,
      ],
      "nix store build-trace info",
    );
    const res = parseBuildTraceEntries(stdout);
    traces.push(...res.traces);
    opaquePaths.push(...res.opaquePaths);
  }

  for (let i = 0; i < queries.length; i += buildTraceQueryBatchSize) {
    const chunk = queries.slice(i, i + buildTraceQueryBatchSize);
    try {
      await appendBatch(chunk);
    } catch (error) {
      if (!ignoreErrors) {
        throw error;
      }
      if (chunk.length === 1) {
        continue;
      }
      for (const single of chunk) {
        try {
          await appendBatch([single]);
        } catch {
          // Best-effort discovery skips individual failing derivations
        }
      }
    }
  }

  return { traces, opaquePaths };
}

const isCaDerivationOutput = (
  info: NixPathInfo,
  drv: ParsedDerivationHeader | null,
): boolean =>
  drv !== null &&
  !isFixedOutputDerivation(drv) &&
  (hasFloatingCaOutput(drv) || info.ca !== null);

function addAutoDrvQuery(
  queries: Set<string>,
  deriver: string,
  explicitDrvBasenames: ReadonlySet<string>,
): void {
  const base = drvPathBasename(deriver);
  if (!explicitDrvBasenames.has(base)) {
    queries.add(`${storePrefix}${base}^*`);
  }
}

async function discoverCaArtifacts(
  closure: readonly NixPathInfo[],
  rawClosure: readonly NixPathInfo[],
  readDeriver: (deriver: string) => ParsedDerivationHeader | null,
  explicitDrvBasenames: ReadonlySet<string>,
): Promise<{
  effectiveClosure: NixPathInfo[];
  discoveredTraces: NixBuildTraceInfo[];
}> {
  const autoDrvQueries = new Set<string>();
  let frontier: { item: NixPathInfo; drv: ParsedDerivationHeader }[] = [];

  for (const item of closure) {
    if (item.deriver === null) {
      continue;
    }
    const drv = readDeriver(item.deriver);
    if (drv === null) {
      continue;
    }
    if (
      (hasUnresolvedOutput(drv) || !drv.hasInputDrvs) &&
      !isFixedOutputDerivation(drv)
    ) {
      frontier.push({ item, drv });
    }
    if (isCaDerivationOutput(item, drv)) {
      addAutoDrvQuery(autoDrvQueries, item.deriver, explicitDrvBasenames);
    }
  }

  if (autoDrvQueries.size === 0 && frontier.length === 0) {
    return {
      effectiveClosure: [...closure],
      discoveredTraces: [],
    };
  }

  const knownInfoByPath = new Map(rawClosure.map((item) => [item.path, item]));
  const candidateByPath = new Map(closure.map((item) => [item.path, item]));
  const visitedPaths = new Set<string>();
  const caDependentPaths = new Set<string>();
  const inspectedSrcs = new Set<string>();
  const reverseEdges = new Map<string, Set<string>>();

  function addReverseEdge(src: string, parentPath: string): void {
    let parents = reverseEdges.get(src);
    if (!parents) {
      parents = new Set();
      reverseEdges.set(src, parents);
    }
    parents.add(parentPath);
  }

  // Back-propagate from CA inputs so intermediate resolved CA/deferred-IA outputs required by Nix 2.35 substitution are uploaded too
  function markCaDependent(startPath: string): void {
    const stack = [startPath];
    while (stack.length > 0) {
      const currentPath = stack.pop()!;
      if (caDependentPaths.has(currentPath)) {
        continue;
      }
      caDependentPaths.add(currentPath);
      const currentInfo = knownInfoByPath.get(currentPath);
      if (currentInfo?.deriver) {
        const currentDrv = readDeriver(currentInfo.deriver);
        if (isCaDerivationOutput(currentInfo, currentDrv)) {
          addAutoDrvQuery(
            autoDrvQueries,
            currentInfo.deriver,
            explicitDrvBasenames,
          );
        }
      }
      const parents = reverseEdges.get(currentPath);
      if (parents) {
        for (const parentPath of parents) {
          stack.push(parentPath);
        }
      }
    }
  }

  while (frontier.length > 0) {
    const waveSrcs = new Set<string>();
    for (const { item, drv } of frontier) {
      if (visitedPaths.has(item.path)) {
        continue;
      }
      visitedPaths.add(item.path);

      if (isCaDerivationOutput(item, drv)) {
        caDependentPaths.add(item.path);
        addAutoDrvQuery(autoDrvQueries, item.deriver!, explicitDrvBasenames);
      }
      if (drv.hasInputDrvs) {
        continue;
      }
      for (const src of drv.inputSrcs) {
        if (src.endsWith(".drv")) {
          continue;
        }
        if (caDependentPaths.has(src)) {
          markCaDependent(item.path);

          continue;
        }
        addReverseEdge(src, item.path);
        waveSrcs.add(src);
      }
    }

    const unseenExisting = [...waveSrcs].filter((src) => {
      if (inspectedSrcs.has(src)) {
        return false;
      }
      inspectedSrcs.add(src);

      return !knownInfoByPath.has(src) && fs.existsSync(src);
    });
    if (unseenExisting.length > 0) {
      // Non-recursive lookup avoids pulling full closures of ordinary IA build tools
      for (const info of await queryNixPathInfo(unseenExisting, false)) {
        knownInfoByPath.set(info.path, info);
      }
    }

    const nextFrontier: { item: NixPathInfo; drv: ParsedDerivationHeader }[] =
      [];
    for (const src of waveSrcs) {
      const srcInfo = knownInfoByPath.get(src);
      if (!srcInfo?.deriver) {
        continue;
      }
      const srcDrv = readDeriver(srcInfo.deriver);
      if (srcDrv === null || isFixedOutputDerivation(srcDrv)) {
        continue;
      }

      if (isCaDerivationOutput(srcInfo, srcDrv)) {
        markCaDependent(srcInfo.path);
      }
      if (!srcDrv.hasInputDrvs && !visitedPaths.has(srcInfo.path)) {
        nextFrontier.push({ item: srcInfo, drv: srcDrv });
      }
    }
    frontier = nextFrontier;
  }

  const extraRoots = [...caDependentPaths].filter(
    (storePath) => !candidateByPath.has(storePath),
  );
  if (extraRoots.length > 0) {
    for (const dep of await queryNixPathInfo(extraRoots)) {
      candidateByPath.set(dep.path, dep);
      if (dep.deriver) {
        const depDrv = readDeriver(dep.deriver);
        if (isCaDerivationOutput(dep, depDrv)) {
          addAutoDrvQuery(autoDrvQueries, dep.deriver, explicitDrvBasenames);
        }
      }
    }
  }

  const { traces } = await queryBuildTracesBatch(
    [...autoDrvQueries].sort(),
    true,
  );

  return {
    effectiveClosure: [...candidateByPath.values()].sort((a, b) =>
      a.path.localeCompare(b.path),
    ),
    discoveredTraces: traces,
  };
}

export async function runPush(options: PushOptions): Promise<void> {
  const log = options.log ?? createLogger();
  const { theme } = log;
  const startedAt = Date.now();
  const inputs = await collectInputs(options);
  if (inputs.storePaths.length === 0 && inputs.drvQueries.length === 0) {
    log.info("No store paths provided; nothing to push.");

    return;
  }

  const explicitDrvResult = await queryBuildTracesBatch(
    inputs.drvQueries,
    false,
  );
  // Track resolved derivers from explicit queries so multi-output selections stay scoped
  for (const trace of explicitDrvResult.traces) {
    inputs.explicitDrvBasenames.add(trace.drvBasename);
  }
  const initialStorePaths = [
    ...new Set([
      ...inputs.storePaths,
      ...explicitDrvResult.traces.map((t) => t.outPath),
      ...explicitDrvResult.opaquePaths,
    ]),
  ].sort();

  if (initialStorePaths.length === 0) {
    log.info("No realised store paths found; nothing to push.");

    return;
  }

  const rawClosure = await queryNixPathInfo(initialStorePaths);
  const readDeriver = createMemoizedDeriverReader();
  const closure = options.excludeUnreferencedFods
    ? filterReachableFromBuiltOutputs(
        rawClosure,
        new Set(initialStorePaths),
        readDeriver,
      )
    : rawClosure;
  const skippedFods = rawClosure.length - closure.length;

  const { effectiveClosure, discoveredTraces } = await discoverCaArtifacts(
    closure,
    rawClosure,
    readDeriver,
    inputs.explicitDrvBasenames,
  );

  const traceByKey = new Map<string, NixBuildTraceInfo>();
  for (const trace of [...explicitDrvResult.traces, ...discoveredTraces]) {
    traceByKey.set(
      buildTraceKeyString(trace.drvBasename, trace.outputName),
      trace,
    );
  }
  const buildTraces = [...traceByKey.values()].filter(
    (trace) => !hasSkippedSignature(trace.signatures, options.skipSignedBy),
  );

  const candidates =
    options.skipSignedBy.length === 0
      ? effectiveClosure
      : effectiveClosure.filter(
          (item) => !hasSkippedSignature(item.signatures, options.skipSignedBy),
        );
  const skippedUpstream = effectiveClosure.length - candidates.length;
  const skipSummary = [
    skippedFods > 0 ? `fod-skipped=${skippedFods}` : "",
    skippedUpstream > 0 ? `upstream-skipped=${skippedUpstream}` : "",
  ].filter(Boolean);

  if (candidates.length === 0 && buildTraces.length === 0) {
    log.info(
      `Nothing to upload: 0 candidate paths ${theme.muted(`(${[...skipSummary, `closure=${rawClosure.length}`].join(", ")})`)}`,
    );

    return;
  }

  const serverUrl = stripTrailingSlash(options.server);
  const auth = resolveAuth(serverUrl, options);

  let plan!: PlanResponse;
  const missingHashes = new Set<string>();
  const missingTraceKeySet = new Set<string>();
  const totalPlanPages = Math.max(
    Math.ceil(candidates.length / PLAN_BATCH_SIZE),
    Math.ceil(buildTraces.length / PLAN_BATCH_SIZE),
    1,
  );
  for (let pageIdx = 0; pageIdx < totalPlanPages; pageIdx += 1) {
    const offset = pageIdx * PLAN_BATCH_SIZE;
    const storeSlice = candidates.slice(offset, offset + PLAN_BATCH_SIZE);
    const traceSlice = buildTraces.slice(offset, offset + PLAN_BATCH_SIZE);
    const pagePlan = await postJson<PlanResponse>(
      `${serverUrl}/api/v1/uploads/plan`,
      auth.getBearer,
      {
        owner: options.owner,
        store_paths: storeSlice.map((item) => item.path),
        build_traces: traceSlice.map(toPlanBuildTrace),
      } satisfies PlanRequest,
    );
    plan = pagePlan;
    for (const hash of pagePlan.missing) {
      missingHashes.add(hash);
    }
    if (pagePlan.missing_build_traces) {
      for (const key of pagePlan.missing_build_traces) {
        missingTraceKeySet.add(
          buildTraceKeyString(key.drv_path, key.output_name),
        );
      }
    }
  }
  plan = { ...plan, missing: [...missingHashes] };

  const missingTraces = buildTraces.filter((trace) =>
    missingTraceKeySet.has(
      buildTraceKeyString(trace.drvBasename, trace.outputName),
    ),
  );

  const alreadyCached = candidates.length - plan.missing.length;
  const planMeta = [
    ...skipSummary,
    `closure=${effectiveClosure.length}`,
    ...(buildTraces.length > 0 ? [`traces=${buildTraces.length}`] : []),
    `scope=${plan.scope}`,
    `repo=${plan.ghcr_repository}`,
  ];

  if (plan.missing.length === 0 && missingTraces.length === 0) {
    log.info(
      `Nothing to upload: ${alreadyCached} already cached ${theme.muted(`(${planMeta.join(", ")})`)}`,
    );

    return;
  }

  async function commitTraceOnlyChunks(
    traces: readonly NixBuildTraceInfo[],
  ): Promise<number> {
    let committedCount = 0;
    for (let i = 0; i < traces.length; i += commitBuildTraceBatchSize) {
      const traceSlice = traces.slice(i, i + commitBuildTraceBatchSize);
      const committed = await postJson<CommitResponse>(
        `${serverUrl}/api/v1/uploads/commit`,
        auth.getBearer,
        {
          owner: options.owner,
          entries: [],
          build_traces: traceSlice.map(toCommitBuildTrace),
        } satisfies CommitRequest,
      );
      committedCount += committed.committed_build_traces ?? traceSlice.length;
    }

    return committedCount;
  }

  if (plan.missing.length === 0) {
    const committedTraces = await commitTraceOnlyChunks(missingTraces);

    log.success(
      `Committed ${theme.bold(String(committedTraces))} build traces ${theme.muted(`(early cutoff, 0 NARs uploaded in ${formatDurationMs(Date.now() - startedAt)})`)} to ${theme.accent(serverUrl)} ${theme.muted(`(scope=${plan.scope}, owner=${plan.owner})`)}`,
    );

    return;
  }

  const uploadEntry = log.step(
    `Uploading ${theme.bold(String(plan.missing.length))} store paths to ${theme.bold(plan.ghcr_repository)} ${theme.muted(`(cached=${alreadyCached}, ${planMeta.slice(0, -1).join(", ")}, jobs=${options.jobs})`)}`,
  );

  const oci = new OciClient(plan.registry);
  const getPushToken =
    auth.kind === "oidc"
      ? createCachedToken(() =>
          oci.exchangeToken(plan.ghcr_repository, "pull,push", [
            "x-access-token",
            auth.githubToken,
          ]),
        )
      : createCachedToken(async () => {
          const refreshed = await postJson<PlanResponse>(
            `${serverUrl}/api/v1/uploads/plan`,
            auth.getBearer,
            { owner: options.owner, store_paths: [] } satisfies PlanRequest,
          );
          if (!refreshed.ghcr_token) {
            throw new Error("upload plan response did not include ghcr_token");
          }

          return refreshed.ghcr_token;
        }, plan.ghcr_token);

  const byHash = new Map(candidates.map((item) => [item.storeHash, item]));
  const missingInfos = plan.missing.map((hash) => {
    const info = byHash.get(hash);
    if (!info) {
      throw new Error(`upload plan returned unknown store hash '${hash}'`);
    }

    return info;
  });
  const batches = groupByDependencyOrder(missingInfos, COMMIT_BATCH_SIZE);

  const batchIndexByHash = new Map<string, number>();
  for (const [batchIdx, chunk] of batches.entries()) {
    for (const info of chunk) {
      batchIndexByHash.set(info.storeHash, batchIdx);
    }
  }
  const traceBatches: NixBuildTraceInfo[][] = batches.map(() => []);
  for (const trace of missingTraces) {
    const targetBatch = batchIndexByHash.get(trace.outStoreHash) ?? 0;
    traceBatches[targetBatch].push(trace);
  }

  let uploadedCount = 0;
  let uploadedBytes = 0;
  let uploadedNarBytes = 0;
  let totalCommitted = 0;
  let totalCommittedTraces = 0;

  for (const [batchIdx, chunk] of batches.entries()) {
    const batchIndex = batchIdx + 1;
    const entries = await mapWithConcurrency(
      chunk,
      options.jobs,
      async (info, signal): Promise<CommitEntry> => {
        const uploaded = await uploadCompressedNar(
          oci,
          plan.ghcr_repository,
          getPushToken,
          info,
          options.zstdLevel,
          signal,
        );
        const blobDigest = encodeHex(uploaded.fileSha256);

        uploadedCount += 1;
        uploadedBytes += uploaded.fileSize;
        uploadedNarBytes += uploaded.narSize;
        uploadEntry.line(
          `[${uploadedCount}/${missingInfos.length}] ${formatStorePath(theme, info.path)} (${formatBytes(uploaded.fileSize)} / ${formatBytes(uploaded.narSize)} NAR)`,
        );

        return {
          store_path: info.path,
          nar_hash: formatSha256NixBase32(uploaded.narSha256),
          nar_size: uploaded.narSize,
          file_hash: formatSha256NixBase32(uploaded.fileSha256),
          file_size: uploaded.fileSize,
          manifest_digest: uploaded.manifestDigest,
          blob_digest: blobDigest,
          deriver: info.deriver,
          ca: info.ca,
          references: info.references,
        };
      },
    );

    const batchTraces = traceBatches[batchIdx];
    const initialTraces = batchTraces.slice(0, commitBuildTraceBatchSize);
    const overflowTraces = batchTraces.slice(commitBuildTraceBatchSize);
    const committed = await postJson<CommitResponse>(
      `${serverUrl}/api/v1/uploads/commit`,
      auth.getBearer,
      {
        owner: options.owner,
        entries,
        ...(initialTraces.length > 0
          ? { build_traces: initialTraces.map(toCommitBuildTrace) }
          : {}),
      } satisfies CommitRequest,
    );
    const overflowCommittedTraces = await commitTraceOnlyChunks(overflowTraces);
    const waveCommittedTraces =
      (committed.committed_build_traces ?? initialTraces.length) +
      overflowCommittedTraces;
    totalCommitted += committed.committed;
    totalCommittedTraces += waveCommittedTraces;
    if (batches.length > 1) {
      uploadEntry.line(
        `Committed batch ${batchIndex}/${batches.length} (${committed.committed} paths${batchTraces.length > 0 ? `, ${waveCommittedTraces} traces` : ""})`,
      );
    }
  }

  const tracesSummary =
    totalCommittedTraces > 0 ? ` and ${totalCommittedTraces} build traces` : "";
  log.success(
    `Committed ${theme.bold(String(totalCommitted))} store paths${tracesSummary} ${theme.muted(`(${formatBytes(uploadedBytes)} / ${formatBytes(uploadedNarBytes)} NAR in ${formatDurationMs(Date.now() - startedAt)})`)} to ${theme.accent(serverUrl)} ${theme.muted(`(scope=${plan.scope}, owner=${plan.owner}, repo=${plan.ghcr_repository})`)}`,
  );
}
