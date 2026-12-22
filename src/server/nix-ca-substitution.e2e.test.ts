import fs from "node:fs";
import path from "node:path";

import { createLogger } from "clerc";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { runPush } from "../cli/push.ts";
import { SigningKeyPair, base64ToBytes } from "../shared/nix-format.ts";
import type { LiveFirnHarness } from "./nix-ca-test-helper.ts";
import {
  createLiveFirnHarness,
  createTempWorkDir,
  execFileAsync,
  hasLiveNixCaSupport,
  maxExecBufferBytes,
  removeDirWritable,
  writePureCaExpr,
} from "./nix-ca-test-helper.ts";

const textEncoder = new TextEncoder();

interface BuildTraceSignature {
  keyName: string;
  sig: string;
}

interface BuildTraceEntry {
  key: { drvPath: string; outputName: string };
  value: {
    outPath: string;
    signatures: (BuildTraceSignature | string)[];
  };
}

interface SubstitutionHarness extends LiveFirnHarness {
  untrustedKey: SigningKeyPair;
  nonce: string;
  drvs: {
    single: string;
    flat: string;
    multi: string;
    caDep: string;
    deferredIa: string;
    cutoffV1: string;
    cutoffV2: string;
    prBase: string;
    prApp: string;
  };
  ensureCoreMainPushed: () => Promise<void>;
  pushToScope: (scope: "main" | "pr", paths: string[]) => Promise<void>;
  withConsumerStore: <T>(
    fn: (storeRoot: string, xdgCacheHome: string) => Promise<T>,
  ) => Promise<T>;
}

async function verifyTraceSignature(
  publicKeyString: string,
  trace: BuildTraceEntry,
): Promise<boolean> {
  const sep = publicKeyString.indexOf(":");
  const keyName = publicKeyString.slice(0, sep);
  const rawPublicKey = base64ToBytes(publicKeyString.slice(sep + 1));
  const match = trace.value.signatures.find((entry) =>
    typeof entry === "string"
      ? entry.startsWith(`${keyName}:`)
      : entry.keyName === keyName,
  );
  if (!match) {
    return false;
  }
  const sigBase64 =
    typeof match === "string" ? match.slice(keyName.length + 1) : match.sig;
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    new Uint8Array(rawPublicKey),
    "Ed25519",
    false,
    ["verify"],
  );
  const canonicalPayload = JSON.stringify({
    key: {
      drvPath: trace.key.drvPath,
      outputName: trace.key.outputName,
    },
    value: {
      outPath: trace.value.outPath,
    },
  });

  return crypto.subtle.verify(
    "Ed25519",
    cryptoKey,
    new Uint8Array(base64ToBytes(sigBase64)),
    textEncoder.encode(canonicalPayload),
  );
}

async function instantiateAttr(nixFile: string, attr: string): Promise<string> {
  const { stdout } = await execFileAsync("nix-instantiate", [
    nixFile,
    "-A",
    attr,
  ]);

  return stdout.trim();
}

async function buildInstallables(installables: string[]): Promise<void> {
  await execFileAsync("nix", ["build", "--no-link", ...installables], {
    maxBuffer: maxExecBufferBytes,
  });
}

async function copyDerivationsToStore(
  storeRoot: string,
  xdgCacheHome: string,
  drvPaths: string[],
): Promise<void> {
  await execFileAsync(
    "nix",
    [
      "copy",
      "--no-check-sigs",
      "--derivation",
      "--to",
      `local?root=${storeRoot}`,
      ...drvPaths,
    ],
    {
      env: { ...process.env, XDG_CACHE_HOME: xdgCacheHome },
      maxBuffer: maxExecBufferBytes,
    },
  );
}

async function substituteIntoStore(
  storeRoot: string,
  xdgCacheHome: string,
  substituterUrl: string,
  trustedKeys: string[],
  installables: string[],
): Promise<string[]> {
  const { stdout } = await execFileAsync(
    "nix",
    [
      "build",
      "--store",
      `local?root=${storeRoot}`,
      "--no-link",
      "--print-out-paths",
      "--max-jobs",
      "0",
      "--option",
      "builders",
      "",
      "--option",
      "fallback",
      "false",
      "--option",
      "substituters",
      substituterUrl,
      "--option",
      "trusted-public-keys",
      trustedKeys.join(" "),
      "--option",
      "require-sigs",
      "true",
      "--option",
      "narinfo-cache-negative-ttl",
      "0",
      ...installables,
    ],
    {
      env: { ...process.env, XDG_CACHE_HOME: xdgCacheHome },
      maxBuffer: maxExecBufferBytes,
    },
  );

  return stdout
    .trim()
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
}

async function queryConsumerBuildTraces(
  storeRoot: string,
  xdgCacheHome: string,
  installables: string[],
): Promise<BuildTraceEntry[]> {
  const { stdout } = await execFileAsync(
    "nix",
    [
      "store",
      "build-trace",
      "info",
      "--store",
      `local?root=${storeRoot}`,
      "--json",
      ...installables,
    ],
    {
      env: { ...process.env, XDG_CACHE_HOME: xdgCacheHome },
      maxBuffer: maxExecBufferBytes,
    },
  );
  const entries = JSON.parse(stdout) as (Partial<BuildTraceEntry> & {
    opaquePath?: string;
  })[];

  return entries.filter(
    (entry): entry is BuildTraceEntry =>
      entry.key !== undefined && entry.value !== undefined,
  );
}

const consumerStorePath = (storeRoot: string, nixStorePath: string): string =>
  path.join(storeRoot, nixStorePath);

async function setupHarness(): Promise<SubstitutionHarness> {
  const workDir = createTempWorkDir("firn-ca-subst-");
  let createdFirn: LiveFirnHarness | undefined;
  try {
    const nonce = `${Date.now()}-${process.pid}-${crypto.randomUUID().slice(0, 8)}`;
    const untrustedKey = await SigningKeyPair.generate("firn-test-untrusted-1");
    createdFirn = await createLiveFirnHarness();
    const firn = createdFirn;

    const nixFile = path.join(workDir, "derivations.nix");
    writePureCaExpr(
      nixFile,
      nonce,
      `  single = mkCa {
    name = "firn-ca-single";
    script = "printf 'single-%s\\n' \\"$FIRN_NONCE\\" > \\"$out\\"";
  };

  flat = mkCa {
    name = "firn-ca-flat";
    mode = "flat";
    script = "printf 'flat-%s' \\"$FIRN_NONCE\\" > \\"$out\\"";
  };

  multi = mkCa {
    name = "firn-ca-multi";
    outputs = [ "out" "dev" ];
    script = "printf 'multi-out-%s\\n' \\"$FIRN_NONCE\\" > \\"$out\\"; printf 'multi-dev-%s\\n' \\"$FIRN_NONCE\\" > \\"$dev\\"";
  };

  caDep = mkCa {
    name = "firn-ca-dep";
    script = "IFS= read -r line < \\"$single\\"; printf 'dep:%s\\n' \\"$line\\" > \\"$out\\"";
    extra = { inherit single; };
  };

  deferredIa = derivation {
    inherit system;
    name = "firn-deferred-ia";
    builder = "/bin/sh";
    FIRN_NONCE = nonce;
    inherit single;
    args = [ "-c" "IFS= read -r line < \\"$single\\"; printf 'ia:%s\\n' \\"$line\\" > \\"$out\\"" ];
  };

  cutoffV1 = mkCa {
    name = "firn-ca-cutoff";
    script = "printf 'cutoff-%s\\n' \\"$FIRN_NONCE\\" > \\"$out\\"";
  };

  cutoffV2 = mkCa {
    name = "firn-ca-cutoff";
    script = "payload=\\"cutoff-$FIRN_NONCE\\"; printf '%s\\n' \\"$payload\\" > \\"$out\\"";
  };

  prBase = mkCa {
    name = "firn-ca-pr-base";
    script = "printf 'base-%s\\n' \\"$FIRN_NONCE\\" > \\"$out\\"";
  };

  prApp = mkCa {
    name = "firn-ca-pr-app";
    script = "IFS= read -r line < \\"$prBase\\"; printf 'pr:%s\\n' \\"$line\\" > \\"$out\\"";
    extra = { inherit prBase; };
  };
in {
  inherit single flat multi caDep deferredIa cutoffV1 cutoffV2 prBase prApp;
}`,
    );

    const [
      single,
      flat,
      multi,
      caDep,
      deferredIa,
      cutoffV1,
      cutoffV2,
      prBase,
      prApp,
    ] = await Promise.all([
      instantiateAttr(nixFile, "single"),
      instantiateAttr(nixFile, "flat"),
      instantiateAttr(nixFile, "multi"),
      instantiateAttr(nixFile, "caDep"),
      instantiateAttr(nixFile, "deferredIa"),
      instantiateAttr(nixFile, "cutoffV1"),
      instantiateAttr(nixFile, "cutoffV2"),
      instantiateAttr(nixFile, "prBase"),
      instantiateAttr(nixFile, "prApp"),
    ]);

    // Build cutoffV2 only after cutoffV1 is pushed so cutoffV1's local deriver stays distinct
    await buildInstallables([
      `${single}^out`,
      `${flat}^out`,
      `${multi}^*`,
      `${caDep}^out`,
      `${deferredIa}^out`,
      `${cutoffV1}^out`,
      `${prBase}^out`,
      `${prApp}^out`,
    ]);

    async function pushToScope(
      scope: "main" | "pr",
      paths: string[],
    ): Promise<void> {
      const overrides: [string, string][] = [
        ["ACTIONS_ID_TOKEN_REQUEST_URL", `${firn.backend.url}/oidc/${scope}`],
        ["ACTIONS_ID_TOKEN_REQUEST_TOKEN", "mock-request-token"],
        ["GITHUB_TOKEN", "mock-github-token"],
      ];
      const previous = overrides.map(
        ([key]) => [key, process.env[key]] as const,
      );
      for (const [key, value] of overrides) {
        process.env[key] = value;
      }
      try {
        await runPush({
          server: firn.firnUrl,
          owner: "so1ve",
          skipSignedBy: [],
          jobs: 2,
          zstdLevel: 1,
          paths,
          log: createLogger({ level: "silent" }),
        });
      } finally {
        for (const [key, prevValue] of previous) {
          if (prevValue === undefined) {
            delete process.env[key];
          } else {
            process.env[key] = prevValue;
          }
        }
      }
    }

    let coreMainPush: Promise<void> | null = null;
    function ensureCoreMainPushed(): Promise<void> {
      coreMainPush ??= pushToScope("main", [
        `${single}^out`,
        `${flat}^out`,
        `${multi}^*`,
        `${caDep}^out`,
        `${deferredIa}^out`,
      ]);

      return coreMainPush;
    }

    async function withConsumerStore<T>(
      fn: (storeRoot: string, xdgCacheHome: string) => Promise<T>,
    ): Promise<T> {
      const consumerDir = fs.mkdtempSync(path.join(workDir, "consumer-"));
      const storeRoot = path.join(consumerDir, "store");
      const xdgCacheHome = path.join(consumerDir, "xdg-cache");
      fs.mkdirSync(storeRoot, { recursive: true });
      fs.mkdirSync(xdgCacheHome, { recursive: true });
      try {
        return await fn(storeRoot, xdgCacheHome);
      } finally {
        await removeDirWritable(consumerDir);
      }
    }

    return {
      ...firn,
      untrustedKey,
      nonce,
      drvs: {
        single,
        flat,
        multi,
        caDep,
        deferredIa,
        cutoffV1,
        cutoffV2,
        prBase,
        prApp,
      },
      ensureCoreMainPushed,
      pushToScope,
      withConsumerStore,
      async close() {
        await firn.close();
        await removeDirWritable(workDir);
      },
    };
  } catch (error) {
    await createdFirn?.close();
    await removeDirWritable(workDir);

    throw error;
  }
}

describe.skipIf(!hasLiveNixCaSupport())(
  "live Nix 2.35 CA derivation HTTP substitution",
  () => {
    let harness: SubstitutionHarness;

    beforeAll(async () => {
      harness = await setupHarness();
    }, 120_000);

    afterAll(async () => {
      await harness?.close();
    }, 30_000);

    it("serves nix-cache-info to nix store info", async () => {
      harness.clearRequests();
      await execFileAsync("nix", ["store", "info", "--store", harness.firnUrl]);

      expect(
        harness.firnRequests.some(
          (r) => r.method === "GET" && r.pathname === "/nix-cache-info",
        ),
      ).toBeTruthy();
    });

    it("substitutes single, flat, multi-output, CA->CA, and CA->Deferred IA derivations over HTTP", async () => {
      await harness.ensureCoreMainPushed();

      await harness.withConsumerStore(async (storeRoot, xdgCacheHome) => {
        await copyDerivationsToStore(storeRoot, xdgCacheHome, [
          harness.drvs.single,
          harness.drvs.flat,
          harness.drvs.multi,
          harness.drvs.caDep,
          harness.drvs.deferredIa,
        ]);

        const cdnGetsBefore = harness.backend.stats.cdnGetCount;
        harness.clearRequests();
        const outPaths = await substituteIntoStore(
          storeRoot,
          xdgCacheHome,
          harness.firnUrl,
          [harness.mainKey.publicString()],
          [
            `${harness.drvs.single}^out`,
            `${harness.drvs.flat}^out`,
            `${harness.drvs.multi}^dev`,
            `${harness.drvs.multi}^*`,
            `${harness.drvs.caDep}^out`,
            `${harness.drvs.deferredIa}^out`,
          ],
        );

        const pathsRequested = harness.firnRequests.map((r) => r.pathname);

        expect(
          pathsRequested.some(
            (p) => p.startsWith("/build-trace-v2/") && p.endsWith(".doi"),
          ),
        ).toBeTruthy();
        expect(pathsRequested.some((p) => p.endsWith(".narinfo"))).toBeTruthy();
        expect(
          pathsRequested.some(
            (p) => p.startsWith("/nar/") && p.endsWith(".nar.zst"),
          ),
        ).toBeTruthy();
        expect(harness.backend.stats.cdnGetCount).toBeGreaterThan(
          cdnGetsBefore,
        );

        const contents = outPaths.map((p) =>
          fs.readFileSync(consumerStorePath(storeRoot, p), "utf8"),
        );

        expect(contents).toContain(`single-${harness.nonce}\n`);
        expect(contents).toContain(`flat-${harness.nonce}`);
        expect(contents).toContain(`multi-out-${harness.nonce}\n`);
        expect(contents).toContain(`multi-dev-${harness.nonce}\n`);
        expect(contents).toContain(`dep:single-${harness.nonce}\n`);
        expect(contents).toContain(`ia:single-${harness.nonce}\n`);

        const { stdout: infoJson } = await execFileAsync(
          "nix",
          [
            "path-info",
            "--store",
            `local?root=${storeRoot}`,
            "--json",
            ...outPaths,
          ],
          { env: { ...process.env, XDG_CACHE_HOME: xdgCacheHome } },
        );
        const pathInfos = JSON.parse(infoJson) as Record<
          string,
          { ca?: string | null; signatures?: string[] }
        >;
        const pathInfoEntries = Object.entries(pathInfos);
        const iaInfos = pathInfoEntries.filter(([storePath]) =>
          storePath.endsWith("-firn-deferred-ia"),
        );
        const flatInfos = pathInfoEntries.filter(([storePath]) =>
          storePath.endsWith("-firn-ca-flat"),
        );
        const recursiveInfos = pathInfoEntries.filter(
          ([storePath]) =>
            !storePath.endsWith("-firn-deferred-ia") &&
            !storePath.endsWith("-firn-ca-flat"),
        );

        expect(iaInfos).toHaveLength(1);
        expect(flatInfos).toHaveLength(1);
        expect(recursiveInfos).toHaveLength(4);
        expect(iaInfos[0][1].ca ?? null).toBeNull();
        expect(flatInfos[0][1].ca).toMatch(/^fixed:sha256:/);

        for (const [, info] of recursiveInfos) {
          expect(info.ca).toMatch(/^fixed:r:sha256:/);
        }
        for (const [, info] of pathInfoEntries) {
          expect(
            info.signatures?.some((sig) =>
              sig.startsWith(`${harness.mainKey.name}:`),
            ),
          ).toBeTruthy();
        }

        const traces = await queryConsumerBuildTraces(storeRoot, xdgCacheHome, [
          `${harness.drvs.single}^out`,
          `${harness.drvs.flat}^out`,
          `${harness.drvs.multi}^*`,
          `${harness.drvs.caDep}^out`,
          `${harness.drvs.deferredIa}^out`,
        ]);

        expect(traces).toHaveLength(6);

        const iaTraces = traces.filter((t) =>
          t.value.outPath.endsWith("-firn-deferred-ia"),
        );
        const caTraces = traces.filter(
          (t) => !t.value.outPath.endsWith("-firn-deferred-ia"),
        );

        expect(iaTraces).toHaveLength(1);
        expect(caTraces).toHaveLength(5);
        // Nix 2.35 resolves deferred IA via its CA dep .doi and fetches narinfo directly without a .doi trace
        expect(iaTraces[0].value.signatures).toEqual([]);

        const mainPub = harness.mainKey.publicString();
        for (const trace of caTraces) {
          expect(pathsRequested).toContain(
            `/build-trace-v2/${trace.key.drvPath}/${trace.key.outputName}.doi`,
          );
          await expect(
            verifyTraceSignature(mainPub, trace),
          ).resolves.toBeTruthy();
        }
      });
    }, 60_000);

    it("supports early cutoff substitution with 0 new OCI blob uploads on v2", async () => {
      await harness.pushToScope("main", [`${harness.drvs.cutoffV1}^out`]);
      const uploadsAfterV1 = harness.backend.stats.blobUploadCount;

      await buildInstallables([`${harness.drvs.cutoffV2}^out`]);
      await harness.pushToScope("main", [`${harness.drvs.cutoffV2}^out`]);

      expect(harness.backend.stats.blobUploadCount).toBe(uploadsAfterV1);

      await harness.withConsumerStore(async (storeRoot, xdgCacheHome) => {
        await copyDerivationsToStore(storeRoot, xdgCacheHome, [
          harness.drvs.cutoffV2,
        ]);

        harness.clearRequests();
        const [outPath] = await substituteIntoStore(
          storeRoot,
          xdgCacheHome,
          harness.firnUrl,
          [harness.mainKey.publicString()],
          [`${harness.drvs.cutoffV2}^out`],
        );

        expect(
          fs.readFileSync(consumerStorePath(storeRoot, outPath), "utf8"),
        ).toBe(`cutoff-${harness.nonce}\n`);

        const v2DrvBase = path.basename(harness.drvs.cutoffV2);

        expect(
          harness.firnRequests.some(
            (r) => r.pathname === `/build-trace-v2/${v2DrvBase}/out.doi`,
          ),
        ).toBeTruthy();
      });
    }, 60_000);

    it("falls back from PR overlay to main across distinct signing keys", async () => {
      await harness.pushToScope("main", [`${harness.drvs.prBase}^out`]);
      await harness.pushToScope("pr", [`${harness.drvs.prApp}^out`]);

      await harness.withConsumerStore(async (storeRoot, xdgCacheHome) => {
        await copyDerivationsToStore(storeRoot, xdgCacheHome, [
          harness.drvs.prBase,
          harness.drvs.prApp,
        ]);

        harness.clearRequests();
        const [outPath] = await substituteIntoStore(
          storeRoot,
          xdgCacheHome,
          `${harness.firnUrl}/pr/so1ve/firn/42`,
          [harness.mainKey.publicString(), harness.prKey.publicString()],
          [`${harness.drvs.prApp}^out`],
        );

        expect(
          fs.readFileSync(consumerStorePath(storeRoot, outPath), "utf8"),
        ).toBe(`pr:base-${harness.nonce}\n`);
        expect(
          harness.firnRequests.some((r) =>
            r.pathname.startsWith("/pr/so1ve/firn/42/build-trace-v2/"),
          ),
        ).toBeTruthy();

        const traces = await queryConsumerBuildTraces(storeRoot, xdgCacheHome, [
          `${harness.drvs.prBase}^out`,
          `${harness.drvs.prApp}^out`,
        ]);
        const baseTrace = traces.find((t) =>
          t.value.outPath.endsWith("-firn-ca-pr-base"),
        );
        const appTrace = traces.find((t) =>
          t.value.outPath.endsWith("-firn-ca-pr-app"),
        );

        expect(baseTrace).toBeDefined();
        expect(appTrace).toBeDefined();
        await expect(
          verifyTraceSignature(harness.mainKey.publicString(), baseTrace!),
        ).resolves.toBeTruthy();
        await expect(
          verifyTraceSignature(harness.prKey.publicString(), appTrace!),
        ).resolves.toBeTruthy();
      });
    }, 60_000);

    it("rejects untrusted input-addressed deferred output substitution under require-sigs", async () => {
      await harness.ensureCoreMainPushed();

      // Use deferred IA because Nix 2.35 treats CA paths with matching CA hashes as self-certified
      await harness.withConsumerStore(async (storeRoot, xdgCacheHome) => {
        await copyDerivationsToStore(storeRoot, xdgCacheHome, [
          harness.drvs.single,
          harness.drvs.deferredIa,
        ]);

        harness.clearRequests();
        const rejection = await substituteIntoStore(
          storeRoot,
          xdgCacheHome,
          harness.firnUrl,
          [harness.untrustedKey.publicString()],
          [`${harness.drvs.deferredIa}^out`],
        ).catch((error: unknown) => error);

        expect(rejection).toBeInstanceOf(Error);

        const stderr = (rejection as { stderr?: string }).stderr ?? "";

        expect(stderr).toContain(
          "not signed by any of the keys in 'trusted-public-keys'",
        );
        expect(
          harness.firnRequests.some((r) => r.pathname.endsWith(".narinfo")),
        ).toBeTruthy();
      });
    }, 60_000);
  },
);
