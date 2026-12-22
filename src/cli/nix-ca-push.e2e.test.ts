import { randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { createLogger } from "clerc";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";

import type { LiveFirnHarness } from "../server/nix-ca-test-helper.ts";
import {
  createLiveFirnHarness,
  createTempWorkDir,
  execFileAsync,
  hasLiveNixCaSupport,
  maxExecBufferBytes,
  removeDirWritable,
  writePureCaExpr,
} from "../server/nix-ca-test-helper.ts";
import {
  hasFloatingCaOutput,
  isFixedOutputDerivation,
  parseDerivationHeader,
} from "./nix/derivation.ts";
import {
  parseNixBuildTraceInfoJson,
  parseNixPathInfoJson,
  runPush,
} from "./push.ts";

interface BuiltFixtures {
  floatingRec: string;
  floatingRecDrv: string;
  floatingFlat: string;
  floatingFlatDrv: string;
  floatingMultiOut: string;
  floatingMultiDev: string;
  floatingMultiDrv: string;
  multiWithDepOut: string;
  multiWithDepDev: string;
  multiWithDepDrv: string;
  textFile: string;
  fodRuntime: string;
  fodRuntimeDrv: string;
  fodBuildOnly: string;
  fodBuildOnlyDrv: string;
  caDep: string;
  caDepDrv: string;
  caParentRuntime: string;
  caParentRuntimeDrv: string;
  caMid: string;
  caMidDrv: string;
  caTop: string;
  caTopDrv: string;
  deferredIa: string;
  deferredIaDrv: string;
  deferredIaBuildOnly: string;
  deferredIaBuildOnlyDrv: string;
  deferredIa2: string;
  deferredIa2Drv: string;
  caOverDeferredIa: string;
  caOverDeferredIaDrv: string;
  earlyV1: string;
  earlyV1Drv: string;
  earlyV2Drv: string;
}

interface BuildJsonEntry {
  drvPath: string;
  outputs: Record<string, string>;
}

const silentLogger = createLogger({ level: "silent" });
const manualToken = "live-ca-e2e-token";
const liveNixCaAvailable = hasLiveNixCaSupport();

const hashFromStorePath = (storePath: string): string =>
  path.basename(storePath).slice(0, 32);

const runNix = (command: string, args: readonly string[]) =>
  execFileAsync(command, [...args], { maxBuffer: maxExecBufferBytes });

function writeFixturesExpr(exprPath: string, nonce: string): void {
  writePureCaExpr(
    exprPath,
    nonce,
    `  fodRuntimeContent = "fod-rt-\${nonce}\\n";
  fodBuildOnlyContent = "fod-bo-\${nonce}\\n";

  floatingRec = mkCa {
    name = "ca-rec";
    script = "printf 'hello-%s\\n' \\"$FIRN_NONCE\\" > \\"$out\\"";
  };
  floatingFlat = mkCa {
    name = "ca-flat";
    mode = "flat";
    script = "printf 'flat-%s\\n' \\"$FIRN_NONCE\\" > \\"$out\\"";
  };
  floatingMulti = mkCa {
    name = "ca-multi";
    outputs = [ "out" "dev" ];
    script = "printf 'multi-out-%s\\n' \\"$FIRN_NONCE\\" > \\"$out\\"; printf 'multi-dev-%s\\n' \\"$out\\" > \\"$dev\\"";
  };
  textFile = builtins.toFile "ca-text.txt" "text-\${nonce}\\n";
  fodRuntime = derivation {
    name = "fod-runtime";
    inherit system;
    builder = "/bin/sh";
    args = [ "-c" "printf '%s' \\"$CONTENT\\" > \\"$out\\"" ];
    CONTENT = fodRuntimeContent;
    outputHashMode = "flat";
    outputHashAlgo = "sha256";
    outputHash = builtins.hashString "sha256" fodRuntimeContent;
  };
  fodBuildOnly = derivation {
    name = "fod-build-only";
    inherit system;
    builder = "/bin/sh";
    args = [ "-c" "printf '%s' \\"$CONTENT\\" > \\"$out\\"" ];
    CONTENT = fodBuildOnlyContent;
    outputHashMode = "flat";
    outputHashAlgo = "sha256";
    outputHash = builtins.hashString "sha256" fodBuildOnlyContent;
  };
  caDep = mkCa {
    name = "ca-dep";
    script = "printf 'dep-%s\\n' \\"$FIRN_NONCE\\" > \\"$out\\"";
  };
  multiWithDep = mkCa {
    name = "ca-multi-dep";
    outputs = [ "out" "dev" ];
    script = "read -r val < \\"$DEP\\"; printf 'md-out-%s\\n' \\"$val\\" > \\"$out\\"; printf 'md-dev-%s\\n' \\"$out\\" > \\"$dev\\"";
    extra = { DEP = caDep; };
  };
  caParentRuntime = mkCa {
    name = "ca-parent-rt";
    script = "read -r bo < \\"$FOD_BO\\"; printf 'rt:%s:%s:%s\\n' \\"$DEP\\" \\"$FOD_RT\\" \\"$bo\\" > \\"$out\\"";
    extra = { DEP = caDep; FOD_RT = fodRuntime; FOD_BO = fodBuildOnly; };
  };
  caMid = mkCa {
    name = "ca-mid";
    script = "read -r val < \\"$DEP\\"; printf 'mid:%s\\n' \\"$val\\" > \\"$out\\"";
    extra = { DEP = caDep; };
  };
  caTop = mkCa {
    name = "ca-top";
    script = "read -r val < \\"$MID\\"; printf 'top:%s\\n' \\"$val\\" > \\"$out\\"";
    extra = { MID = caMid; };
  };
  deferredIa = derivation {
    name = "deferred-ia";
    inherit system;
    builder = "/bin/sh";
    args = [ "-c" "printf 'ia:%s\\n' \\"$DEP\\" > \\"$out\\"" ];
    DEP = caDep;
    FIRN_NONCE = nonce;
  };
  deferredIaBuildOnly = derivation {
    name = "deferred-ia-bo";
    inherit system;
    builder = "/bin/sh";
    args = [ "-c" "read -r val < \\"$DEP\\"; printf 'ia-bo:%s\\n' \\"$val\\" > \\"$out\\"" ];
    DEP = caDep;
    FIRN_NONCE = nonce;
  };
  deferredIa2 = derivation {
    name = "deferred-ia-2";
    inherit system;
    builder = "/bin/sh";
    args = [ "-c" "read -r val < \\"$IA\\"; printf 'ia2:%s\\n' \\"$val\\" > \\"$out\\"" ];
    IA = deferredIaBuildOnly;
    FIRN_NONCE = nonce;
  };
  caOverDeferredIa = mkCa {
    name = "ca-over-deferred-ia";
    script = "read -r val < \\"$IA\\"; printf 'ca-ia:%s\\n' \\"$val\\" > \\"$out\\"";
    extra = { IA = deferredIaBuildOnly; };
  };
  earlyV1 = mkCa {
    name = "ca-early";
    script = "printf 'same-%s\\n' \\"$FIRN_NONCE\\" > \\"$out\\"";
    extra = { VARIANT = "v1"; };
  };
  earlyV2 = mkCa {
    name = "ca-early";
    script = "echo \\"same-$FIRN_NONCE\\" > \\"$out\\"";
    extra = { VARIANT = "v2"; };
  };
in {
  inherit floatingRec floatingFlat floatingMulti multiWithDep textFile fodRuntime fodBuildOnly caDep caParentRuntime caMid caTop deferredIa deferredIaBuildOnly deferredIa2 caOverDeferredIa earlyV1 earlyV2;
}`,
  );
}

describe.skipIf(!liveNixCaAvailable)("live Nix CA CLI push E2E", () => {
  let workDir = "";
  let fixtures!: BuiltFixtures;
  let harness!: LiveFirnHarness;

  async function buildFixtures(): Promise<BuiltFixtures> {
    const nonce = `firn-ca-cli-e2e-${Date.now()}-${process.pid}-${randomUUID().slice(0, 8)}`;
    const exprPath = path.join(workDir, "fixtures.nix");
    writeFixturesExpr(exprPath, nonce);

    const attrs = [
      "floatingRec",
      "floatingFlat",
      "floatingMulti.out",
      "floatingMulti.dev",
      "multiWithDep.out",
      "multiWithDep.dev",
      "fodRuntime",
      "fodBuildOnly",
      "caDep",
      "caParentRuntime",
      "caMid",
      "caTop",
      "deferredIa",
      "deferredIaBuildOnly",
      "deferredIa2",
      "caOverDeferredIa",
      "earlyV1",
    ];
    const [buildRes, evalRes] = await Promise.all([
      runNix("nix", ["build", "--no-link", "--json", "-f", exprPath, ...attrs]),
      runNix("nix", [
        "eval",
        "--json",
        "-f",
        exprPath,
        "--apply",
        "builtins.mapAttrs (_: v: if builtins.isAttrs v then v.drvPath else v)",
      ]),
    ]);
    const built = JSON.parse(buildRes.stdout) as BuildJsonEntry[];
    const byDrv = new Map(built.map((entry) => [entry.drvPath, entry]));
    const drvs = JSON.parse(evalRes.stdout) as Record<string, string>;

    return {
      floatingRec: byDrv.get(drvs.floatingRec)!.outputs.out,
      floatingRecDrv: drvs.floatingRec,
      floatingFlat: byDrv.get(drvs.floatingFlat)!.outputs.out,
      floatingFlatDrv: drvs.floatingFlat,
      floatingMultiOut: byDrv.get(drvs.floatingMulti)!.outputs.out,
      floatingMultiDev: byDrv.get(drvs.floatingMulti)!.outputs.dev,
      floatingMultiDrv: drvs.floatingMulti,
      multiWithDepOut: byDrv.get(drvs.multiWithDep)!.outputs.out,
      multiWithDepDev: byDrv.get(drvs.multiWithDep)!.outputs.dev,
      multiWithDepDrv: drvs.multiWithDep,
      textFile: drvs.textFile,
      fodRuntime: byDrv.get(drvs.fodRuntime)!.outputs.out,
      fodRuntimeDrv: drvs.fodRuntime,
      fodBuildOnly: byDrv.get(drvs.fodBuildOnly)!.outputs.out,
      fodBuildOnlyDrv: drvs.fodBuildOnly,
      caDep: byDrv.get(drvs.caDep)!.outputs.out,
      caDepDrv: drvs.caDep,
      caParentRuntime: byDrv.get(drvs.caParentRuntime)!.outputs.out,
      caParentRuntimeDrv: drvs.caParentRuntime,
      caMid: byDrv.get(drvs.caMid)!.outputs.out,
      caMidDrv: drvs.caMid,
      caTop: byDrv.get(drvs.caTop)!.outputs.out,
      caTopDrv: drvs.caTop,
      deferredIa: byDrv.get(drvs.deferredIa)!.outputs.out,
      deferredIaDrv: drvs.deferredIa,
      deferredIaBuildOnly: byDrv.get(drvs.deferredIaBuildOnly)!.outputs.out,
      deferredIaBuildOnlyDrv: drvs.deferredIaBuildOnly,
      deferredIa2: byDrv.get(drvs.deferredIa2)!.outputs.out,
      deferredIa2Drv: drvs.deferredIa2,
      caOverDeferredIa: byDrv.get(drvs.caOverDeferredIa)!.outputs.out,
      caOverDeferredIaDrv: drvs.caOverDeferredIa,
      earlyV1: byDrv.get(drvs.earlyV1)!.outputs.out,
      earlyV1Drv: drvs.earlyV1,
      earlyV2Drv: drvs.earlyV2,
    };
  }

  async function queryPathInfo(paths: readonly string[]) {
    const { stdout } = await runNix("nix", ["path-info", "--json", ...paths]);

    return parseNixPathInfoJson(stdout);
  }

  async function queryBuildTraces(installable: string) {
    const { stdout } = await runNix("nix", [
      "store",
      "build-trace",
      "info",
      "--extra-experimental-features",
      "nix-command ca-derivations",
      "--offline",
      "--json",
      installable,
    ]);

    return parseNixBuildTraceInfoJson(stdout);
  }

  async function pushPaths(
    paths: string[],
    overrides: Partial<Parameters<typeof runPush>[0]> = {},
  ) {
    await runPush({
      server: harness.firnUrl,
      owner: "so1ve",
      token: manualToken,
      skipSignedBy: [],
      jobs: 2,
      zstdLevel: 1,
      paths,
      log: silentLogger,
      ...overrides,
    });
  }

  const fetchNarInfo = (storePath: string) =>
    fetch(`${harness.firnUrl}/${hashFromStorePath(storePath)}.narinfo`);

  const fetchBuildTrace = (drvPath: string, outputName: string) =>
    fetch(
      `${harness.firnUrl}/build-trace-v2/${path.basename(drvPath)}/${outputName}.doi`,
    );

  beforeAll(async () => {
    workDir = createTempWorkDir("firn-ca-cli-e2e-");
    harness = await createLiveFirnHarness({
      manualToken,
      mainNarinfoMaxAge: "0",
    });
    fixtures = await buildFixtures();
  }, 120_000);

  beforeEach(async () => {
    await harness.clearDb();
    harness.backend.clearStorage();
  });

  afterAll(async () => {
    await harness?.close();
    if (workDir) {
      await removeDirWritable(workDir);
    }
  });

  it("parses real Nix 2.35 ATerm derivations, path-info, and build-trace JSON", async () => {
    const readDrv = (drvPath: string) =>
      parseDerivationHeader(fs.readFileSync(drvPath, "utf8"));

    const recDrv = readDrv(fixtures.floatingRecDrv);

    expect(hasFloatingCaOutput(recDrv)).toBeTruthy();
    expect(isFixedOutputDerivation(recDrv)).toBeFalsy();

    const flatDrv = readDrv(fixtures.floatingFlatDrv);

    expect(hasFloatingCaOutput(flatDrv)).toBeTruthy();
    expect(isFixedOutputDerivation(flatDrv)).toBeFalsy();

    const multiDrv = readDrv(fixtures.floatingMultiDrv);

    expect(multiDrv.outputs.map((output) => output.name).sort()).toEqual([
      "dev",
      "out",
    ]);
    expect(hasFloatingCaOutput(multiDrv)).toBeTruthy();

    const fodDrv = readDrv(fixtures.fodRuntimeDrv);

    expect(isFixedOutputDerivation(fodDrv)).toBeTruthy();
    expect(hasFloatingCaOutput(fodDrv)).toBeFalsy();

    const infos = new Map(
      (
        await queryPathInfo([
          fixtures.floatingRec,
          fixtures.floatingFlat,
          fixtures.textFile,
          fixtures.fodRuntime,
          fixtures.caParentRuntime,
          fixtures.deferredIa,
        ])
      ).map((item) => [item.path, item]),
    );

    expect(infos.get(fixtures.floatingRec)!.ca).toMatch(/^fixed:r:sha256:/);
    expect(infos.get(fixtures.floatingFlat)!.ca).toMatch(/^fixed:sha256:/);
    expect(infos.get(fixtures.textFile)!.ca).toMatch(/^text:sha256:/);
    expect(infos.get(fixtures.textFile)!.deriver).toBeNull();
    expect(infos.get(fixtures.fodRuntime)!.ca).toMatch(/^fixed:sha256:/);

    const resolvedParentDrv = infos.get(fixtures.caParentRuntime)!.deriver!;

    expect(resolvedParentDrv).not.toBe(fixtures.caParentRuntimeDrv);

    const resolvedParentParsed = readDrv(resolvedParentDrv);

    expect(hasFloatingCaOutput(resolvedParentParsed)).toBeTruthy();
    expect(resolvedParentParsed.hasInputDrvs).toBeFalsy();
    expect(resolvedParentParsed.inputSrcs).toContain(fixtures.caDep);

    const deferredInfo = infos.get(fixtures.deferredIa)!;

    expect(deferredInfo.ca).toBeNull();

    const resolvedDeferredDrv = deferredInfo.deriver!;

    expect(resolvedDeferredDrv).not.toBe(fixtures.deferredIaDrv);

    const resolvedDeferredParsed = readDrv(resolvedDeferredDrv);

    expect(hasFloatingCaOutput(resolvedDeferredParsed)).toBeFalsy();
    expect(isFixedOutputDerivation(resolvedDeferredParsed)).toBeFalsy();
    expect(resolvedDeferredParsed.hasInputDrvs).toBeFalsy();
    expect(resolvedDeferredParsed.inputSrcs).toContain(fixtures.caDep);

    const parentTraces = await queryBuildTraces(
      `${fixtures.caParentRuntimeDrv}^*`,
    );

    expect(parentTraces.map((trace) => trace.drvPath).sort()).toEqual(
      [fixtures.caDepDrv, resolvedParentDrv].sort(),
    );

    const multiTraces = await queryBuildTraces(
      `${fixtures.floatingMultiDrv}^out,dev`,
    );

    expect(multiTraces.map((trace) => trace.outputName).sort()).toEqual([
      "dev",
      "out",
    ]);

    const devOnlyTraces = await queryBuildTraces(
      `${fixtures.floatingMultiDrv}^dev`,
    );

    expect(devOnlyTraces.map((trace) => trace.outputName)).toEqual(["dev"]);

    // Nix 2.35 returns only opaquePath when querying a resolved deferred-IA derivation directly
    await expect(queryBuildTraces(`${resolvedDeferredDrv}^*`)).resolves.toEqual(
      [],
    );
  });

  it("pushes floating CA, flat CA, text file, and multi-output installables", async () => {
    await pushPaths([
      fixtures.floatingRec,
      fixtures.floatingFlat,
      fixtures.textFile,
      fixtures.floatingMultiDev,
    ]);

    for (const storePath of [
      fixtures.floatingRec,
      fixtures.floatingFlat,
      fixtures.textFile,
      fixtures.floatingMultiOut,
      fixtures.floatingMultiDev,
    ]) {
      const res = await fetchNarInfo(storePath);

      expect(res.status).toBe(200);
      await expect(res.text()).resolves.toContain("CA: ");
    }

    for (const [drv, output, outPath] of [
      [fixtures.floatingRecDrv, "out", fixtures.floatingRec],
      [fixtures.floatingFlatDrv, "out", fixtures.floatingFlat],
      [fixtures.floatingMultiDrv, "out", fixtures.floatingMultiOut],
      [fixtures.floatingMultiDrv, "dev", fixtures.floatingMultiDev],
    ] as const) {
      const res = await fetchBuildTrace(drv, output);

      expect(res.status).toBe(200);

      const doi = await res.json<{
        outPath: string;
        signatures: { keyName: string; sig: string }[];
      }>();

      expect(doi.outPath).toBe(path.basename(outPath));
      expect(doi.signatures[0].keyName).toBe("firn-test-main-1");
    }

    await harness.clearDb();

    await pushPaths([`${fixtures.multiWithDepDrv}^dev`]);

    expect((await fetchNarInfo(fixtures.multiWithDepDev)).status).toBe(200);
    expect((await fetchNarInfo(fixtures.multiWithDepOut)).status).toBe(200);
    expect((await fetchBuildTrace(fixtures.caDepDrv, "out")).status).toBe(200);

    const multiWithDepInfo = (
      await queryPathInfo([fixtures.multiWithDepDev])
    )[0];

    expect(
      (await fetchBuildTrace(multiWithDepInfo.deriver!, "dev")).status,
    ).toBe(200);
    expect(
      (await fetchBuildTrace(multiWithDepInfo.deriver!, "out")).status,
    ).toBe(404);
  });

  it("discovers full CA -> CA -> CA chain when pushing a result symlink", async () => {
    const symlinkPath = path.join(workDir, "result-ca-top");
    fs.symlinkSync(fixtures.caTop, symlinkPath);

    await pushPaths([symlinkPath]);

    const infos = new Map(
      (
        await queryPathInfo([fixtures.caTop, fixtures.caMid, fixtures.caDep])
      ).map((item) => [item.path, item]),
    );

    expect(infos.get(fixtures.caTop)!.references).toEqual([]);
    expect(infos.get(fixtures.caMid)!.references).toEqual([]);

    for (const storePath of [fixtures.caTop, fixtures.caMid, fixtures.caDep]) {
      expect((await fetchNarInfo(storePath)).status).toBe(200);
    }
    for (const [drv, expectedOut] of [
      [fixtures.caDepDrv, fixtures.caDep],
      [infos.get(fixtures.caMid)!.deriver!, fixtures.caMid],
      [infos.get(fixtures.caTop)!.deriver!, fixtures.caTop],
    ] as const) {
      const res = await fetchBuildTrace(drv, "out");

      expect(res.status).toBe(200);
      expect((await res.json<{ outPath: string }>()).outPath).toBe(
        path.basename(expectedOut),
      );
    }
  });

  it("uploads intermediate build-only deferred-IA outputs for CA -> Deferred IA chains", async () => {
    await pushPaths([fixtures.deferredIa2]);

    expect((await fetchNarInfo(fixtures.deferredIa2)).status).toBe(200);
    expect((await fetchNarInfo(fixtures.deferredIaBuildOnly)).status).toBe(200);
    expect((await fetchNarInfo(fixtures.caDep)).status).toBe(200);
    expect((await fetchBuildTrace(fixtures.caDepDrv, "out")).status).toBe(200);

    const [deferredIa2Info, deferredIaBoInfo] = await queryPathInfo([
      fixtures.deferredIa2,
      fixtures.deferredIaBuildOnly,
    ]);

    expect(
      (await fetchBuildTrace(deferredIa2Info.deriver!, "out")).status,
    ).toBe(404);
    expect(
      (await fetchBuildTrace(deferredIaBoInfo.deriver!, "out")).status,
    ).toBe(404);

    await harness.clearDb();

    await pushPaths([fixtures.caOverDeferredIa]);
    const caOverInfo = (await queryPathInfo([fixtures.caOverDeferredIa]))[0];

    expect((await fetchNarInfo(fixtures.caOverDeferredIa)).status).toBe(200);
    expect((await fetchNarInfo(fixtures.deferredIaBuildOnly)).status).toBe(200);
    expect((await fetchNarInfo(fixtures.caDep)).status).toBe(200);
    expect((await fetchBuildTrace(fixtures.caDepDrv, "out")).status).toBe(200);
    expect((await fetchBuildTrace(caOverInfo.deriver!, "out")).status).toBe(
      200,
    );

    await harness.clearDb();

    await pushPaths([fixtures.deferredIaDrv]);
    const deferredInfo = (await queryPathInfo([fixtures.deferredIa]))[0];

    expect((await fetchNarInfo(fixtures.deferredIa)).status).toBe(200);
    expect((await fetchNarInfo(fixtures.caDep)).status).toBe(200);
    expect((await fetchBuildTrace(fixtures.caDepDrv, "out")).status).toBe(200);
    expect((await fetchBuildTrace(deferredInfo.deriver!, "out")).status).toBe(
      200,
    );
  });

  it("keeps runtime FODs and CA/deferred-IA roots while dropping unreferenced FODs", async () => {
    await pushPaths(
      [fixtures.caParentRuntime, fixtures.fodBuildOnly, fixtures.textFile],
      { excludeUnreferencedFods: true },
    );

    const parentInfo = (await queryPathInfo([fixtures.caParentRuntime]))[0];

    expect((await fetchNarInfo(fixtures.caParentRuntime)).status).toBe(200);
    expect((await fetchNarInfo(fixtures.caDep)).status).toBe(200);
    expect((await fetchNarInfo(fixtures.fodRuntime)).status).toBe(200);
    expect((await fetchNarInfo(fixtures.fodBuildOnly)).status).toBe(404);
    expect((await fetchNarInfo(fixtures.textFile)).status).toBe(404);
    expect((await fetchBuildTrace(fixtures.caDepDrv, "out")).status).toBe(200);
    expect((await fetchBuildTrace(parentInfo.deriver!, "out")).status).toBe(
      200,
    );

    await harness.clearDb();

    await pushPaths([fixtures.deferredIa, fixtures.fodBuildOnly], {
      excludeUnreferencedFods: true,
    });

    expect((await fetchNarInfo(fixtures.deferredIa)).status).toBe(200);
    expect((await fetchNarInfo(fixtures.caDep)).status).toBe(200);
    expect((await fetchNarInfo(fixtures.fodBuildOnly)).status).toBe(404);
    expect((await fetchBuildTrace(fixtures.caDepDrv, "out")).status).toBe(200);
  });

  it("handles early cutoff v2 with zero NAR uploads and commits only the new build trace", async () => {
    expect(fixtures.earlyV1Drv).not.toBe(fixtures.earlyV2Drv);

    // Build earlyV2 only after earlyV1 is pushed so Nix keeps earlyV1 as the output's local deriver
    await pushPaths([fixtures.earlyV1Drv]);

    expect(harness.backend.stats.uploadedNarBlobs).toHaveLength(1);
    expect(harness.backend.stats.uploadedManifests).toHaveLength(1);
    expect((await fetchBuildTrace(fixtures.earlyV1Drv, "out")).status).toBe(
      200,
    );
    expect((await fetchBuildTrace(fixtures.earlyV2Drv, "out")).status).toBe(
      404,
    );

    const { stdout: earlyV2OutRaw } = await runNix("nix", [
      "build",
      "--no-link",
      "--print-out-paths",
      `${fixtures.earlyV2Drv}^out`,
    ]);
    const earlyV2Out = earlyV2OutRaw.trim();

    expect(earlyV2Out).toBe(fixtures.earlyV1);

    harness.backend.resetCounters();

    await pushPaths([fixtures.earlyV2Drv]);

    expect(harness.backend.stats.uploadedNarBlobs).toEqual([]);
    expect(harness.backend.stats.uploadedManifests).toEqual([]);

    const v2Res = await fetchBuildTrace(fixtures.earlyV2Drv, "out");

    expect(v2Res.status).toBe(200);
    expect((await v2Res.json<{ outPath: string }>()).outPath).toBe(
      path.basename(earlyV2Out),
    );

    const traceRows = await harness.db.all<{ drv_path: string }>(
      "SELECT drv_path FROM build_traces ORDER BY drv_path",
    );

    expect(traceRows.map((row) => row.drv_path)).toEqual(
      [
        path.basename(fixtures.earlyV1Drv),
        path.basename(fixtures.earlyV2Drv),
      ].sort(),
    );

    await pushPaths([fixtures.earlyV2Drv]);

    expect(harness.backend.stats.uploadedNarBlobs).toEqual([]);
    expect(harness.backend.stats.uploadedManifests).toEqual([]);
  });

  it("skips paths and build traces matching --skip-signed-by using real Nix signatures", async () => {
    const signDir = path.join(workDir, "sign-test");
    const tempStore = path.join(signDir, "store");
    const binDir = path.join(signDir, "bin");
    fs.mkdirSync(tempStore, { recursive: true });
    fs.mkdirSync(binDir, { recursive: true });

    const skPath = path.join(signDir, "sk");
    const pkPath = path.join(signDir, "pk");
    await runNix("nix-store", [
      "--generate-binary-cache-key",
      "test-skip-1",
      skPath,
      pkPath,
    ]);
    await runNix("nix", [
      "copy",
      "--no-check-sigs",
      "--to",
      `local?root=${tempStore}`,
      fixtures.floatingRec,
    ]);
    await runNix("nix", [
      "store",
      "sign",
      "--store",
      `local?root=${tempStore}`,
      "--key-file",
      skPath,
      fixtures.floatingRec,
    ]);

    const signedInfos = await runNix("nix", [
      "path-info",
      "--store",
      `local?root=${tempStore}`,
      "--json",
      fixtures.floatingRec,
    ]);
    const parsedSigned = parseNixPathInfoJson(signedInfos.stdout);

    expect(parsedSigned[0].signatures).toHaveLength(1);

    const realSig = parsedSigned[0].signatures[0];

    expect(realSig.startsWith("test-skip-1:")).toBeTruthy();

    const pathInfoFixture = path.join(signDir, "path-info.json");
    fs.writeFileSync(pathInfoFixture, signedInfos.stdout);

    const rawTraces = await runNix("nix", [
      "store",
      "build-trace",
      "info",
      "--extra-experimental-features",
      "nix-command ca-derivations",
      "--offline",
      "--json",
      `${fixtures.floatingRecDrv}^*`,
    ]);
    const tracesData = JSON.parse(rawTraces.stdout) as {
      key?: { drvPath: string; outputName: string };
      value?: {
        outPath: string;
        signatures: (string | { keyName: string; sig: string })[];
      };
    }[];
    const [keyName, sigValue] = realSig.split(":");
    for (const entry of tracesData) {
      if (entry.value) {
        entry.value.signatures = [{ keyName, sig: sigValue }];
      }
    }
    const tracesFixture = path.join(signDir, "traces.json");
    fs.writeFileSync(tracesFixture, JSON.stringify(tracesData));

    const shellQuote = (value: string): string =>
      `'${value.replaceAll("'", "'\\''")}'`;
    const fakeNix = path.join(binDir, "nix");
    fs.writeFileSync(
      fakeNix,
      [
        "#!/bin/sh",
        'if [ "$1" = "path-info" ]; then',
        `  cat ${shellQuote(pathInfoFixture)}`,
        "else",
        `  cat ${shellQuote(tracesFixture)}`,
        "fi",
        "",
      ].join("\n"),
      { mode: 0o755 },
    );

    const originalPath = process.env.PATH;
    try {
      process.env.PATH = `${binDir}${path.delimiter}${originalPath ?? ""}`;

      await pushPaths([fixtures.floatingRec], {
        skipSignedBy: ["test-skip-1:"],
      });

      expect((await fetchNarInfo(fixtures.floatingRec)).status).toBe(404);
      expect(
        (await fetchBuildTrace(fixtures.floatingRecDrv, "out")).status,
      ).toBe(404);
      expect(harness.backend.stats.uploadedNarBlobs).toEqual([]);

      await pushPaths([fixtures.floatingRec], {
        skipSignedBy: ["other-key-1:"],
      });

      expect((await fetchNarInfo(fixtures.floatingRec)).status).toBe(200);
      expect(
        (await fetchBuildTrace(fixtures.floatingRecDrv, "out")).status,
      ).toBe(200);
      expect(harness.backend.stats.uploadedNarBlobs).toHaveLength(1);
    } finally {
      if (originalPath === undefined) {
        delete process.env.PATH;
      } else {
        process.env.PATH = originalPath;
      }
    }
  });
});
