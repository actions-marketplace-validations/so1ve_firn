import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { parseEnv } from "node:util";

import type { CloudflareConfig } from "cf/config";
import { bindings, defineConfig, triggers } from "cf/config";

export interface FirnDeployEnv {
  FIRN_WORKER_NAME?: string;
  FIRN_D1_DATABASE_NAME?: string;
  FIRN_D1_DATABASE_ID?: string;
  FIRN_CUSTOM_DOMAIN?: string;
  FIRN_PUBLIC_BASE_URL?: string;
  FIRN_OWNERS_JSON?: string;
  FIRN_GITHUB_APP_ID?: string;
  FIRN_GC_PR_TTL_DAYS?: string;
  FIRN_GC_MAIN_LRU_DAYS?: string;
  FIRN_GC_MAX_SUBREQUESTS?: string;
  FIRN_GC_CRON?: string;
}

export const LOCAL_D1_DATABASE_ID = "00000000-0000-4000-8000-000000000001";

const DEFAULT_GC_CRON = "*/30 * * * *";

const normalizeDomain = (raw: string): string =>
  raw
    .trim()
    .replace(/^https?:\/\//, "")
    .replace(/\/+$/, "")
    .replace(/\/.*$/, "");

function readLocalEnvFiles(dir: string): Record<string, string | undefined> {
  const merged: Record<string, string | undefined> = {};
  for (const filename of [".env", ".env.local"]) {
    const filePath = path.join(dir, filename);
    if (!fs.existsSync(filePath)) {
      continue;
    }
    Object.assign(merged, parseEnv(fs.readFileSync(filePath, "utf8")));
  }

  return merged;
}

export function buildFirnConfig(env: FirnDeployEnv, mode?: string) {
  const workerName = env.FIRN_WORKER_NAME?.trim() || "firn";
  const databaseName = env.FIRN_D1_DATABASE_NAME?.trim() || "firn";
  const databaseId =
    mode === "development"
      ? LOCAL_D1_DATABASE_ID
      : env.FIRN_D1_DATABASE_ID?.trim();
  const domains = (env.FIRN_CUSTOM_DOMAIN ?? "")
    .split(",")
    .map(normalizeDomain)
    .filter(Boolean);
  const publicBaseUrl =
    env.FIRN_PUBLIC_BASE_URL?.trim().replace(/\/+$/, "") ||
    (domains.length > 0 ? `https://${domains[0]}` : undefined);
  const ownersJson = env.FIRN_OWNERS_JSON?.trim();
  const githubAppId = env.FIRN_GITHUB_APP_ID?.trim();
  const gcPrTtlDays = env.FIRN_GC_PR_TTL_DAYS?.trim();
  const gcMainLruDays = env.FIRN_GC_MAIN_LRU_DAYS?.trim();
  const gcMaxSubrequests = env.FIRN_GC_MAX_SUBREQUESTS?.trim();
  const gcCron = env.FIRN_GC_CRON?.trim() || DEFAULT_GC_CRON;

  return {
    worker: {
      name: workerName,
      entrypoint: "src/entry/cloudflare.ts",
      compatibilityDate: "2026-11-22",
      compatibilityFlags: ["nodejs_compat"],
      ...(domains.length > 0 ? { domains } : {}),
      observability: {
        enabled: true,
        logs: {
          enabled: true,
          headSamplingRate: 1,
        },
        traces: {
          enabled: true,
          headSamplingRate: 0.05,
        },
      },
      triggers: [triggers.scheduled({ schedule: gcCron })],
      env: {
        DB: bindings.d1(
          databaseId
            ? { name: databaseName, id: databaseId }
            : { name: databaseName },
        ),
        ...(publicBaseUrl
          ? { PUBLIC_BASE_URL: bindings.text(publicBaseUrl) }
          : {}),
        ...(ownersJson ? { OWNERS_JSON: bindings.text(ownersJson) } : {}),
        ...(githubAppId ? { GITHUB_APP_ID: bindings.text(githubAppId) } : {}),
        ...(gcPrTtlDays ? { GC_PR_TTL_DAYS: bindings.text(gcPrTtlDays) } : {}),
        ...(gcMainLruDays
          ? { GC_MAIN_LRU_DAYS: bindings.text(gcMainLruDays) }
          : {}),
        ...(gcMaxSubrequests
          ? { GC_MAX_SUBREQUESTS: bindings.text(gcMaxSubrequests) }
          : {}),
      },
    },
  } satisfies CloudflareConfig;
}

export default defineConfig((ctx) => {
  const env: FirnDeployEnv =
    ctx.mode === "test"
      ? process.env
      : { ...readLocalEnvFiles(import.meta.dirname), ...process.env };

  return buildFirnConfig(env, ctx.mode);
});
