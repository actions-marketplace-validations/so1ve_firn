import type { Context } from "hono";

import { errorMessage } from "../../shared/format.ts";
import { unixNow } from "../../shared/nix-format.ts";
import type { AppBindings } from "../app.ts";
import { HttpError, parseOwnerQuery } from "../app.ts";
import type { SqlDatabase } from "../db.ts";
import {
  cacheStats,
  listOwnerSummaries,
  listPrScopes,
  listStorePaths,
} from "../db.ts";
import { log } from "../log.ts";
import { renderDashboardPage, renderPathRows } from "../ui/page.ts";

const DASHBOARD_CACHE_MAX_AGE = 60;

function dashboardCacheKeyForUrl(rawUrl: string): Request {
  const url = new URL(rawUrl);

  return new Request(`${url.origin}/`, { method: "GET" });
}

export async function handleDashboard(
  c: Context<AppBindings>,
): Promise<Response> {
  const reqCacheControl = c.req.header("cache-control")?.toLowerCase() ?? "";
  const bypassCache =
    reqCacheControl.includes("no-store") ||
    reqCacheControl.includes("no-cache");
  const edgeCache = c.get("edgeCache");
  const cacheKey = edgeCache ? dashboardCacheKeyForUrl(c.req.url) : null;
  if (edgeCache && cacheKey && !bypassCache) {
    const cached = await edgeCache.match(cacheKey);
    if (cached) {
      return cached;
    }
  }

  const config = c.get("config");
  const db = bypassCache ? c.get("db") : c.get("readDb");
  const [cache, owners, prs, paths] = await Promise.all([
    cacheStats(db),
    listOwnerSummaries(db, config.ownersByName.values()),
    listPrScopes(db, null),
    listStorePaths(db, null, null, 50),
  ]);

  const response = await c.html(
    renderDashboardPage({
      publicBaseUrl: config.publicBaseUrl,
      mainPublicKey: config.mainKey.publicString(),
      prPublicKey: config.prKey.publicString(),
      adminEnabled: config.adminToken !== null,
      gc: config.gc,
      ...cache,
      owners,
      prs,
      paths,
      now: unixNow(),
    }),
    200,
    {
      "Cache-Control": `public, max-age=${DASHBOARD_CACHE_MAX_AGE}`,
    },
  );
  if (edgeCache && cacheKey) {
    c.get("waitUntil")(
      edgeCache.put(cacheKey, response.clone()).catch((error: unknown) => {
        log.warn("failed to populate dashboard edge cache", {
          error: errorMessage(error),
        });
      }),
    );
  }

  return response;
}

export async function respondWithStorePaths(
  c: Context<AppBindings>,
  maxLimit: number,
  db: SqlDatabase = c.get("db"),
): Promise<Response> {
  const owner = parseOwnerQuery(c);
  const scope = c.req.query("scope") || null;
  const query = c.req.query("q")?.trim() || null;
  const sort = c.req.query("sort") || "accessed";
  if (sort !== "accessed" && sort !== "size") {
    throw new HttpError(400, `invalid sort '${sort}'`);
  }
  const limitRaw = Number.parseInt(c.req.query("limit") ?? "50", 10);
  const limit =
    Number.isFinite(limitRaw) && limitRaw > 0
      ? Math.min(limitRaw, maxLimit)
      : 50;

  const items = await listStorePaths(db, owner, scope, limit, query, sort);
  if (c.req.header("accept")?.includes("text/html")) {
    const adminEnabled = c.get("config").adminToken !== null;

    return c.html(renderPathRows(items, unixNow(), adminEnabled), 200, {
      "X-Firn-Count": String(items.length),
    });
  }

  return c.json(items);
}

export const handlePublicPaths = (c: Context<AppBindings>) =>
  respondWithStorePaths(c, 200, c.get("readDb"));
