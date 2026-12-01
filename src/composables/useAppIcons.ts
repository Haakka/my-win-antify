import { reactive } from "vue";
import { invoke } from "@tauri-apps/api/core";
import { isTauriRuntime } from "@/api/coreClient";

export const MISSING_ICON_TTL_MS = 15_000;

export type AppIconFetcher = (
  targets: string[],
) => Promise<Record<string, string | null>>;

/**
 * Process-wide reactive cache of extracted Windows application icons.
 * Keyed by normalized (trimmed, lowercased) target path or process name.
 * Values are `data:image/png;base64,...` data URLs or `null` when unavailable.
 */
const iconCache = reactive<Record<string, string | null>>({});
const missingExpiresAt = new Map<string, number>();
const inFlight = new Set<string>();
const pendingTargets = new Map<string, string>(); // normalizedKey -> originalTarget
let flushScheduled = false;

const defaultIconFetcher: AppIconFetcher = async (targets) => {
  if (!isTauriRuntime()) {
    return Object.fromEntries(targets.map((target) => [target, null]));
  }
  return invoke<Record<string, string | null>>("core_get_app_icons", {
    targets,
  });
};

let iconFetcher: AppIconFetcher = defaultIconFetcher;
let nowProvider: () => number = () => Date.now();

export function normalizeIconKey(target: string | null | undefined): string {
  return (target ?? "").trim().replace(/^"+|"+$/g, "").toLowerCase();
}

function isCacheFresh(key: string): boolean {
  if (!(key in iconCache)) return false;
  if (iconCache[key] !== null) return true;
  const expiresAt = missingExpiresAt.get(key);
  return expiresAt !== undefined && nowProvider() < expiresAt;
}

async function flushPendingTargets(): Promise<void> {
  flushScheduled = false;
  if (pendingTargets.size === 0) return;

  const batchEntries = Array.from(pendingTargets.entries());
  pendingTargets.clear();

  const targetsToFetch: string[] = [];
  const keyByTarget = new Map<string, string>();

  for (const [key, rawTarget] of batchEntries) {
    if (isCacheFresh(key) || inFlight.has(key)) continue;
    inFlight.add(key);
    targetsToFetch.push(rawTarget);
    keyByTarget.set(rawTarget, key);
  }

  if (targetsToFetch.length === 0) return;

  try {
    const result = await iconFetcher(targetsToFetch);
    const expiresAt = nowProvider() + MISSING_ICON_TTL_MS;
    for (const rawTarget of targetsToFetch) {
      const key = keyByTarget.get(rawTarget);
      if (!key) continue;
      const value = result[rawTarget] ?? null;
      iconCache[key] = value;
      if (value === null) {
        missingExpiresAt.set(key, expiresAt);
      } else {
        missingExpiresAt.delete(key);
      }
    }
  } catch {
    // Keep fallback badges on IPC error without poisoning the cache permanently.
  } finally {
    for (const rawTarget of targetsToFetch) {
      const key = keyByTarget.get(rawTarget);
      if (key) {
        inFlight.delete(key);
      }
    }
  }
}

/**
 * Queue a target (executable path, directory path, or bare process name)
 * for batched native icon extraction.
 */
export function requestAppIcon(target: string | null | undefined): void {
  const key = normalizeIconKey(target);
  if (!key) return;
  if (isCacheFresh(key) || inFlight.has(key) || pendingTargets.has(key)) {
    return;
  }
  pendingTargets.set(key, (target ?? "").trim());
  if (!flushScheduled) {
    flushScheduled = true;
    queueMicrotask(() => {
      void flushPendingTargets();
    });
  }
}

/**
 * Expire all cached `null` (missing) entries so reopening a view retries them,
 * while preserving valid cached icons and avoiding visual flicker.
 */
export function invalidateMissingAppIcons(): void {
  missingExpiresAt.clear();
}

export function getCachedAppIcon(
  target: string | null | undefined,
): string | null | undefined {
  const key = normalizeIconKey(target);
  if (!key) return null;
  return iconCache[key];
}

export function configureAppIconsForTest(options?: {
  fetcher?: AppIconFetcher;
  now?: () => number;
}): void {
  iconFetcher = options?.fetcher ?? defaultIconFetcher;
  nowProvider = options?.now ?? (() => Date.now());
}

export function resetAppIconsForTest(): void {
  for (const key of Object.keys(iconCache)) {
    delete iconCache[key];
  }
  missingExpiresAt.clear();
  inFlight.clear();
  pendingTargets.clear();
  flushScheduled = false;
  iconFetcher = defaultIconFetcher;
  nowProvider = () => Date.now();
}

export function useAppIcons() {
  return {
    iconCache,
    requestAppIcon,
    getCachedAppIcon,
    invalidateMissingAppIcons,
  };
}
