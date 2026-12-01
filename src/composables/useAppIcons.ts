import { reactive } from "vue";
import { invoke } from "@tauri-apps/api/core";
import { isTauriRuntime } from "@/api/coreClient";

/**
 * Process-wide reactive cache of extracted Windows application icons.
 * Keyed by normalized (trimmed, lowercased) target path or process name.
 * Values are `data:image/png;base64,...` data URLs or `null` when unavailable.
 */
const iconCache = reactive<Record<string, string | null>>({});
const inFlight = new Set<string>();
const pendingTargets = new Map<string, string>(); // normalizedKey -> originalTarget
let flushScheduled = false;

export function normalizeIconKey(target: string | null | undefined): string {
  return (target ?? "").trim().replace(/^"+|"+$/g, "").toLowerCase();
}

async function flushPendingTargets(): Promise<void> {
  flushScheduled = false;
  if (pendingTargets.size === 0) return;

  const batchEntries = Array.from(pendingTargets.entries());
  pendingTargets.clear();

  if (!isTauriRuntime()) {
    for (const [key] of batchEntries) {
      iconCache[key] = null;
    }
    return;
  }

  const targetsToFetch: string[] = [];
  const keyByTarget = new Map<string, string>();

  for (const [key, rawTarget] of batchEntries) {
    if (key in iconCache || inFlight.has(key)) continue;
    inFlight.add(key);
    targetsToFetch.push(rawTarget);
    keyByTarget.set(rawTarget, key);
  }

  if (targetsToFetch.length === 0) return;

  try {
    const result = await invoke<Record<string, string | null>>(
      "core_get_app_icons",
      { targets: targetsToFetch },
    );
    for (const rawTarget of targetsToFetch) {
      const key = keyByTarget.get(rawTarget);
      if (!key) continue;
      iconCache[key] = result[rawTarget] ?? null;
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
  if (key in iconCache || inFlight.has(key) || pendingTargets.has(key)) {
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

export function getCachedAppIcon(
  target: string | null | undefined,
): string | null | undefined {
  const key = normalizeIconKey(target);
  if (!key) return null;
  return iconCache[key];
}

export function useAppIcons() {
  return {
    iconCache,
    requestAppIcon,
    getCachedAppIcon,
  };
}
