import { computed, ref } from "vue";
import { defineStore } from "pinia";
import {
  createCoreClient,
  isTauriRuntime,
  type CoreClient,
} from "@/api/coreClient";
import {
  CONFIG_SCHEMA_VERSION,
  type ActivityLogEntry,
  type AppConfig,
  type AutomationConfig,
  type CoexistenceConflict,
  type ConfigBackupExport,
  type ConnectionSnapshot,
  type CurrentWifiInfo,
  type DiagnosticBundleSummary,
  type GeneralSettings,
  type NavRouteId,
  type NetworkInterfaceInfo,
  type PipeConnectionState,
  type Profile,
  type ProxyConfig,
  type ProxyHealthSnapshot,
  type ProxyTestResult,
  type Rule,
  type RulesImportPreview,
  type RunningProcessInfo,
  type ServiceStatus,
  type TrafficHistoryRange,
  type TrafficHistoryResponse,
  type TrafficStats,
} from "@/types";

const DEFAULT_EMPTY_CONFIG: AppConfig = {
  schemaVersion: CONFIG_SCHEMA_VERSION,
  activeProfileId: "default",
  profiles: [
    {
      id: "default",
      name: "General",
      defaultAction: "direct",
      defaultProxyId: null,
    },
  ],
  proxies: [],
  rules: [],
  settings: {
    theme: "light",
    language: "zh-CN",
    launchAtLogin: false,
    autoStartProxy: false,
    bypassLan: true,
    bypassHosts: [],
    recordConnections: true,
    discoverUnmatched: false,
  },
  automation: {
    enabled: false,
    wifiRules: [],
  },
};

const DEFAULT_STATUS: ServiceStatus = {
  running: false,
  startedAtMs: null,
  uptimeSecs: 0,
  servicePid: 0,
  coreVersion: "0.2.0",
  driverReady: false,
  activeProfileId: "default",
  lastError: null,
  configError: null,
  invalidRuleIds: [],
};

const DEFAULT_STATS: TrafficStats = {
  timestampMs: Date.now(),
  running: false,
  uptimeSecs: 0,
  activeConnections: 0,
  activeApps: 0,
  uploadBps: 0,
  downloadBps: 0,
  totalProxiedUp: 0,
  totalProxiedDown: 0,
  totalDirectUp: 0,
  totalDirectDown: 0,
  ruleLastMatched: [],
  proxyHealth: [],
};

export const useAppStore = defineStore("app", () => {
  const isTauriEnv = ref<boolean>(isTauriRuntime());
  const mockMode = ref<boolean>(!isTauriRuntime());
  const activeRoute = ref<NavRouteId>("dashboard");
  const pipeState = ref<PipeConnectionState>("disconnected");
  const documentHidden = ref<boolean>(
    typeof document !== "undefined" ? document.hidden : false,
  );
  const discoverRemainingSecs = ref<number | null>(null);
  const discoverAutoOffNotice = ref(false);
  let discoverTimer: ReturnType<typeof setInterval> | null = null;

  const status = ref<ServiceStatus>(structuredClone(DEFAULT_STATUS));
  const stats = ref<TrafficStats>(structuredClone(DEFAULT_STATS));
  const config = ref<AppConfig>(structuredClone(DEFAULT_EMPTY_CONFIG));
  const connections = ref<ConnectionSnapshot[]>([]);
  const activityLogs = ref<ActivityLogEntry[]>([]);
  const runningProcesses = ref<RunningProcessInfo[]>([]);
  const networkInterfaces = ref<NetworkInterfaceInfo[]>([]);
  const proxyTestResults = ref<Record<string, ProxyTestResult>>({});
  const proxyHealthMap = ref<Record<string, ProxyHealthSnapshot>>({});
  const ruleLastMatchedMap = ref<Record<string, number>>({});
  const speedHistory = ref<{ ts: number; upBps: number; downBps: number }[]>([]);
  const currentWifi = ref<CurrentWifiInfo>({
    supported: false,
    connected: false,
    ssid: null,
    interfaceName: null,
  });
  const coexistenceConflicts = ref<CoexistenceConflict[]>([]);
  const trafficHistory = ref<TrafficHistoryResponse | null>(null);
  const trafficHistoryRange = ref<TrafficHistoryRange>("24h");
  const trafficHistoryProfileId = ref<string | null>(null);

  const busyEngine = ref(false);
  const busySaving = ref(false);
  const testingProxyIds = ref<Record<string, boolean>>({});
  const errorMessage = ref<string | null>(null);

  // Global quick-add modal triggers (e.g., from Dashboard '+' cards)
  const quickAddProxyOpen = ref(false);
  const quickAddRuleOpen = ref(false);
  const quickAddRulePrefill = ref<{ name: string; path: string } | null>(null);
  const quickAddProfileOpen = ref(false);

  let client: CoreClient = createCoreClient(mockMode.value);
  let unsub: (() => void) | null = null;
  let configMutationQueue: Promise<void> = Promise.resolve();
  let pendingConfigMutations = 0;

  const activeProfile = computed<Profile>(() => {
    return (
      config.value.profiles.find(
        (p) => p.id === config.value.activeProfileId,
      ) ?? config.value.profiles[0] ?? DEFAULT_EMPTY_CONFIG.profiles[0]
    );
  });

  const activeProfileRules = computed<Rule[]>(() => {
    const pid = activeProfile.value.id;
    return config.value.rules
      .filter((r) => r.profileId === pid)
      .slice()
      .sort((a, b) => a.priority - b.priority);
  });

  const isServiceConnected = computed(
    () => mockMode.value || pipeState.value === "connected",
  );

  function applyStatsTick(tick: TrafficStats) {
    stats.value = tick;
    status.value.running = tick.running;
    status.value.uptimeSecs = tick.uptimeSecs;
    if (documentHidden.value) {
      return;
    }
    for (const item of tick.ruleLastMatched) {
      ruleLastMatchedMap.value[item.ruleId] = item.lastMatchedAtMs;
    }
    const nextHealth: Record<string, ProxyHealthSnapshot> = {};
    for (const item of tick.proxyHealth ?? []) {
      nextHealth[item.proxyId] = item;
    }
    proxyHealthMap.value = nextHealth;
    speedHistory.value.push({
      ts: tick.timestampMs,
      upBps: tick.uploadBps,
      downBps: tick.downloadBps,
    });
    if (speedHistory.value.length > 60) {
      speedHistory.value.shift();
    }
  }

  function setDocumentHidden(hidden: boolean) {
    const wasHidden = documentHidden.value;
    documentHidden.value = hidden;
    if (wasHidden && !hidden && isServiceConnected.value) {
      void hydrateSnapshot();
    }
  }

  function syncDiscoverTimer(enabled: boolean) {
    if (!enabled) {
      if (discoverTimer !== null) {
        globalThis.clearInterval(discoverTimer);
        discoverTimer = null;
      }
      discoverRemainingSecs.value = null;
      return;
    }
    if (discoverTimer !== null) {
      return;
    }
    discoverAutoOffNotice.value = false;
    discoverRemainingSecs.value = 600;
    discoverTimer = globalThis.setInterval(() => {
      if (discoverRemainingSecs.value === null) return;
      if (discoverRemainingSecs.value <= 1) {
        syncDiscoverTimer(false);
        discoverAutoOffNotice.value = true;
        void updateSettings({ discoverUnmatched: false }).catch(() => {});
      } else {
        discoverRemainingSecs.value -= 1;
      }
    }, 1000);
  }

  async function bindAndHydrate() {
    if (unsub) {
      unsub();
      unsub = null;
    }
    errorMessage.value = null;
    client = createCoreClient(mockMode.value);

    unsub = await client.subscribe({
      onStatusChanged(next) {
        status.value = next;
      },
      onStatsTick(tick) {
        applyStatsTick(tick);
      },
      onConnectionEvent(conn) {
        if (documentHidden.value || !config.value.settings.recordConnections) {
          return;
        }
        const idx = connections.value.findIndex((c) => c.id === conn.id);
        if (idx >= 0) {
          connections.value[idx] = conn;
        } else {
          connections.value.unshift(conn);
          if (connections.value.length > 250) {
            connections.value.pop();
          }
        }
      },
      onActivityLog(entry) {
        if (documentHidden.value) return;
        activityLogs.value.unshift(entry);
        if (activityLogs.value.length > 250) {
          activityLogs.value.pop();
        }
      },
      onConfigChanged(nextCfg) {
        config.value = nextCfg;
        syncDiscoverTimer(nextCfg.settings.discoverUnmatched);
      },
      onPipeState(nextPipe) {
        pipeState.value = nextPipe;
        if (nextPipe === "connected") {
          void hydrateSnapshot();
        }
      },
      onProxyTestsStale() {
        for (const id of Object.keys(proxyTestResults.value)) {
          const item = proxyTestResults.value[id];
          if (item) {
            proxyTestResults.value[id] = { ...item, stale: true };
          }
        }
      },
      onWifiChanged(wifi) {
        currentWifi.value = wifi;
      },
    });

    await hydrateSnapshot();
  }

  async function hydrateSnapshot() {
    try {
      const currentPipe = await client.getPipeState();
      pipeState.value = currentPipe;
      if (!mockMode.value && currentPipe !== "connected") {
        return;
      }
      const [st, cfg, conns, logs, conflicts] = await Promise.all([
        client.getStatus(),
        client.getConfig(),
        client.getConnections(true, 150),
        client.getActivityLogs(120),
        client.getCoexistenceConflicts().catch(() => []),
      ]);
      status.value = st;
      config.value = cfg;
      syncDiscoverTimer(cfg.settings.discoverUnmatched);
      connections.value = conns;
      activityLogs.value = logs;
      coexistenceConflicts.value = conflicts.filter((c) => !c.dismissed);
      errorMessage.value = null;

      const hasActiveWifiAutomation =
        cfg.automation.enabled &&
        cfg.automation.wifiRules.some(
          (r) => r.enabled && r.ssid.trim().length > 0,
        );
      if (hasActiveWifiAutomation || activeRoute.value === "automation") {
        void refreshCurrentWifi();
      } else {
        currentWifi.value = {
          supported: false,
          connected: false,
          ssid: null,
          interfaceName: null,
        };
      }
    } catch (err) {
      errorMessage.value = extractErrorMessage(err);
    }
  }

  async function init() {
    await bindAndHydrate();
  }

  async function setMockMode(enabled: boolean) {
    mockMode.value = enabled;
    connections.value = [];
    activityLogs.value = [];
    speedHistory.value = [];
    await bindAndHydrate();
  }

  async function reconnectService() {
    if (mockMode.value) {
      mockMode.value = false;
    }
    if (isTauriRuntime() && pipeState.value !== "connected") {
      try {
        await client.launchService();
        await new Promise((resolve) => window.setTimeout(resolve, 400));
      } catch (err) {
        errorMessage.value = extractErrorMessage(err);
      }
    }
    await bindAndHydrate();
  }

  async function toggleEngine() {
    if (busyEngine.value) return;
    busyEngine.value = true;
    errorMessage.value = null;
    try {
      status.value = status.value.running
        ? await client.stopEngine()
        : await client.startEngine();
    } catch (err) {
      errorMessage.value = extractErrorMessage(err);
    } finally {
      busyEngine.value = false;
    }
  }

  function enqueueConfigMutation<T>(task: () => Promise<T>): Promise<T> {
    pendingConfigMutations += 1;
    busySaving.value = true;
    const run = async (): Promise<T> => {
      errorMessage.value = null;
      try {
        return await task();
      } catch (err) {
        errorMessage.value = extractErrorMessage(err);
        throw err;
      } finally {
        pendingConfigMutations = Math.max(0, pendingConfigMutations - 1);
        busySaving.value = pendingConfigMutations > 0;
      }
    };
    const result = configMutationQueue.then(run, run);
    configMutationQueue = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  }

  function applyConfirmedConfig(saved: AppConfig) {
    config.value = saved;
    status.value.activeProfileId = saved.activeProfileId;
    syncDiscoverTimer(saved.settings.discoverUnmatched);
  }

  async function mutateConfig(
    mutator: (draft: AppConfig) => AppConfig | void | false,
  ): Promise<AppConfig> {
    return enqueueConfigMutation(async () => {
      const draft = cloneConfig(config.value);
      const outcome = mutator(draft);
      if (outcome === false) {
        return config.value;
      }
      const next = outcome ?? draft;
      const saved = await client.saveConfig(next);
      applyConfirmedConfig(saved);
      return saved;
    });
  }

  async function saveConfig(next: AppConfig) {
    await enqueueConfigMutation(async () => {
      const saved = await client.saveConfig(cloneConfig(next));
      applyConfirmedConfig(saved);
    });
  }

  async function restoreConfigBackup() {
    await enqueueConfigMutation(async () => {
      const restored = await client.restoreConfigBackup();
      applyConfirmedConfig(restored);
      status.value = await client.getStatus();
    });
  }

  async function upsertProxy(proxy: ProxyConfig) {
    const incoming = cloneConfig(proxy);
    await mutateConfig((next) => {
      const idx = next.proxies.findIndex((p) => p.id === incoming.id);
      if (idx >= 0) {
        next.proxies[idx] = incoming;
      } else {
        next.proxies.push(incoming);
      }
    });
  }

  async function deleteProxy(proxyId: string) {
    await mutateConfig((next) => {
      next.proxies = next.proxies.filter((p) => p.id !== proxyId);
      for (const r of next.rules) {
        if (r.proxyId === proxyId) {
          r.proxyId = next.proxies[0]?.id ?? null;
        }
      }
      for (const p of next.profiles) {
        if (p.defaultProxyId === proxyId) {
          p.defaultProxyId = next.proxies[0]?.id ?? null;
        }
      }
    });
  }

  async function reorderProxies(orderedIds: string[]) {
    const order = orderedIds.slice();
    await mutateConfig((next) => {
      const byId = new Map(next.proxies.map((p) => [p.id, p]));
      const reordered: ProxyConfig[] = [];
      for (const id of order) {
        const proxy = byId.get(id);
        if (proxy) {
          reordered.push(proxy);
          byId.delete(id);
        }
      }
      for (const remaining of byId.values()) {
        reordered.push(remaining);
      }
      next.proxies = reordered;
    });
  }

  async function upsertRule(rule: Rule) {
    const incoming = cloneConfig(rule);
    await mutateConfig((next) => {
      const idx = next.rules.findIndex((r) => r.id === incoming.id);
      if (idx >= 0) {
        next.rules[idx] = incoming;
      } else {
        next.rules.push(incoming);
      }
    });
  }

  async function deleteRule(ruleId: string) {
    await mutateConfig((next) => {
      next.rules = next.rules.filter((r) => r.id !== ruleId);
    });
  }

  async function toggleRule(ruleId: string, enabled: boolean) {
    await mutateConfig((next) => {
      const rule = next.rules.find((r) => r.id === ruleId);
      if (!rule) return false;
      rule.enabled = enabled;
    });
  }

  async function toggleRuleNetworkLock(ruleId: string, networkLock: boolean) {
    await mutateConfig((next) => {
      const rule = next.rules.find((r) => r.id === ruleId);
      if (!rule) return false;
      rule.networkLock = networkLock;
    });
  }

  async function reorderRules(orderedIds: string[]) {
    const priorityMap = new Map<string, number>();
    orderedIds.forEach((id, idx) => {
      priorityMap.set(id, (idx + 1) * 10);
    });
    await mutateConfig((next) => {
      for (const rule of next.rules) {
        const priority = priorityMap.get(rule.id);
        if (priority !== undefined) {
          rule.priority = priority;
        }
      }
    });
  }

  async function upsertProfile(profile: Profile) {
    const incoming = cloneConfig(profile);
    await mutateConfig((next) => {
      const idx = next.profiles.findIndex((p) => p.id === incoming.id);
      if (idx >= 0) {
        next.profiles[idx] = incoming;
      } else {
        next.profiles.push(incoming);
      }
    });
  }

  async function deleteProfile(profileId: string) {
    await mutateConfig((next) => {
      if (next.profiles.length <= 1) return false;
      const remaining = next.profiles.filter((p) => p.id !== profileId);
      if (remaining.length === next.profiles.length || remaining.length === 0) {
        return false;
      }
      next.profiles = remaining;
      next.rules = next.rules.filter((r) => r.profileId !== profileId);
      next.automation.wifiRules = next.automation.wifiRules.filter(
        (r) => r.profileId !== profileId,
      );
      if (
        next.activeProfileId === profileId ||
        !remaining.some((p) => p.id === next.activeProfileId)
      ) {
        next.activeProfileId = remaining[0].id;
      }
    });
  }

  async function setActiveProfile(profileId: string) {
    try {
      await enqueueConfigMutation(async () => {
        const updated = await client.setActiveProfile(profileId);
        applyConfirmedConfig(updated);
      });
    } catch {
      // errorMessage is already recorded by enqueueConfigMutation.
    }
  }

  async function updateSettings(patch: Partial<GeneralSettings>) {
    const incoming = cloneConfig(patch);
    await mutateConfig((next) => {
      next.settings = { ...next.settings, ...incoming };
    });
  }

  async function updateAutomation(
    automation:
      | AutomationConfig
      | ((current: AutomationConfig) => AutomationConfig),
  ) {
    if (typeof automation === "function") {
      await mutateConfig((next) => {
        next.automation = cloneConfig(automation(cloneConfig(next.automation)));
      });
      return;
    }
    const incoming = cloneConfig(automation);
    await mutateConfig((next) => {
      next.automation = incoming;
    });
  }

  async function exportConfigBackup(
    includePasswords: boolean,
  ): Promise<ConfigBackupExport> {
    return client.exportConfigBackup(includePasswords);
  }

  async function importConfigBackup(json: string): Promise<AppConfig> {
    return enqueueConfigMutation(async () => {
      const saved = await client.importConfigBackup(json);
      applyConfirmedConfig(saved);
      status.value = await client.getStatus();
      return saved;
    });
  }

  async function exportRulesJson(profileId: string | null): Promise<string> {
    return client.exportRulesJson(profileId);
  }

  async function importRulesJson(
    json: string,
    profileId: string,
    dryRun: boolean,
  ): Promise<RulesImportPreview> {
    if (dryRun) {
      return client.importRulesJson(json, profileId, true);
    }
    return enqueueConfigMutation(async () => {
      const res = await client.importRulesJson(json, profileId, false);
      applyConfirmedConfig(await client.getConfig());
      return res;
    });
  }

  async function refreshTrafficHistory(
    range: TrafficHistoryRange = trafficHistoryRange.value,
    profileId: string | null = trafficHistoryProfileId.value,
  ) {
    trafficHistoryRange.value = range;
    trafficHistoryProfileId.value = profileId;
    if (!isServiceConnected.value) return;
    try {
      trafficHistory.value = await client.getTrafficHistory({
        range,
        profileId,
      });
    } catch (err) {
      errorMessage.value = extractErrorMessage(err);
    }
  }

  async function clearTrafficHistory() {
    try {
      await client.clearTrafficHistory();
      await refreshTrafficHistory();
    } catch (err) {
      errorMessage.value = extractErrorMessage(err);
    }
  }

  async function refreshCurrentWifi() {
    if (!isServiceConnected.value) return;
    try {
      currentWifi.value = await client.getCurrentWifi();
    } catch {
      // Keep previous Wi-Fi info on transient errors.
    }
  }

  async function refreshCoexistenceConflicts() {
    if (!isServiceConnected.value) return;
    try {
      const conflicts = await client.getCoexistenceConflicts();
      coexistenceConflicts.value = conflicts.filter((c) => !c.dismissed);
    } catch {
      // Ignore transient errors.
    }
  }

  async function dismissCoexistenceConflict(conflictId: string) {
    try {
      await client.dismissCoexistenceConflict(conflictId);
      coexistenceConflicts.value = coexistenceConflicts.value.filter(
        (c) => c.id !== conflictId,
      );
    } catch (err) {
      errorMessage.value = extractErrorMessage(err);
    }
  }

  async function collectDiagnosticBundle(
    outputPath: string | null = null,
  ): Promise<DiagnosticBundleSummary> {
    return client.collectDiagnosticBundle(outputPath);
  }

  async function testProxy(proxyId: string) {
    testingProxyIds.value[proxyId] = true;
    try {
      const res = await client.testProxy(proxyId);
      proxyTestResults.value[proxyId] = res;
    } catch (err) {
      proxyTestResults.value[proxyId] = {
        proxyId,
        reachable: false,
        latencyMs: null,
        error: extractErrorMessage(err),
        checkedAtMs: Date.now(),
        stale: false,
      };
    } finally {
      testingProxyIds.value[proxyId] = false;
    }
  }

  async function testAllProxies() {
    await Promise.all(config.value.proxies.map((p) => testProxy(p.id)));
  }

  async function refreshProcesses() {
    try {
      runningProcesses.value = await client.listRunningProcesses();
    } catch (err) {
      errorMessage.value = extractErrorMessage(err);
    }
  }

  async function refreshNetworkInterfaces() {
    try {
      networkInterfaces.value = await client.listNetworkInterfaces();
    } catch {
      // Keep existing list on transient RPC failures; "自动" remains available.
    }
  }

  async function clearConnections() {
    try {
      await client.clearConnections();
      connections.value = [];
    } catch (err) {
      errorMessage.value = extractErrorMessage(err);
    }
  }

  async function refreshConnections() {
    if (!isServiceConnected.value) return;
    try {
      connections.value = await client.getConnections(true, 150);
    } catch (err) {
      errorMessage.value = extractErrorMessage(err);
    }
  }

  async function refreshActivityLogs() {
    if (!isServiceConnected.value) return;
    try {
      activityLogs.value = await client.getActivityLogs(120);
    } catch (err) {
      errorMessage.value = extractErrorMessage(err);
    }
  }

  async function clearActivityLogs() {
    try {
      await client.clearActivityLogs();
      activityLogs.value = [];
    } catch (err) {
      errorMessage.value = extractErrorMessage(err);
    }
  }

  function openQuickAddRule(prefill?: { name: string; path: string }) {
    quickAddRulePrefill.value = prefill ?? null;
    quickAddRuleOpen.value = true;
  }

  return {
    isTauriEnv,
    mockMode,
    activeRoute,
    pipeState,
    documentHidden,
    discoverRemainingSecs,
    discoverAutoOffNotice,
    isServiceConnected,
    status,
    stats,
    config,
    activeProfile,
    activeProfileRules,
    connections,
    activityLogs,
    runningProcesses,
    networkInterfaces,
    proxyTestResults,
    proxyHealthMap,
    ruleLastMatchedMap,
    speedHistory,
    currentWifi,
    coexistenceConflicts,
    trafficHistory,
    trafficHistoryRange,
    trafficHistoryProfileId,
    busyEngine,
    busySaving,
    testingProxyIds,
    errorMessage,
    quickAddProxyOpen,
    quickAddRuleOpen,
    quickAddRulePrefill,
    quickAddProfileOpen,
    init,
    hydrateSnapshot,
    setDocumentHidden,
    setMockMode,
    reconnectService,
    toggleEngine,
    mutateConfig,
    saveConfig,
    restoreConfigBackup,
    upsertProxy,
    deleteProxy,
    reorderProxies,
    upsertRule,
    deleteRule,
    toggleRule,
    toggleRuleNetworkLock,
    reorderRules,
    upsertProfile,
    deleteProfile,
    setActiveProfile,
    updateSettings,
    updateAutomation,
    exportConfigBackup,
    importConfigBackup,
    exportRulesJson,
    importRulesJson,
    refreshTrafficHistory,
    clearTrafficHistory,
    refreshCurrentWifi,
    refreshCoexistenceConflicts,
    dismissCoexistenceConflict,
    collectDiagnosticBundle,
    testProxy,
    testAllProxies,
    refreshProcesses,
    refreshNetworkInterfaces,
    refreshConnections,
    clearConnections,
    refreshActivityLogs,
    clearActivityLogs,
    openQuickAddRule,
  };
});

function cloneConfig<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function extractErrorMessage(err: unknown): string {
  if (typeof err === "string") return err;
  if (err && typeof err === "object") {
    if ("message" in err && typeof err.message === "string") {
      return err.message;
    }
    return JSON.stringify(err);
  }
  return "Unknown IPC error";
}
