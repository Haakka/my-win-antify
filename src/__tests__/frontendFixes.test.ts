import { createPinia, setActivePinia } from "pinia";
import { effectScope, computed } from "vue";
import { setCoreClientOverride, type CoreEventCallbacks } from "@/api/coreClient";
import { MockCoreClient } from "@/api/mockClient";
import {
  MISSING_ICON_TTL_MS,
  configureAppIconsForTest,
  getCachedAppIcon,
  invalidateMissingAppIcons,
  requestAppIcon,
  resetAppIconsForTest,
} from "@/composables/useAppIcons";
import { enUS } from "@/i18n/en-US";
import { zhCN } from "@/i18n/zh-CN";
import { useAppStore } from "@/stores/app";
import type { AppConfig, Profile, ProxyConfig, Rule } from "@/types";

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) {
    throw new Error(`Assertion failed: ${message}`);
  }
}

function assertEqual<T>(actual: T, expected: T, label: string): void {
  const a = JSON.stringify(actual);
  const b = JSON.stringify(expected);
  if (a !== b) {
    throw new Error(`Assertion failed (${label}): expected ${b}, got ${a}`);
  }
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function flushMicrotasks(rounds = 6): Promise<void> {
  for (let i = 0; i < rounds; i += 1) {
    await Promise.resolve();
  }
}

class ControlledMockClient extends MockCoreClient {
  public savedSnapshots: AppConfig[] = [];
  private testCallbacks: CoreEventCallbacks | null = null;
  private handlers: Array<
    (config: AppConfig, baseSave: (cfg: AppConfig) => Promise<AppConfig>) => Promise<AppConfig>
  > = [];

  override async subscribe(callbacks: CoreEventCallbacks): Promise<() => void> {
    this.testCallbacks = callbacks;
    callbacks.onPipeState("connected");
    callbacks.onStatusChanged(await this.getStatus());
    return () => {
      this.testCallbacks = null;
    };
  }

  queueSaveHandler(
    handler: (
      config: AppConfig,
      baseSave: (cfg: AppConfig) => Promise<AppConfig>,
    ) => Promise<AppConfig>,
  ): void {
    this.handlers.push(handler);
  }

  override async saveConfig(config: AppConfig): Promise<AppConfig> {
    this.savedSnapshots.push(JSON.parse(JSON.stringify(config)) as AppConfig);
    const handler = this.handlers.shift();
    const saved = handler
      ? await handler(config, (cfg) => super.saveConfig(cfg))
      : await super.saveConfig(config);
    this.testCallbacks?.onConfigChanged(JSON.parse(JSON.stringify(saved)) as AppConfig);
    return saved;
  }
}

async function createTestStore(client: ControlledMockClient) {
  setActivePinia(createPinia());
  setCoreClientOverride(client);
  const store = useAppStore();
  await store.init();
  return store;
}

async function testItem8ConsecutiveDelayedSavesPreserveBothFields() {
  const client = new ControlledMockClient();
  const store = await createTestStore(client);

  const firstGate = deferred<void>();
  client.queueSaveHandler(async (cfg, baseSave) => {
    await firstGate.promise;
    return baseSave(cfg);
  });

  const targetRuleId = store.config.rules[0]?.id;
  assert(targetRuleId, "mock config should contain at least one rule");
  const initialRuleEnabled = store.config.rules[0].enabled;

  const p1 = store.updateSettings({ language: "en-US" });
  const p2 = store.updateSettings({ theme: "dark" });
  const p3 = store.toggleRule(targetRuleId, !initialRuleEnabled);
  const p4 = store.updateAutomation((current) => ({
    ...current,
    enabled: !current.enabled,
  }));

  await flushMicrotasks();
  assertEqual(store.busySaving, true, "busySaving while first RPC is pending");
  assertEqual(
    client.savedSnapshots.length,
    1,
    "only first saveConfig RPC should be in flight before it resolves",
  );
  assertEqual(
    client.savedSnapshots[0].settings.language,
    "en-US",
    "first snapshot applies language change",
  );
  assertEqual(
    client.savedSnapshots[0].settings.theme,
    "light",
    "first snapshot does not yet include second edit",
  );

  firstGate.resolve();
  await Promise.all([p1, p2, p3, p4]);

  assertEqual(client.savedSnapshots.length, 4, "all four queued mutations execute");
  assertEqual(store.busySaving, false, "busySaving clears after queue drains");
  assertEqual(store.config.settings.language, "en-US", "first field preserved");
  assertEqual(store.config.settings.theme, "dark", "second field preserved");
  assertEqual(
    store.config.rules.find((r) => r.id === targetRuleId)?.enabled,
    !initialRuleEnabled,
    "rule toggle preserved",
  );
  assertEqual(store.config.automation.enabled, true, "automation toggle preserved");

  const persisted = await client.getConfig();
  assertEqual(persisted.settings.language, "en-US", "persisted language");
  assertEqual(persisted.settings.theme, "dark", "persisted theme");
}

async function testItem8FailureDoesNotBlockSubsequentQueuedOperations() {
  const client = new ControlledMockClient();
  const store = await createTestStore(client);

  const failGate = deferred<void>();
  client.queueSaveHandler(async () => {
    await failGate.promise;
    throw { code: "internal", message: "Simulated transient pipe error" };
  });

  const pFail = store.updateSettings({ language: "en-US" });
  const pFollowUp = store.updateSettings({ bypassLan: false });

  const initialProxyIds = store.config.proxies.map((p) => p.id);
  const reversedProxyIds = initialProxyIds.slice().reverse();
  const pReorder = store.reorderProxies(reversedProxyIds);

  await flushMicrotasks();
  assertEqual(client.savedSnapshots.length, 1, "subsequent saves wait for failed save");

  failGate.resolve();

  let caughtError: unknown = null;
  try {
    await pFail;
  } catch (err) {
    caughtError = err;
  }
  assert(caughtError !== null, "first save should reject to its caller");

  await Promise.all([pFollowUp, pReorder]);

  assertEqual(store.busySaving, false, "busySaving resets after recovery");
  assertEqual(store.errorMessage, null, "errorMessage clears once later save succeeds");
  assertEqual(
    store.config.settings.language,
    "zh-CN",
    "failed language edit must not leak into confirmed state",
  );
  assertEqual(
    store.config.settings.bypassLan,
    false,
    "follow-up setting save succeeds after earlier failure",
  );
  assertEqual(
    store.config.proxies.map((p: ProxyConfig) => p.id),
    reversedProxyIds,
    "queued reorderProxies succeeds after earlier failure",
  );
}

async function testItem9DeleteProfileCleansWifiRulesAndSelectsValidActiveProfile() {
  const client = new ControlledMockClient();
  const store = await createTestStore(client);

  const workProfile: Profile = {
    id: "work",
    name: "Work",
    defaultAction: "direct",
    defaultProxyId: null,
  };
  const travelProfile: Profile = {
    id: "travel",
    name: "Travel",
    defaultAction: "direct",
    defaultProxyId: null,
  };
  await store.upsertProfile(workProfile);
  await store.upsertProfile(travelProfile);
  await store.updateAutomation(() => ({
    enabled: true,
    wifiRules: [
      {
        id: "wifi-work-on",
        ssid: "Corp-5G",
        profileId: "work",
        enabled: true,
      },
      {
        id: "wifi-work-off",
        ssid: "Corp-Guest",
        profileId: "work",
        enabled: false,
      },
      {
        id: "wifi-travel-on",
        ssid: "Hotel-WiFi",
        profileId: "travel",
        enabled: true,
      },
    ],
  }));

  const workRule: Rule = {
    id: "rule-work-only",
    profileId: "work",
    enabled: true,
    name: "Work App",
    matcher: { kind: "processName", name: "work.exe", includeChildren: true },
    action: "direct",
    proxyId: null,
    networkLock: false,
    priority: 10,
    targetHosts: [],
    targetPorts: [],
  };
  await store.upsertRule(workRule);
  await store.setActiveProfile("work");
  assertEqual(store.config.activeProfileId, "work", "work profile is active before delete");

  const savesBefore = client.savedSnapshots.length;
  await store.deleteProfile("work");

  assertEqual(
    client.savedSnapshots.length,
    savesBefore + 1,
    "deleteProfile commits cleanup in a single SaveConfig RPC",
  );
  assert(
    !store.config.profiles.some((p) => p.id === "work"),
    "deleted profile removed",
  );
  assert(
    !store.config.rules.some((r) => r.profileId === "work"),
    "rules referencing deleted profile removed",
  );
  assertEqual(
    store.config.automation.wifiRules.map((r) => r.id),
    ["wifi-travel-on"],
    "both enabled and disabled wifiRules for deleted profile removed while other profile rules stay",
  );
  assertEqual(store.config.automation.enabled, true, "automation remains enabled");
  assert(
    store.config.profiles.some((p) => p.id === store.config.activeProfileId),
    "activeProfileId updated to an existing remaining profile",
  );
  assertEqual(
    store.status.activeProfileId,
    store.config.activeProfileId,
    "status.activeProfileId synced with new active profile",
  );

  // Deleting all but one profile still preserves the last remaining profile.
  await store.deleteProfile("travel");
  assertEqual(store.config.profiles.length, 1, "one profile left");
  const savesAtOne = client.savedSnapshots.length;
  await store.deleteProfile(store.config.profiles[0].id);
  assertEqual(
    client.savedSnapshots.length,
    savesAtOne,
    "deleting last remaining profile is a no-op",
  );
}

async function testItem10IconRetryTtlBatchingDedupAndReopenInvalidation() {
  resetAppIconsForTest();
  let now = 1_000;
  const calls: string[][] = [];
  const firstBatchGate = deferred<Record<string, string | null>>();
  let callIndex = 0;

  configureAppIconsForTest({
    now: () => now,
    fetcher: async (targets) => {
      calls.push(targets.slice());
      callIndex += 1;
      if (callIndex === 1) {
        return firstBatchGate.promise;
      }
      const out: Record<string, string | null> = {};
      for (const t of targets) {
        out[t] = `data:image/png;base64,RECOVERED_${t}`;
      }
      return out;
    },
  });

  const scope = effectScope();
  const reactiveToolIcon = scope.run(() =>
    computed(() => getCachedAppIcon("C:\\Apps\\Tool.exe") ?? null),
  )!;

  // Same-tick batching + duplicate/case-variant deduplication
  requestAppIcon("C:\\Apps\\Tool.exe");
  requestAppIcon("\"c:\\apps\\tool.exe\"");
  requestAppIcon("C:\\Apps\\Present.exe");
  await flushMicrotasks();

  assertEqual(calls.length, 1, "same-tick requests are batched into one IPC call");
  assertEqual(
    calls[0],
    ["C:\\Apps\\Tool.exe", "C:\\Apps\\Present.exe"],
    "batched call deduplicates normalized keys",
  );

  // In-flight deduplication while first IPC is pending
  requestAppIcon("C:\\Apps\\Tool.exe");
  requestAppIcon("C:\\Apps\\Present.exe");
  await flushMicrotasks();
  assertEqual(calls.length, 1, "in-flight requests do not trigger duplicate IPC");

  firstBatchGate.resolve({
    "C:\\Apps\\Tool.exe": null,
    "C:\\Apps\\Present.exe": "data:image/png;base64,PRESENT",
  });
  await flushMicrotasks();

  assertEqual(reactiveToolIcon.value, null, "missing icon initially resolves to null");
  assertEqual(
    getCachedAppIcon("C:\\Apps\\Present.exe"),
    "data:image/png;base64,PRESENT",
    "valid icon cached",
  );

  // Repeated renders / re-requests within TTL do NOT spam IPC
  now += MISSING_ICON_TTL_MS - 1_000;
  for (let i = 0; i < 5; i += 1) {
    void reactiveToolIcon.value;
    requestAppIcon("C:\\Apps\\Tool.exe");
  }
  await flushMicrotasks();
  assertEqual(calls.length, 1, "no IPC triggered while null entry is within TTL");

  // After TTL expires, missing target retries while valid icon remains cached
  now += 1_001;
  requestAppIcon("C:\\Apps\\Tool.exe");
  requestAppIcon("C:\\Apps\\Present.exe");
  await flushMicrotasks();

  assertEqual(calls.length, 2, "expired null entry triggers retry IPC");
  assertEqual(
    calls[1],
    ["C:\\Apps\\Tool.exe"],
    "only missing target is refetched; valid cached icon is skipped",
  );
  assertEqual(
    reactiveToolIcon.value,
    "data:image/png;base64,RECOVERED_C:\\Apps\\Tool.exe",
    "reactive UI binding recovers to valid icon",
  );

  // Once valid, advancing time further does NOT re-trigger IPC
  now += MISSING_ICON_TTL_MS * 10;
  requestAppIcon("C:\\Apps\\Tool.exe");
  await flushMicrotasks();
  assertEqual(calls.length, 2, "recovered valid icon stays permanently cached");

  // Page reopen invalidation retries a fresh null immediately without waiting for TTL
  resetAppIconsForTest();
  now = 50_000;
  const reopenCalls: string[][] = [];
  let reopenAttempt = 0;
  configureAppIconsForTest({
    now: () => now,
    fetcher: async (targets): Promise<Record<string, string | null>> => {
      reopenCalls.push(targets.slice());
      reopenAttempt += 1;
      if (reopenAttempt === 1) {
        return {
          "C:\\Apps\\Late.exe": null,
          "C:\\Apps\\Cached.exe": "data:image/png;base64,CACHED",
        };
      }
      return {
        "C:\\Apps\\Late.exe": "data:image/png;base64,LATE_READY",
      };
    },
  });

  requestAppIcon("C:\\Apps\\Late.exe");
  requestAppIcon("C:\\Apps\\Cached.exe");
  await flushMicrotasks();
  assertEqual(reopenCalls.length, 1, "initial reopen test fetch");
  assertEqual(getCachedAppIcon("C:\\Apps\\Late.exe"), null, "initially null");

  invalidateMissingAppIcons();
  requestAppIcon("C:\\Apps\\Late.exe");
  requestAppIcon("C:\\Apps\\Cached.exe");
  await flushMicrotasks();

  assertEqual(reopenCalls.length, 2, "invalidateMissingAppIcons forces immediate retry");
  assertEqual(
    reopenCalls[1],
    ["C:\\Apps\\Late.exe"],
    "page reopen invalidation only retries missing entries",
  );
  assertEqual(
    getCachedAppIcon("C:\\Apps\\Late.exe"),
    "data:image/png;base64,LATE_READY",
    "missing icon recovered on page reopen",
  );

  scope.stop();
  resetAppIconsForTest();
}

async function testItem11LanI18nCopyMatchesTruthTable() {
  assert(
    zhCN.settings.bypassLanDesc.includes("可访问私有网络") &&
      zhCN.settings.bypassLanDesc.includes("拦截规则"),
    "zh-CN bypassLanDesc documents node override and Block precedence",
  );
  assert(
    enUS.settings.bypassLanDesc.includes("Allow Private LAN") &&
      enUS.settings.bypassLanDesc.includes("Block"),
    "en-US bypassLanDesc documents node override and Block precedence",
  );
  assert(
    zhCN.proxyModal.allowLanHelp.includes("绕过局域网地址"),
    "zh-CN allowLanHelp documents interaction with global bypassLan",
  );
  assert(
    enUS.proxyModal.allowLanHelp.includes("Bypass LAN Addresses"),
    "en-US allowLanHelp documents interaction with global bypassLan",
  );
}

const tests: Array<[string, () => Promise<void>]> = [
  [
    "Item 8: consecutive delayed saves preserve all modified fields",
    testItem8ConsecutiveDelayedSavesPreserveBothFields,
  ],
  [
    "Item 8: failed save does not stall subsequent queued mutations",
    testItem8FailureDoesNotBlockSubsequentQueuedOperations,
  ],
  [
    "Item 9: deleteProfile removes enabled/disabled wifiRules and updates activeProfileId",
    testItem9DeleteProfileCleansWifiRulesAndSelectsValidActiveProfile,
  ],
  [
    "Item 10: app icon cache retries missing entries after TTL or reopen while preserving batching/dedup",
    testItem10IconRetryTtlBatchingDedupAndReopenInvalidation,
  ],
  [
    "Item 11: LAN i18n copy aligns with bypassLan x allowLan truth table",
    testItem11LanI18nCopyMatchesTruthTable,
  ],
];

async function runAll() {
  let passed = 0;
  try {
    for (const [name, fn] of tests) {
      await fn();
      passed += 1;
      console.log(`PASS: ${name}`);
    }
  } finally {
    setCoreClientOverride(null);
    resetAppIconsForTest();
  }
  console.log(`\nFrontend regression tests: ${passed}/${tests.length} passed.`);
}

void runAll().catch((err) => {
  console.error("FAIL:", err);
  throw err;
});
