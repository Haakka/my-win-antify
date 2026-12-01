use std::{
    collections::{HashMap, HashSet},
    io,
    net::{Ipv4Addr, SocketAddrV4, SocketAddrV6},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, RwLock,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use shared::{IpcError, IpcErrorCode, LogCategory, LogLevel, ProxyProtocol, RuleAction};
use tokio::{net::TcpListener, sync::watch, task::JoinHandle as Task};

use crate::{
    config::{is_private_or_lan_v4, is_private_or_lan_v6, Policy},
    packet::{parse_dns_query_name, FlowKey, Packet, PacketV6, UdpPacket},
    process::{self, proxy_allows_lan, Decision, Process, ProcessCache},
    relay::{self, Mapping, NatKey, NatTable},
    targets::BypassHosts,
    telemetry::Telemetry,
    udp,
    windivert::{self, Address, Divert, Driver},
};

pub(crate) type CurrentPolicy = Arc<RwLock<Arc<Policy>>>;

pub(crate) struct Engine {
    flow: Arc<Divert>,
    network: Arc<Divert>,
    threads: Vec<JoinHandle<()>>,
    relay: Task<io::Result<()>>,
    udp_task: Task<()>,
    shutdown: watch::Sender<bool>,
    shared: Arc<Runtime>,
}

impl Engine {
    pub async fn start(policy: CurrentPolicy, telemetry: Arc<Telemetry>) -> Result<Self, IpcError> {
        let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))
            .await
            .map_err(internal)?;
        let relay_port = listener.local_addr().map_err(internal)?.port();
        let driver = Driver::load().map_err(driver_error)?;
        let flow = Arc::new(
            driver
                .open(
                    windivert::FLOW_FILTER,
                    windivert::FLOW,
                    windivert::FLOW_FLAGS,
                )
                .map_err(driver_error)?,
        );
        let network = Arc::new(
            driver
                .open(windivert::NETWORK_FILTER, windivert::NETWORK, 0)
                .map_err(driver_error)?,
        );
        let (udp, udp_task) = udp::Relay::start(Arc::downgrade(&network), Arc::clone(&telemetry));
        let shared = Arc::new(Runtime {
            pid: std::process::id(),
            policy,
            telemetry,
            flows: Mutex::new(FlowTable::default()),
            processes: Mutex::new(ProcessCache::default()),
            logged_proxy_pids: Mutex::new(HashSet::new()),
            nat: Arc::new(NatTable::default()),
            udp,
            udp_owners: Mutex::new(HashMap::new()),
            relay_port,
            stopping: AtomicBool::new(false),
            failure: Mutex::new(None),
        });
        let proxies = shared
            .processes
            .lock()
            .unwrap()
            .active_local_proxy_processes(&shared.policy().local_proxy_ports);
        for process in &proxies {
            shared.log_bypassed_proxy(process);
        }
        let (shutdown, cancel) = watch::channel(false);
        let relay = tokio::spawn(relay::run(
            listener,
            Arc::clone(&shared.nat),
            Arc::clone(&shared.telemetry),
            cancel,
        ));
        let mut engine = Self {
            flow,
            network,
            threads: Vec::new(),
            relay,
            udp_task,
            shutdown,
            shared,
        };
        engine.worker(
            "windivert-flow",
            Arc::clone(&engine.flow),
            Runtime::receive_flows,
        )?;
        engine.worker(
            "windivert-network",
            Arc::clone(&engine.network),
            Runtime::receive_packets,
        )?;
        Ok(engine)
    }

    fn worker(
        &mut self,
        name: &'static str,
        handle: Arc<Divert>,
        run: fn(&Runtime, &Divert) -> io::Result<()>,
    ) -> Result<(), IpcError> {
        let runtime = Arc::clone(&self.shared);
        let flow = Arc::clone(&self.flow);
        let network = Arc::clone(&self.network);
        let task = thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                if let Err(error) = run(&runtime, &handle) {
                    if !runtime.stopping.swap(true, Ordering::AcqRel) {
                        *runtime.failure.lock().unwrap() = Some(format!("{name}: {error}"));
                        network.stop_receiving();
                        flow.stop_receiving();
                    }
                }
            })
            .map_err(internal)?;
        self.threads.push(task);
        Ok(())
    }

    pub fn on_policy_updated(&self, new_policy: Arc<Policy>) {
        self.shared.on_policy_updated(new_policy);
    }

    pub fn maintain(&self) -> Option<String> {
        if let Some(error) = self.shared.failure.lock().unwrap().clone() {
            return Some(error);
        }
        if self.relay.is_finished() {
            return Some("Transparent relay listener exited".into());
        }
        if self.udp_task.is_finished() {
            return Some("Transparent UDP dispatcher exited".into());
        }
        if self.threads.iter().any(JoinHandle::is_finished) {
            return Some("WinDivert worker exited".into());
        }
        self.shared.expire();
        None
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.shared.stopping.store(true, Ordering::Release);
        self.shutdown.send_replace(true);
        self.shared.udp.reset();
        self.udp_task.abort();
        self.network.stop_receiving();
        self.flow.stop_receiving();
        {
            // Wait for any in-progress route selection to finish before clearing NAT.
            let _flows = self.shared.flows.lock().unwrap();
            self.shared.nat.clear();
        }
        self.relay.abort();
        for thread in self.threads.drain(..) {
            if thread.join().is_err() {
                tracing::error!("WinDivert worker panicked");
            }
        }
        self.shared.telemetry.finish_all();
    }
}

fn ipv6_action(policy: &Policy, lineage: &[Process], remote: SocketAddrV6) -> RuleAction {
    let decision = policy.rules.decide_ipv6(lineage, remote.port());
    if policy.config.settings.bypass_lan
        && decision.action == RuleAction::Proxy
        && is_private_or_lan_v6(*remote.ip())
        && !proxy_allows_lan(&decision)
    {
        RuleAction::Direct
    } else {
        decision.action
    }
}

fn internal(error: io::Error) -> IpcError {
    IpcError::new(IpcErrorCode::Internal, error.to_string())
}

fn driver_error(error: io::Error) -> IpcError {
    let code = if error.kind() == io::ErrorKind::PermissionDenied {
        IpcErrorCode::AccessDenied
    } else {
        IpcErrorCode::DriverUnavailable
    };
    IpcError::new(code, format!("WinDivert: {error}"))
}

struct Runtime {
    pid: u32,
    policy: CurrentPolicy,
    telemetry: Arc<Telemetry>,
    flows: Mutex<FlowTable>,
    processes: Mutex<ProcessCache>,
    logged_proxy_pids: Mutex<HashSet<u32>>,
    nat: Arc<NatTable>,
    udp: udp::Relay,
    udp_owners: Mutex<HashMap<FlowKey, (u32, u64)>>,
    relay_port: u16,
    stopping: AtomicBool,
    failure: Mutex<Option<String>>,
}

#[derive(Default)]
struct FlowTable {
    active: HashMap<FlowKey, Flow>,
    retired_relays: HashMap<FlowKey, RetiredRelay>,
}

struct RetiredRelay {
    initial_seq: Option<u32>,
    endpoint: Option<u64>,
    since: Instant,
}

struct Flow {
    decision: Decision,
    owner: Process,
    bypass: bool,
    endpoint: Option<u64>,
    route: Option<Route>,
    initial_seq: Option<u32>,
    last_packet: Instant,
}

#[derive(Clone, Copy)]
enum Route {
    Pass,
    Direct(u64),
    Relay(u64),
    Block,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RouteKind {
    Pass,
    Direct,
    Relay,
    Block,
}

/// Pure routing plan for one flow. Policy updates compare the old and new plan to
/// decide whether the live connection must be retired.
#[derive(Clone, PartialEq, Eq)]
struct PlannedRoute {
    kind: RouteKind,
    decision: Decision,
    bypass_hosts: Option<Arc<BypassHosts>>,
    lan_bypass: bool,
    reason: Option<&'static str>,
}

/// Everything needed to compute a flow's route: the owner that rules match, the
/// decision captured when the flow appeared, and whether a SYN was observed.
struct FlowRouteInput<'a> {
    owner: &'a Process,
    bypass: bool,
    decision: Decision,
    initial_seq: Option<u32>,
}

/// Pure UDP routing plan: bypassHosts, DirectInterface, the LAN policy and the
/// upstream's datagram capabilities decide the final action before telemetry or the
/// relay session is touched.
struct UdpPlan {
    decision: Decision,
    reason: Option<&'static str>,
    code: Option<&'static str>,
    path: Option<udp::Path>,
}

fn plan_udp_route(
    policy: &Policy,
    mut decision: Decision,
    remote: SocketAddrV4,
    dns: bool,
    domain: Option<&str>,
) -> UdpPlan {
    let mut reason = None;
    let mut code = None;
    let mut path = None;
    if decision.action == RuleAction::Proxy {
        let ip = *remote.ip();
        if policy
            .bypass_hosts
            .as_ref()
            .is_some_and(|hosts| hosts.matches(ip, domain))
        {
            reason = Some("Bypassed via bypassHosts");
        } else if policy.config.settings.bypass_lan
            && is_private_or_lan_v4(ip)
            && !proxy_allows_lan(&decision)
        {
            reason = Some("Private LAN fallback (allowLan=false)");
        } else if decision
            .proxy
            .as_ref()
            .is_some_and(|proxy| proxy.protocol == ProxyProtocol::DirectInterface)
        {
            // DirectInterface keeps the proxy decision but forwards the datagram
            // through a socket bound to the selected interface.
            path = Some(udp::Path::DirectInterface);
        } else if let Some(proxy) = &decision.proxy {
            let supports_udp = proxy.protocol == ProxyProtocol::Socks5 && proxy.udp_relay;
            if supports_udp {
                path = Some(udp::Path::Associate);
            } else if dns {
                path = Some(udp::Path::DnsTcp);
                reason = Some("DNS-over-TCP via proxy");
            } else if proxy.fallback_direct && !decision.network_lock {
                reason = Some("Fallback direct after proxy failure");
                code = Some("protocol_error");
            }
        }
        if reason.is_some() && path.is_none() {
            decision.use_direct();
        }
    }
    UdpPlan {
        decision,
        reason,
        code,
        path,
    }
}

impl Flow {
    fn new(owner: Process, decision: Decision, bypass: bool, endpoint: Option<u64>) -> Self {
        Self {
            decision,
            owner,
            bypass,
            endpoint,
            route: None,
            initial_seq: None,
            last_packet: Instant::now(),
        }
    }
}

impl Runtime {
    fn policy(&self) -> Arc<Policy> {
        Arc::clone(&self.policy.read().unwrap())
    }

    fn on_policy_updated(&self, new_policy: Arc<Policy>) {
        let previous = self.policy();
        if previous.routing_equivalent(&new_policy) {
            // Display, logging and automation settings cannot change how packets are
            // routed, so every live relay and NAT mapping keeps running.
            *self.policy.write().unwrap() = new_policy;
            return;
        }
        let mut flows = self.flows.lock().unwrap();
        let FlowTable {
            active,
            retired_relays,
        } = &mut *flows;
        let mut retired = Vec::new();
        for (&key, flow) in active.iter() {
            // Re-evaluate the flow exactly like a new SYN would, including the domain
            // the relay already sniffed and its final rule/proxy/upstream.
            let domain = self.nat.domain(NatKey::from_flow(key));
            let old_plan = self.plan_route(
                key,
                FlowRouteInput {
                    owner: &flow.owner,
                    bypass: flow.bypass,
                    decision: flow.decision.clone(),
                    initial_seq: flow.initial_seq,
                },
                &previous,
                domain.as_deref(),
            );
            let (owner, decision, bypass) = self.classify(flow.owner.pid, key.remote, &new_policy);
            let new_plan = self.plan_route(
                key,
                FlowRouteInput {
                    owner: &owner,
                    bypass,
                    decision,
                    initial_seq: flow.initial_seq,
                },
                &new_policy,
                domain.as_deref(),
            );
            if old_plan != new_plan {
                retired.push(key);
            }
        }
        for key in retired {
            if let Some(flow) = active.remove(&key) {
                if matches!(flow.route, Some(Route::Relay(_))) {
                    // Retire the reflected socket. Only a fresh SYN can reuse its tuple.
                    retired_relays.insert(
                        key,
                        RetiredRelay {
                            initial_seq: flow.initial_seq,
                            endpoint: flow.endpoint,
                            since: Instant::now(),
                        },
                    );
                }
                self.finish(key, flow.route);
            }
        }
        // Keep mappings of surviving relay flows; drop the rest, including mappings
        // whose flow is no longer in the table.
        let live: HashSet<_> = active
            .iter()
            .filter(|(_, flow)| matches!(flow.route, Some(Route::Relay(_))))
            .map(|(&key, _)| key)
            .collect();
        for id in self
            .nat
            .remove_unless(|mapping| live.contains(&mapping.flow))
        {
            self.telemetry.finish(id, None);
        }
        let mut policy = self.policy.write().unwrap();
        self.udp.reset();
        *policy = new_policy;
    }

    fn log_bypassed_proxy(&self, process: &Process) {
        let first_match = self.logged_proxy_pids.lock().unwrap().insert(process.pid);
        if first_match {
            self.telemetry.log(
                LogLevel::Info,
                LogCategory::Service,
                "Auto-bypassed local proxy process",
                Some(format!("{} (PID {})", process.name, process.pid)),
            );
        }
    }

    fn lineage_with_proxy(&self, pid: u32, policy: &Policy) -> (Vec<Process>, Option<Process>) {
        let mut processes = self.processes.lock().unwrap();
        let lineage = processes.lineage(pid);
        let proxy = processes.local_proxy_match(&lineage, &policy.local_proxy_ports);
        (lineage, proxy)
    }

    fn classify(
        &self,
        pid: u32,
        remote: SocketAddrV4,
        policy: &Policy,
    ) -> (Process, Decision, bool) {
        self.classify_matching(pid, policy, |lineage| policy.rules.decide(lineage, remote))
    }

    fn classify_matching(
        &self,
        pid: u32,
        policy: &Policy,
        decide: impl FnOnce(&[Process]) -> Decision,
    ) -> (Process, Decision, bool) {
        if pid == 0 || pid == self.pid {
            return (Process::unknown(pid), Decision::direct(), true);
        }
        let (lineage, proxy) = self.lineage_with_proxy(pid, policy);
        let owner = lineage
            .first()
            .cloned()
            .unwrap_or_else(|| Process::unknown(pid));
        if let Some(proxy) = proxy {
            self.log_bypassed_proxy(&proxy);
            return (owner, Decision::direct(), true);
        }
        (owner, decide(&lineage), false)
    }

    fn receive_flows(&self, handle: &Divert) -> io::Result<()> {
        while !self.stopping.load(Ordering::Acquire) {
            let (_, address) = handle.recv(&mut [])?;
            let event = address.flow();
            let key = FlowKey {
                local: SocketAddrV4::new(Ipv4Addr::from(event.local_addr[0]), event.local_port),
                remote: SocketAddrV4::new(Ipv4Addr::from(event.remote_addr[0]), event.remote_port),
            };
            if event.protocol == 17 {
                const OWNER_CACHE_LIMIT: usize = 16_384;
                let mut owners = self.udp_owners.lock().unwrap();
                match address.event() {
                    windivert::FLOW_ESTABLISHED => {
                        if owners.len() >= OWNER_CACHE_LIMIT {
                            owners.clear(); // Misses use GetExtendedUdpTable.
                        }
                        owners.insert(key, (event.process_id, event.endpoint_id));
                    }
                    windivert::FLOW_DELETED
                        if owners
                            .get(&key)
                            .is_some_and(|&(_, id)| id == event.endpoint_id) =>
                    {
                        owners.remove(&key);
                    }
                    _ => {}
                }
                continue;
            }
            match address.event() {
                windivert::FLOW_ESTABLISHED => {
                    // Preserve the route already selected on SYN, including direct connections.
                    let mut flows = self.flows.lock().unwrap();
                    if flows.retired_relays.contains_key(&key) {
                        continue;
                    }
                    if let Some(existing) = flows.active.get_mut(&key).filter(|flow| {
                        flow.owner.pid == event.process_id
                            && flow.endpoint.is_none_or(|id| id == event.endpoint_id)
                    }) {
                        existing.endpoint = Some(event.endpoint_id);
                    } else {
                        let (owner, decision, bypass) =
                            self.classify(event.process_id, key.remote, &self.policy());
                        let flow = Flow::new(owner, decision, bypass, Some(event.endpoint_id));
                        if let Some(old) = flows.active.insert(key, flow) {
                            self.finish(key, old.route);
                        }
                    }
                }
                windivert::FLOW_DELETED => {
                    let mut flows = self.flows.lock().unwrap();
                    if flows
                        .retired_relays
                        .get(&key)
                        .is_some_and(|relay| relay.endpoint == Some(event.endpoint_id))
                    {
                        flows.retired_relays.remove(&key);
                    }
                    if flows
                        .active
                        .get(&key)
                        .is_some_and(|flow| flow.endpoint == Some(event.endpoint_id))
                    {
                        let old = flows.active.remove(&key).unwrap();
                        self.finish(key, old.route);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn receive_packets(&self, handle: &Divert) -> io::Result<()> {
        let mut buffer = vec![0; 40 + usize::from(u16::MAX)];
        let mut last_warning: Option<Instant> = None;
        loop {
            let (len, address) = handle.recv(&mut buffer)?;
            let bytes = &mut buffer[..len];
            let result = if self.stopping.load(Ordering::Acquire) {
                // Queued writes from the retiring relay carry reflected endpoints.
                if Packet::parse(bytes).is_some_and(|p| {
                    if address.outbound() {
                        p.key.local.port() == self.relay_port
                    } else {
                        p.key.remote.port() == self.relay_port
                    }
                }) {
                    Ok(())
                } else {
                    handle.send(bytes, &address)
                }
            } else {
                self.route_packet(handle, address, bytes)
            };
            if let Err(error) = result {
                if last_warning.is_none_or(|when| when.elapsed() >= Duration::from_secs(1)) {
                    tracing::warn!(%error, "WinDivert packet injection failed");
                    last_warning = Some(Instant::now());
                }
            }
        }
    }

    fn route_packet(&self, handle: &Divert, address: Address, bytes: &mut [u8]) -> io::Result<()> {
        if bytes.first().is_some_and(|b| b >> 4 == 6) {
            return self.route_ipv6(handle, address, bytes);
        }
        if let Some(packet) = UdpPacket::parse(bytes) {
            if address.outbound() && !self.route_udp(&packet, address, bytes) {
                return Ok(());
            }
            return handle.send(bytes, &address);
        }
        let Some(packet) = Packet::parse(bytes) else {
            return handle.send(bytes, &address);
        };
        let key = packet.key;
        if !address.outbound() {
            // Only reflected packets may reach the wildcard relay listener. WinDivert does
            // not recapture packets injected by this handle at its own priority.
            if key.remote.port() == self.relay_port {
                return Ok(());
            }
            let flows = self.flows.lock().unwrap();
            let key = key.reversed();
            if flows.retired_relays.contains_key(&key) {
                return Ok(());
            }
            match flows.active.get(&key).and_then(|flow| flow.route) {
                Some(Route::Direct(id)) => self.telemetry.bytes(id, 0, packet.payload_len),
                Some(Route::Block | Route::Relay(_)) => return Ok(()),
                _ => {}
            }
            drop(flows);
            return handle.send(bytes, &address);
        }
        if key.local.port() == self.relay_port {
            if let Some(mapping) = self.nat.find(NatKey::from_relay_reply(key)) {
                packet.reverse(bytes, mapping.flow);
                return handle.reflect(bytes, address, mapping.interface);
            }
            // Do not leak stale relay replies to the original public address.
            return Ok(());
        }
        let route = self.route(&packet, address.interface());
        match route {
            Route::Pass => handle.send(bytes, &address),
            Route::Direct(id) => {
                self.telemetry.bytes(id, packet.payload_len, 0);
                handle.send(bytes, &address)
            }
            Route::Block => self.send_reset(handle, address, &packet),
            Route::Relay(id) => {
                if self
                    .nat
                    .find(NatKey::from_flow(key))
                    .is_some_and(|mapping| mapping.id == id)
                {
                    packet.forward(bytes, self.relay_port);
                    handle.reflect(bytes, address, address.interface())
                } else {
                    self.send_reset(handle, address, &packet)
                }
            }
        }
    }

    // True asks the receive worker to reinject the original outbound datagram.
    fn route_udp(&self, packet: &UdpPacket<'_>, address: Address, bytes: &[u8]) -> bool {
        let key = packet.key;
        let (policy, revision) = {
            let policy = self.policy.read().unwrap();
            (Arc::clone(&policy), self.udp.revision())
        };
        if policy.must_bypass_v4(key.remote) || self.stopping.load(Ordering::Acquire) {
            return true;
        }
        let cached = self
            .udp_owners
            .lock()
            .unwrap()
            .get(&key)
            .map(|&(pid, _)| pid);
        let Some(pid) = cached.or_else(|| process::find_udp_owner(key.local)) else {
            return true;
        };
        let dns = key.remote.port() == 53;
        let domain = dns.then(|| parse_dns_query_name(packet.payload)).flatten();
        let (owner, decision, bypass) = self.classify_matching(pid, &policy, |lineage| {
            policy
                .rules
                .decide_datagram(lineage, key.remote, domain.as_deref())
        });
        if bypass {
            return true;
        }

        let plan = plan_udp_route(&policy, decision, key.remote, dns, domain.as_deref());
        let decision = plan.decision;
        let settings = &policy.config.settings;
        let visible = settings.record_connections
            && (decision.rule_id.is_some()
                || settings.discover_unmatched
                || decision.action != RuleAction::Direct);
        if !visible && decision.action == RuleAction::Direct && decision.rule_id.is_none() {
            return true;
        }
        let id = self.telemetry.open_udp(
            key,
            &owner,
            &decision,
            visible,
            domain,
            Some(&policy.config.active_profile_id),
        );
        self.telemetry.route_detail(id, plan.reason, plan.code);
        match decision.action {
            RuleAction::Direct => {
                self.telemetry.bytes(id, packet.payload.len(), 0);
                self.telemetry.finish(id, None);
                true
            }
            RuleAction::Block => {
                self.telemetry.route_detail(id, None, Some("blocked"));
                self.telemetry
                    .finish(id, Some("Blocked by routing policy".into()));
                false
            }
            RuleAction::Proxy => {
                if let (Some(path), Some(proxy)) = (plan.path, decision.proxy) {
                    let allow_fallback = proxy.fallback_direct && !decision.network_lock;
                    self.udp.submit(
                        udp::Request {
                            id,
                            key,
                            owner: owner.pid,
                            address,
                            bytes: bytes.to_vec(),
                            proxy,
                            allow_fallback,
                            path,
                        },
                        revision,
                    );
                } else {
                    self.telemetry
                        .route_detail(id, None, Some("protocol_error"));
                    self.telemetry.finish(
                        id,
                        Some("No configured upstream supports this UDP flow".into()),
                    );
                }
                false
            }
        }
    }

    fn route_ipv6(&self, handle: &Divert, address: Address, bytes: &[u8]) -> io::Result<()> {
        if !address.outbound() {
            return handle.send(bytes, &address);
        }
        let Some(packet) = PacketV6::parse(bytes).filter(PacketV6::initial_syn) else {
            return handle.send(bytes, &address);
        };
        let policy = self.policy();
        if policy.must_bypass_v6(packet.key.remote) {
            return handle.send(bytes, &address);
        }
        let Some(pid) = process::find_tcp_owner_v6(packet.key) else {
            return handle.send(bytes, &address);
        };
        if pid == 0 || pid == self.pid {
            return handle.send(bytes, &address);
        }
        let (lineage, proxy) = self.lineage_with_proxy(pid, &policy);
        if let Some(proxy) = proxy {
            self.log_bypassed_proxy(&proxy);
            return handle.send(bytes, &address);
        }
        if ipv6_action(&policy, &lineage, packet.key.remote) == RuleAction::Direct {
            return handle.send(bytes, &address);
        }
        // IPv6 is filtered but still has no transparent relay.
        handle.reflect(&mut packet.block_reset(), address, address.interface())
    }

    fn send_reset(&self, handle: &Divert, address: Address, packet: &Packet) -> io::Result<()> {
        if packet.reset() {
            return Ok(()); // Never respond to a reset with another reset.
        }
        handle.reflect(&mut packet.block_reset(), address, address.interface())
    }

    fn route(&self, packet: &Packet, interface: [u32; 2]) -> Route {
        let key = packet.key;
        let initial_seq = packet.initial_syn().then_some(packet.seq);
        let mut flows = self.flows.lock().unwrap();
        if self.stopping.load(Ordering::Acquire) || self.policy().must_bypass_v4(key.remote) {
            return Route::Pass;
        }
        if let Some(retired) = flows.retired_relays.get(&key) {
            if initial_seq.is_none() || retired.initial_seq == initial_seq {
                return Route::Block;
            }
            flows.retired_relays.remove(&key);
        }
        if let Some(flow) = flows.active.get_mut(&key) {
            flow.last_packet = Instant::now();
            if let Some(route) = flow.route {
                if initial_seq.is_none() || flow.initial_seq == initial_seq {
                    return route;
                }
                let old = flows.active.remove(&key).unwrap();
                self.finish(key, old.route);
            }
        }

        // Query ownership outside the flow lock on misses: FLOW may arrive during this
        // synchronous lookup. Reuse that event's entry if it arrived first.
        let fallback_pid = if flows.active.contains_key(&key) {
            None
        } else {
            drop(flows);
            let pid = process::find_tcp_owner(key);
            flows = self.flows.lock().unwrap();
            pid
        };

        // Policy publication and flow invalidation use this same flow lock.
        let policy = self.policy();
        if self.stopping.load(Ordering::Acquire) || policy.must_bypass_v4(key.remote) {
            return Route::Pass;
        }
        let flow = match flows.active.entry(key) {
            std::collections::hash_map::Entry::Occupied(slot) => slot.into_mut(),
            std::collections::hash_map::Entry::Vacant(slot) => {
                let Some(pid) = fallback_pid else {
                    return Route::Pass;
                };
                let (owner, decision, bypass) = self.classify(pid, key.remote, &policy);
                slot.insert(Flow::new(owner, decision, bypass, None))
            }
        };
        flow.initial_seq = initial_seq;
        let route = self.select_route(key, flow, &policy, interface);
        flow.route = Some(route);
        route
    }

    fn plan_route(
        &self,
        key: FlowKey,
        flow: FlowRouteInput<'_>,
        policy: &Policy,
        domain: Option<&str>,
    ) -> PlannedRoute {
        let FlowRouteInput {
            owner,
            bypass,
            decision,
            initial_seq,
        } = flow;
        if bypass || owner.pid == self.pid || policy.must_bypass_v4(key.remote) {
            return PlannedRoute {
                kind: RouteKind::Pass,
                decision: Decision::direct(),
                bypass_hosts: None,
                lan_bypass: false,
                reason: None,
            };
        }
        let remote_ip = *key.remote.ip();
        let deferred = decision.pending_hosts.is_some();
        let mut decision = decision;
        let mut bypass_hosts = None;
        let mut lan_bypass = false;
        let mut reason = None;
        if deferred && domain.is_none() {
            // The destination filter still needs the sniffed domain. Keep the candidate
            // chain intact and let the relay apply bypassHosts and the LAN policy once
            // the final rule is known.
            lan_bypass = policy.config.settings.bypass_lan && is_private_or_lan_v4(remote_ip);
            bypass_hosts = policy.bypass_hosts.clone();
        } else {
            decision = decision.resolve_domain(remote_ip, domain);
            if decision.action == RuleAction::Proxy {
                let hosts = policy.bypass_hosts.as_ref();
                // With a sniffed domain bypassHosts is decided exactly; without one only
                // pure IP matches can be applied here and the relay finishes the rest.
                let bypass_host = match domain {
                    Some(domain) => {
                        hosts.is_some_and(|hosts| hosts.matches(remote_ip, Some(domain)))
                    }
                    None => hosts.is_some_and(|hosts| hosts.matches_ip(remote_ip)),
                };
                let bypass_private_lan = policy.config.settings.bypass_lan
                    && is_private_or_lan_v4(remote_ip)
                    && !proxy_allows_lan(&decision);
                if bypass_host || bypass_private_lan {
                    decision.use_direct();
                    reason = Some(if bypass_host {
                        "Bypassed via bypassHosts"
                    } else {
                        "Private LAN fallback (allowLan=false)"
                    });
                    lan_bypass = bypass_private_lan;
                } else if domain.is_none() {
                    if let Some(hosts) = hosts.filter(|hosts| hosts.needs_domain(remote_ip)) {
                        bypass_hosts = Some(Arc::clone(hosts));
                    }
                }
            }
        }
        // Only new SYNs can establish a transparent relay. A connection already
        // established before StartEngine continues on its original direct socket.
        let mut needs_relay = deferred || decision.action == RuleAction::Proxy;
        if initial_seq.is_none() && needs_relay {
            decision = Decision::direct();
            bypass_hosts = None;
            lan_bypass = false;
            reason = Some("TCP connection established before interception");
            needs_relay = false;
        }
        let kind = if needs_relay {
            RouteKind::Relay
        } else if decision.action == RuleAction::Block {
            RouteKind::Block
        } else {
            RouteKind::Direct
        };
        PlannedRoute {
            kind,
            decision,
            bypass_hosts,
            lan_bypass,
            reason,
        }
    }

    fn select_route(
        &self,
        key: FlowKey,
        flow: &Flow,
        policy: &Policy,
        interface: [u32; 2],
    ) -> Route {
        let plan = self.plan_route(
            key,
            FlowRouteInput {
                owner: &flow.owner,
                bypass: flow.bypass,
                decision: flow.decision.clone(),
                initial_seq: flow.initial_seq,
            },
            policy,
            None,
        );
        self.apply_plan(key, flow, policy, plan, interface)
    }

    fn apply_plan(
        &self,
        key: FlowKey,
        flow: &Flow,
        policy: &Policy,
        plan: PlannedRoute,
        interface: [u32; 2],
    ) -> Route {
        if plan.kind == RouteKind::Pass {
            return Route::Pass;
        }
        let settings = &policy.config.settings;
        let visible = settings.record_connections
            && (plan.decision.rule_id.is_some()
                || settings.discover_unmatched
                || plan.decision.action != RuleAction::Direct);
        let id = self.telemetry.open(
            key,
            &flow.owner,
            &plan.decision,
            visible,
            Some(&policy.config.active_profile_id),
        );
        if let Some(reason) = plan.reason {
            self.telemetry.route_detail(id, Some(reason), None);
        }
        match plan.kind {
            RouteKind::Pass => Route::Pass,
            RouteKind::Relay => {
                let mapping = Mapping {
                    flow: key,
                    id,
                    decision: plan.decision,
                    bypass_hosts: plan.bypass_hosts,
                    lan_bypass: plan.lan_bypass,
                    interface,
                };
                if self.nat.insert(NatKey::from_flow(key), mapping) {
                    Route::Relay(id)
                } else {
                    self.telemetry
                        .route_detail(id, None, Some("protocol_error"));
                    self.telemetry.finish(
                        id,
                        Some("The reflected TCP endpoint is already in use".into()),
                    );
                    Route::Block
                }
            }
            RouteKind::Block => {
                self.telemetry.route_detail(id, None, Some("blocked"));
                self.telemetry
                    .finish(id, Some("Blocked by routing policy".into()));
                Route::Block
            }
            RouteKind::Direct => Route::Direct(id),
        }
    }

    fn finish(&self, key: FlowKey, route: Option<Route>) {
        match route {
            Some(Route::Direct(id)) => self.telemetry.finish(id, None),
            Some(Route::Relay(id)) => {
                if self.nat.remove_unclaimed(key, id) {
                    self.telemetry.finish(id, None);
                }
            }
            _ => {}
        }
    }

    fn expire(&self) {
        for mapping in self.nat.expire() {
            self.telemetry
                .route_detail(mapping.id, None, Some("timeout"));
            self.telemetry.finish(
                mapping.id,
                Some("Transparent relay handshake timed out".into()),
            );
        }
        let mut flows = self.flows.lock().unwrap();
        let idle_timeout = Duration::from_secs(300);
        flows
            .retired_relays
            .retain(|_, relay| relay.since.elapsed() <= idle_timeout);
        flows.active.retain(|&key, flow| {
            // Flows observed only in the synchronous table may lack a delete event.
            let idle = flow.endpoint.is_none() && flow.last_packet.elapsed() > idle_timeout;
            if !idle {
                return true;
            }
            let proxied = matches!(flow.route, Some(Route::Relay(id)) if self.nat.find(NatKey::from_flow(key)).is_some_and(|mapping| mapping.id == id));
            if !proxied {
                self.finish(key, flow.route);
                false
            } else {
                true
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared::{
        AppConfig, ConnectionState, ProxyConfig, ProxyProtocol, Rule, RuleMatcher, ThemeMode,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        time::timeout,
    };

    const OWNER: u32 = u32::MAX - 1;

    fn config(action: RuleAction, allow_lan: bool) -> AppConfig {
        let mut config = AppConfig::default();
        config.settings.bypass_lan = true;
        config.proxies.push(ProxyConfig {
            id: "test-proxy".into(),
            name: "Test proxy".into(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port: 1080,
            auth: None,
            interface_name: None,
            allow_lan,
            udp_relay: false,
            skip_tls_verify: false,
            fallback_direct: false,
            enabled: true,
        });
        config.rules.push(Rule {
            id: "test-rule".into(),
            name: "Test rule".into(),
            profile_id: config.active_profile_id.clone(),
            enabled: true,
            matcher: RuleMatcher::ProcessName {
                name: Process::unknown(OWNER).name,
                include_children: false,
            },
            action,
            proxy_id: Some("test-proxy".into()),
            network_lock: false,
            priority: 0,
            target_hosts: Vec::new(),
            target_ports: Vec::new(),
        });
        config
    }

    async fn runtime(config: AppConfig) -> Runtime {
        let telemetry = Telemetry::new(None);
        let (udp, _) = udp::Relay::start(std::sync::Weak::new(), Arc::clone(&telemetry));
        Runtime {
            pid: std::process::id(),
            policy: Arc::new(RwLock::new(Arc::new(Policy::new(config).await))),
            telemetry,
            flows: Mutex::new(FlowTable::default()),
            processes: Mutex::new(ProcessCache::default()),
            logged_proxy_pids: Mutex::new(HashSet::new()),
            nat: Arc::new(NatTable::default()),
            udp,
            udp_owners: Mutex::new(HashMap::new()),
            relay_port: 61000,
            stopping: AtomicBool::new(false),
            failure: Mutex::new(None),
        }
    }

    fn syn(key: FlowKey, sequence: u32) -> Packet {
        let mut bytes = [0; 40];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&40u16.to_be_bytes());
        bytes[9] = 6;
        bytes[12..16].copy_from_slice(&key.local.ip().octets());
        bytes[16..20].copy_from_slice(&key.remote.ip().octets());
        bytes[20..22].copy_from_slice(&key.local.port().to_be_bytes());
        bytes[22..24].copy_from_slice(&key.remote.port().to_be_bytes());
        bytes[24..28].copy_from_slice(&sequence.to_be_bytes());
        bytes[32] = 0x50;
        bytes[33] = 0x02;
        Packet::parse(&bytes).unwrap()
    }

    fn seed(runtime: &Runtime, key: FlowKey) {
        let owner = Process::unknown(OWNER);
        let decision = runtime
            .policy()
            .rules
            .decide(std::slice::from_ref(&owner), key.remote);
        let flow = Flow::new(owner, decision, false, None);
        runtime.flows.lock().unwrap().active.insert(key, flow);
    }

    #[tokio::test]
    async fn lan_block_wins_and_only_allow_lan_proxies_relay() {
        let key = FlowKey {
            local: "192.0.2.1:55000".parse().unwrap(),
            remote: "192.168.1.10:443".parse().unwrap(),
        };
        for (action, allow_lan) in [
            (RuleAction::Block, false),
            (RuleAction::Block, true),
            (RuleAction::Proxy, false),
            (RuleAction::Proxy, true),
        ] {
            let runtime = runtime(config(action, allow_lan)).await;
            seed(&runtime, key);
            let route = runtime.route(&syn(key, 3), [0, 0]);
            let snapshot = runtime.telemetry.connections(true, Some(1)).remove(0);
            assert_eq!(snapshot.rule_id.as_deref(), Some("test-rule"));
            let policy = runtime.policy();
            for ip in ["fd00::10", "fe80::10"] {
                let remote = SocketAddrV6::new(ip.parse().unwrap(), 443, 0, 0);
                let expected = if action == RuleAction::Proxy && !allow_lan {
                    RuleAction::Direct
                } else {
                    action
                };
                assert_eq!(
                    ipv6_action(&policy, &[Process::unknown(OWNER)], remote),
                    expected
                );
            }
            match (action, allow_lan) {
                (RuleAction::Block, _) => {
                    assert!(matches!(route, Route::Block));
                    assert_eq!(snapshot.action, RuleAction::Block);
                    assert_eq!(snapshot.state, ConnectionState::Failed);
                }
                (RuleAction::Proxy, false) => {
                    assert!(matches!(route, Route::Direct(_)));
                    assert_eq!(snapshot.action, RuleAction::Direct);
                    assert!(snapshot.proxy_id.is_none());
                }
                (RuleAction::Proxy, true) => {
                    assert!(matches!(route, Route::Relay(_)));
                    assert_eq!(snapshot.action, RuleAction::Proxy);
                }
                _ => unreachable!(),
            }
        }
    }

    #[tokio::test]
    async fn ip_bypass_resolves_proxy_direct_and_domain_bypass_is_carried_to_the_relay() {
        // A destination IP listed in bypassHosts is dialed directly at SYN time when the
        // matched rule has no deferred domain filter.
        let mut bypass_config = config(RuleAction::Proxy, true);
        bypass_config.settings.bypass_hosts = vec!["203.0.113.0/24".into(), "*.example.org".into()];
        let bypass_runtime = runtime(bypass_config).await;
        let mut key = FlowKey {
            local: "192.0.2.1:55000".parse().unwrap(),
            remote: "203.0.113.2:443".parse().unwrap(),
        };
        seed(&bypass_runtime, key);
        let Route::Direct(id) = bypass_runtime.route(&syn(key, 3), [0, 0]) else {
            panic!("The IP bypass must resolve to Direct");
        };
        assert!(bypass_runtime.nat.find(NatKey::from_flow(key)).is_none());
        let snapshot = bypass_runtime
            .telemetry
            .connections(false, Some(1))
            .remove(0);
        assert_eq!(snapshot.id, id);
        assert_eq!(snapshot.action, RuleAction::Direct);
        assert_eq!(snapshot.rule_id.as_deref(), Some("test-rule"));
        assert!(snapshot.proxy_id.is_none());

        let owner = Process::unknown(OWNER);
        let policy = bypass_runtime.policy();
        let midstream = Flow::new(
            owner.clone(),
            policy.rules.decide(&[owner], key.remote),
            false,
            None,
        );
        assert!(matches!(
            bypass_runtime.select_route(key, &midstream, &policy, [0, 0]),
            Route::Direct(_)
        ));
        let snapshot = bypass_runtime
            .telemetry
            .connections(false, Some(1))
            .remove(0);
        assert_eq!(snapshot.rule_id.as_deref(), Some("test-rule"));

        // A rule with a domain filter defers bypassHosts until the relay knows the
        // domain, so a later Block or another proxy node cannot be skipped.
        let mut domain_config = config(RuleAction::Proxy, true);
        domain_config.settings.bypass_hosts = vec!["203.0.113.0/24".into(), "*.example.org".into()];
        domain_config.rules[0].target_hosts = vec!["*.example.org".into()];
        let domain_runtime = runtime(domain_config).await;
        key.remote = "198.51.100.2:443".parse().unwrap();
        seed(&domain_runtime, key);
        let Route::Relay(id) = domain_runtime.route(&syn(key, 4), [0, 0]) else {
            panic!("The deferred domain rule must start a relay");
        };
        let mapping = domain_runtime.nat.find(NatKey::from_flow(key)).unwrap();
        assert!(mapping.decision.pending_hosts.is_some());
        assert!(mapping
            .bypass_hosts
            .unwrap()
            .matches(*key.remote.ip(), Some("www.example.org")));
        // Without a domain the deferred rule cannot match and the profile default
        // (Direct) applies.
        assert_eq!(
            mapping
                .decision
                .resolve_domain(*key.remote.ip(), None)
                .action,
            RuleAction::Direct
        );
        let snapshot = domain_runtime
            .telemetry
            .connections(false, Some(1))
            .remove(0);
        assert_eq!(snapshot.id, id);
    }

    #[tokio::test]
    async fn hot_reload_retires_proxy_routes_and_applies_a_new_rule_to_reconnections() {
        let runtime = runtime(config(RuleAction::Proxy, false)).await;
        let key = FlowKey {
            local: "192.0.2.1:55000".parse().unwrap(),
            remote: "203.0.113.2:443".parse().unwrap(),
        };
        seed(&runtime, key);
        let Route::Relay(old_id) = runtime.route(&syn(key, 7), [0, 0]) else {
            panic!("Expected the original flow to start a relay");
        };
        let orphan = FlowKey {
            local: "192.0.2.1:55001".parse().unwrap(),
            ..key
        };
        seed(&runtime, orphan);
        assert!(matches!(
            runtime.route(&syn(orphan, 8), [0, 0]),
            Route::Relay(_)
        ));
        runtime.flows.lock().unwrap().active.remove(&orphan);

        runtime.on_policy_updated(Arc::new(
            Policy::new(config(RuleAction::Direct, false)).await,
        ));
        assert!(runtime.flows.lock().unwrap().active.is_empty());
        assert!(runtime.nat.find(NatKey::from_flow(key)).is_none());
        assert!(runtime.nat.find(NatKey::from_flow(orphan)).is_none());
        assert!(matches!(runtime.route(&syn(key, 7), [0, 0]), Route::Block));

        // Model ownership rediscovery for a new SYN using the same tuple.
        seed(&runtime, key);
        let Route::Direct(new_id) = runtime.route(&syn(key, 9), [0, 0]) else {
            panic!("Expected the reconnected flow to go direct");
        };
        assert_ne!(old_id, new_id);
        runtime.on_policy_updated(Arc::new(
            Policy::new(config(RuleAction::Block, false)).await,
        ));
        assert!(runtime.flows.lock().unwrap().active.is_empty());
        seed(&runtime, key);
        assert!(matches!(runtime.route(&syn(key, 10), [0, 0]), Route::Block));
    }

    fn seed_with(runtime: &Runtime, key: FlowKey, owner: Process) {
        let decision = runtime
            .policy()
            .rules
            .decide(std::slice::from_ref(&owner), key.remote);
        let flow = Flow::new(owner, decision, false, None);
        runtime.flows.lock().unwrap().active.insert(key, flow);
    }

    fn proxy_at(port: u16) -> ProxyConfig {
        ProxyConfig {
            id: "test-proxy".into(),
            name: "Test proxy".into(),
            protocol: ProxyProtocol::Socks5,
            host: "127.0.0.1".into(),
            port,
            auth: None,
            interface_name: None,
            allow_lan: false,
            udp_relay: false,
            skip_tls_verify: false,
            fallback_direct: false,
            enabled: true,
        }
    }

    #[tokio::test]
    async fn bypass_lan_setting_controls_private_lan_fallback_for_tcp_ipv6_and_udp() {
        let key = FlowKey {
            local: "192.0.2.1:55000".parse().unwrap(),
            remote: "192.168.1.10:443".parse().unwrap(),
        };
        for (bypass_lan, allow_lan) in [(true, false), (true, true), (false, false), (false, true)]
        {
            let mut config = config(RuleAction::Proxy, allow_lan);
            config.settings.bypass_lan = bypass_lan;
            let runtime = runtime(config).await;
            seed(&runtime, key);
            let route = runtime.route(&syn(key, 3), [0, 0]);
            let snapshot = runtime.telemetry.connections(true, Some(1)).remove(0);
            let expected = if bypass_lan && !allow_lan {
                RuleAction::Direct
            } else {
                RuleAction::Proxy
            };
            let label = format!("tcp bypass_lan={bypass_lan} allow_lan={allow_lan}");
            assert_eq!(snapshot.action, expected, "{label}");
            assert_eq!(snapshot.rule_id.as_deref(), Some("test-rule"), "{label}");
            if expected == RuleAction::Direct {
                assert!(matches!(route, Route::Direct(_)), "{label}");
                assert!(snapshot.proxy_id.is_none(), "{label}");
                assert_eq!(
                    snapshot.match_reason.as_deref(),
                    Some("Private LAN fallback (allowLan=false)"),
                    "{label}"
                );
            } else {
                assert!(matches!(route, Route::Relay(_)), "{label}");
                assert_eq!(snapshot.proxy_id.as_deref(), Some("test-proxy"), "{label}");
            }

            let policy = runtime.policy();
            let remote_v6 = SocketAddrV6::new("fd00::10".parse().unwrap(), 443, 0, 0);
            assert_eq!(
                ipv6_action(&policy, &[Process::unknown(OWNER)], remote_v6),
                expected,
                "{label}"
            );
            let decision = policy.rules.decide(&[Process::unknown(OWNER)], key.remote);
            let plan = plan_udp_route(&policy, decision, key.remote, false, None);
            assert_eq!(plan.decision.action, expected, "{label}");
        }
    }

    #[tokio::test]
    async fn profile_default_proxy_honors_bypass_lan_for_private_targets() {
        let key = FlowKey {
            local: "192.0.2.1:55000".parse().unwrap(),
            remote: "10.1.2.3:443".parse().unwrap(),
        };
        for (bypass_lan, allow_lan) in [(true, false), (true, true), (false, false), (false, true)]
        {
            let mut config = config(RuleAction::Proxy, allow_lan);
            config.rules.clear();
            config.settings.bypass_lan = bypass_lan;
            config.settings.discover_unmatched = true;
            config.profiles[0].default_action = RuleAction::Proxy;
            config.profiles[0].default_proxy_id = Some("test-proxy".into());
            let runtime = runtime(config).await;
            seed(&runtime, key);
            let route = runtime.route(&syn(key, 3), [0, 0]);
            let snapshot = runtime.telemetry.connections(true, Some(1)).remove(0);
            let expected = if bypass_lan && !allow_lan {
                RuleAction::Direct
            } else {
                RuleAction::Proxy
            };
            let label = format!("default bypass_lan={bypass_lan} allow_lan={allow_lan}");
            assert!(snapshot.rule_id.is_none(), "{label}");
            assert_eq!(snapshot.action, expected, "{label}");
            assert_eq!(
                matches!(route, Route::Relay(_)),
                expected == RuleAction::Proxy,
                "{label}"
            );
            assert_eq!(
                snapshot.proxy_id.as_deref(),
                (expected == RuleAction::Proxy).then_some("test-proxy"),
                "{label}"
            );
            let policy = runtime.policy();
            let decision = policy.rules.decide(&[Process::unknown(OWNER)], key.remote);
            let plan = plan_udp_route(&policy, decision, key.remote, false, None);
            assert_eq!(plan.decision.action, expected, "{label}");
        }
    }

    #[tokio::test]
    async fn block_and_always_bypassed_destinations_ignore_the_lan_policy() {
        let private = FlowKey {
            local: "192.0.2.1:55000".parse().unwrap(),
            remote: "192.168.1.10:443".parse().unwrap(),
        };
        for bypass_lan in [true, false] {
            for allow_lan in [true, false] {
                let mut config = config(RuleAction::Block, allow_lan);
                config.settings.bypass_lan = bypass_lan;
                let runtime = runtime(config).await;
                seed(&runtime, private);
                assert!(matches!(
                    runtime.route(&syn(private, 3), [0, 0]),
                    Route::Block
                ));
                let snapshot = runtime.telemetry.connections(true, Some(1)).remove(0);
                assert_eq!(snapshot.action, RuleAction::Block);
                assert_eq!(snapshot.state, ConnectionState::Failed);
                assert_eq!(snapshot.failure_code.as_deref(), Some("blocked"));
            }
        }

        // A blocking profile default ignores the LAN policy for private targets too.
        for bypass_lan in [true, false] {
            let mut config = config(RuleAction::Proxy, false);
            config.rules.clear();
            config.settings.bypass_lan = bypass_lan;
            config.profiles[0].default_action = RuleAction::Block;
            let runtime = runtime(config).await;
            seed(&runtime, private);
            assert!(matches!(
                runtime.route(&syn(private, 3), [0, 0]),
                Route::Block
            ));
            let snapshot = runtime.telemetry.connections(true, Some(1)).remove(0);
            assert_eq!(snapshot.action, RuleAction::Block);
            assert_eq!(snapshot.failure_code.as_deref(), Some("blocked"));
        }

        let mut config = config(RuleAction::Proxy, false);
        config.proxies.push(ProxyConfig {
            host: "203.0.113.50".into(),
            ..proxy_at(1080)
        });
        let runtime = runtime(config).await;
        for remote in ["127.0.0.1:443", "203.0.113.50:1080"] {
            let key = FlowKey {
                local: "192.0.2.1:55000".parse().unwrap(),
                remote: remote.parse().unwrap(),
            };
            seed(&runtime, key);
            assert!(
                matches!(runtime.route(&syn(key, 3), [0, 0]), Route::Pass),
                "{remote}"
            );
        }
        let key = FlowKey {
            local: "192.0.2.1:55000".parse().unwrap(),
            remote: "198.51.100.1:443".parse().unwrap(),
        };
        let owner = Process::unknown(runtime.pid);
        let decision = runtime
            .policy()
            .rules
            .decide(std::slice::from_ref(&owner), key.remote);
        runtime
            .flows
            .lock()
            .unwrap()
            .active
            .insert(key, Flow::new(owner, decision, false, None));
        assert!(matches!(runtime.route(&syn(key, 3), [0, 0]), Route::Pass));
    }

    const FAKE_PID: u32 = 40000;

    fn fake_owner() -> Process {
        Process::synthetic(FAKE_PID, r"C:\Tests\browser.exe")
    }

    fn fake_rule(action: RuleAction) -> Rule {
        Rule {
            id: "browser".into(),
            name: "Browser".into(),
            profile_id: "default".into(),
            enabled: true,
            matcher: RuleMatcher::ProcessName {
                name: "browser.exe".into(),
                include_children: false,
            },
            action,
            proxy_id: Some("test-proxy".into()),
            network_lock: false,
            priority: 0,
            target_hosts: Vec::new(),
            target_ports: Vec::new(),
        }
    }

    fn browser_config(action: RuleAction, proxy_port: u16) -> AppConfig {
        let mut config = AppConfig::default();
        config.proxies.push(proxy_at(proxy_port));
        config.rules.push(fake_rule(action));
        config
    }

    fn pending_config(proxy_port: u16) -> AppConfig {
        let mut config = AppConfig::default();
        config.proxies.push(proxy_at(proxy_port));
        let mut deferred = fake_rule(RuleAction::Proxy);
        deferred.target_hosts = vec!["*.corp.example".into()];
        config.rules.push(deferred);
        config
    }

    fn reseed(runtime: &Runtime) {
        runtime
            .processes
            .lock()
            .unwrap()
            .seed_lineage(vec![fake_owner()]);
    }

    async fn echo_proxy(listener: TcpListener) {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut greeting = [0; 3];
                if socket.read_exact(&mut greeting).await.is_err() {
                    return;
                }
                if socket.write_all(&[5, 0]).await.is_err() {
                    return;
                }
                let mut header = [0; 4];
                if socket.read_exact(&mut header).await.is_err() {
                    return;
                }
                let rest = match header[3] {
                    1 => 6,
                    3 => {
                        let mut len = [0; 1];
                        if socket.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        usize::from(len[0]) + 2
                    }
                    4 => 18,
                    _ => return,
                };
                let mut target = vec![0; rest];
                if socket.read_exact(&mut target).await.is_err() {
                    return;
                }
                if socket
                    .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                    .await
                    .is_err()
                {
                    return;
                }
                let mut buffer = [0u8; 1024];
                loop {
                    match socket.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(len) => {
                            if socket.write_all(&buffer[..len]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    }

    async fn exchange(client: &mut TcpStream, payload: &[u8]) {
        client.write_all(payload).await.unwrap();
        let mut buffer = vec![0; payload.len()];
        client.read_exact(&mut buffer).await.unwrap();
        assert_eq!(buffer, payload);
    }

    #[tokio::test]
    async fn non_routing_settings_and_unrelated_rules_keep_live_relay_connections() {
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        tokio::spawn(echo_proxy(proxy_listener));

        let config = browser_config(RuleAction::Proxy, proxy_port);
        let runtime = runtime(config.clone()).await;
        reseed(&runtime);

        let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(relay_listener.local_addr().unwrap())
            .await
            .unwrap();
        let local: SocketAddrV4 = client.local_addr().unwrap().to_string().parse().unwrap();
        let flow = FlowKey {
            local,
            remote: "203.0.113.2:443".parse().unwrap(),
        };
        // relay::run rebuilds the key from the accepted socket, so the mapping is
        // registered under the reflected tuple (loopback peer) while the flow keeps
        // the real destination used for dialing and policy evaluation.
        let nat_key = NatKey::new(local, Ipv4Addr::LOCALHOST);
        let owner = fake_owner();
        let decision = runtime
            .policy()
            .rules
            .decide(std::slice::from_ref(&owner), flow.remote);
        assert_eq!(decision.action, RuleAction::Proxy);
        let id = runtime.telemetry.open(flow, &owner, &decision, true, None);
        assert!(runtime.nat.insert(
            nat_key,
            Mapping {
                flow,
                id,
                decision: decision.clone(),
                bypass_hosts: None,
                lan_bypass: false,
                interface: [0, 0],
            }
        ));
        {
            let mut state = Flow::new(owner, decision, false, None);
            state.route = Some(Route::Relay(id));
            state.initial_seq = Some(3);
            runtime.flows.lock().unwrap().active.insert(flow, state);
        }
        let (shutdown, cancel) = watch::channel(false);
        let relay_task = tokio::spawn(relay::run(
            relay_listener,
            Arc::clone(&runtime.nat),
            Arc::clone(&runtime.telemetry),
            cancel,
        ));

        exchange(&mut client, b"ping").await;

        // Display-only settings never touch live relays or NAT mappings.
        let mut display = config.clone();
        display.settings.theme = ThemeMode::Dark;
        display.settings.language = "en-US".into();
        runtime.on_policy_updated(Arc::new(Policy::new(display.clone()).await));
        assert!(runtime.nat.find(nat_key).is_some());
        assert!(runtime.flows.lock().unwrap().active.contains_key(&flow));
        exchange(&mut client, b"pong").await;

        // A rule for an unrelated process is re-evaluated but does not retire this flow.
        let mut unrelated = display.clone();
        unrelated.rules.push(Rule {
            id: "other".into(),
            name: "Other".into(),
            profile_id: "default".into(),
            enabled: true,
            matcher: RuleMatcher::ProcessName {
                name: "other.exe".into(),
                include_children: false,
            },
            action: RuleAction::Block,
            proxy_id: None,
            network_lock: false,
            priority: -1,
            target_hosts: Vec::new(),
            target_ports: Vec::new(),
        });
        reseed(&runtime);
        runtime.on_policy_updated(Arc::new(Policy::new(unrelated.clone()).await));
        assert!(runtime.nat.find(nat_key).is_some());
        assert!(runtime.flows.lock().unwrap().active.contains_key(&flow));
        exchange(&mut client, b"ping2").await;

        // Changing the rule that this connection actually uses retires it at once.
        let mut direct = unrelated.clone();
        direct.rules[0].action = RuleAction::Direct;
        reseed(&runtime);
        runtime.on_policy_updated(Arc::new(Policy::new(direct.clone()).await));
        assert!(runtime.nat.find(nat_key).is_none());
        assert!(!runtime.flows.lock().unwrap().active.contains_key(&flow));
        let mut byte = [0u8; 1];
        let read = timeout(Duration::from_secs(2), client.read(&mut byte))
            .await
            .unwrap();
        assert!(matches!(read, Ok(0) | Err(_)));

        // A fresh SYN with the same tuple follows the new rule.
        seed_with(&runtime, flow, fake_owner());
        assert!(matches!(
            runtime.route(&syn(flow, 9), [0, 0]),
            Route::Direct(_)
        ));

        shutdown.send(true).unwrap();
        relay_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn policy_updates_compare_the_final_domain_route() {
        let key = FlowKey {
            local: "192.0.2.1:55000".parse().unwrap(),
            remote: "203.0.113.2:443".parse().unwrap(),
        };
        let config = pending_config(1080);
        let runtime = runtime(config.clone()).await;
        reseed(&runtime);
        seed_with(&runtime, key, fake_owner());
        assert!(matches!(
            runtime.route(&syn(key, 3), [0, 0]),
            Route::Relay(_)
        ));
        assert!(runtime.nat.find(NatKey::from_flow(key)).is_some());

        // The sniffed domain does not match the deferred rule: the flow keeps the
        // profile default, so changing that rule's node must not retire it.
        runtime
            .nat
            .set_domain(NatKey::from_flow(key), "www.other.example");
        let mut changed = config.clone();
        changed.proxies[0].port = 1081;
        reseed(&runtime);
        runtime.on_policy_updated(Arc::new(Policy::new(changed).await));
        assert!(runtime.nat.find(NatKey::from_flow(key)).is_some());
        assert!(runtime.flows.lock().unwrap().active.contains_key(&key));

        // Once the domain matches, a changed node changes the effective path.
        runtime
            .nat
            .set_domain(NatKey::from_flow(key), "www.corp.example");
        let mut changed = config.clone();
        changed.proxies[0].port = 1082;
        reseed(&runtime);
        runtime.on_policy_updated(Arc::new(Policy::new(changed).await));
        assert!(runtime.nat.find(NatKey::from_flow(key)).is_none());
        assert!(!runtime.flows.lock().unwrap().active.contains_key(&key));
    }

    #[tokio::test]
    async fn direct_interface_udp_plan_uses_the_interface_path() {
        let mut config = AppConfig::default();
        config.settings.bypass_lan = true;
        config.settings.bypass_hosts = vec!["203.0.113.9".into()];
        let policy = Policy::new(config).await;
        let mut proxy = proxy_at(0);
        proxy.protocol = ProxyProtocol::DirectInterface;
        proxy.interface_name = Some("Ethernet".into());
        let decision = Decision {
            action: RuleAction::Proxy,
            proxy: Some(proxy.clone()),
            ..Decision::direct()
        };
        // Public destination: forwarded through the interface-bound socket.
        let public: SocketAddrV4 = "203.0.113.7:443".parse().unwrap();
        let plan = plan_udp_route(&policy, decision.clone(), public, false, None);
        assert_eq!(plan.decision.action, RuleAction::Proxy);
        assert_eq!(plan.path, Some(udp::Path::DirectInterface));
        assert!(plan.reason.is_none());

        // bypassHosts still wins.
        let bypassed: SocketAddrV4 = "203.0.113.9:53".parse().unwrap();
        let plan = plan_udp_route(&policy, decision.clone(), bypassed, false, None);
        assert_eq!(plan.decision.action, RuleAction::Direct);
        assert_eq!(plan.reason, Some("Bypassed via bypassHosts"));
        assert!(plan.path.is_none());

        // The LAN policy is applied before selecting the interface path.
        let private: SocketAddrV4 = "192.168.1.10:443".parse().unwrap();
        let plan = plan_udp_route(&policy, decision.clone(), private, false, None);
        assert_eq!(plan.decision.action, RuleAction::Direct);
        assert_eq!(plan.reason, Some("Private LAN fallback (allowLan=false)"));
        assert!(plan.path.is_none());

        // A DirectInterface proxy that allows LAN keeps the interface path.
        let mut allow_lan = proxy;
        allow_lan.allow_lan = true;
        let decision = Decision {
            action: RuleAction::Proxy,
            proxy: Some(allow_lan),
            ..Decision::direct()
        };
        let plan = plan_udp_route(&policy, decision, private, false, None);
        assert_eq!(plan.decision.action, RuleAction::Proxy);
        assert_eq!(plan.path, Some(udp::Path::DirectInterface));
    }

    #[tokio::test]
    async fn private_dns_resolvers_follow_the_lan_policy_in_udp_routing() {
        let private: SocketAddrV4 = "192.168.1.1:53".parse().unwrap();
        let public: SocketAddrV4 = "9.9.9.9:53".parse().unwrap();
        for (bypass_lan, allow_lan) in [(true, false), (true, true), (false, false), (false, true)]
        {
            let mut config = config(RuleAction::Proxy, allow_lan);
            config.settings.bypass_lan = bypass_lan;
            let policy = Policy::new(config).await;
            let decision = policy.rules.decide(&[Process::unknown(OWNER)], private);
            let plan = plan_udp_route(&policy, decision, private, true, Some("www.example.org"));
            let label = format!("bypass_lan={bypass_lan} allow_lan={allow_lan}");
            let expected = if bypass_lan && !allow_lan {
                RuleAction::Direct
            } else {
                RuleAction::Proxy
            };
            assert_eq!(plan.decision.action, expected, "{label}");
            if expected == RuleAction::Direct {
                assert_eq!(
                    plan.reason,
                    Some("Private LAN fallback (allowLan=false)"),
                    "{label}"
                );
                assert!(plan.path.is_none(), "{label}");
            } else {
                // udp_relay is disabled, so the original resolver is dialed over TCP.
                assert_eq!(plan.path, Some(udp::Path::DnsTcp), "{label}");
                assert_eq!(plan.reason, Some("DNS-over-TCP via proxy"), "{label}");
            }

            // Public resolvers are never LAN-bypassed.
            let decision = policy.rules.decide(&[Process::unknown(OWNER)], public);
            let plan = plan_udp_route(&policy, decision, public, true, Some("www.example.org"));
            assert_eq!(plan.decision.action, RuleAction::Proxy, "{label}");
            assert_eq!(plan.path, Some(udp::Path::DnsTcp), "{label}");
        }

        // A proxy with UDP support uses ASSOCIATE for private resolvers when LAN is allowed.
        let mut config = config(RuleAction::Proxy, true);
        config.settings.bypass_lan = true;
        config.proxies[0].udp_relay = true;
        let policy = Policy::new(config).await;
        let decision = policy.rules.decide(&[Process::unknown(OWNER)], private);
        let plan = plan_udp_route(&policy, decision, private, true, Some("www.example.org"));
        assert_eq!(plan.decision.action, RuleAction::Proxy);
        assert_eq!(plan.path, Some(udp::Path::Associate));
    }
}
