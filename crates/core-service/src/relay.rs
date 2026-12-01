use std::{
    collections::{hash_map::Entry, HashMap},
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

use shared::{LogCategory, LogLevel, ProxyConfig, RuleAction};
use tokio::{
    io::{self as aio, AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{oneshot, watch, Notify},
    task::JoinSet,
};

use crate::{
    packet::FlowKey,
    process::{proxy_allows_lan, Decision},
    sniffer,
    targets::BypassHosts,
    telemetry::Telemetry,
    upstream::{self, UpstreamError, UpstreamStream, CONNECT_TIMEOUT},
};

const ACCEPT_TIMEOUT: Duration = Duration::from_secs(30);
const CLOSE_LINGER: Duration = Duration::from_secs(15);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Clone, Copy, Debug, Hash, Eq, PartialEq)]
pub(crate) struct NatKey {
    local: SocketAddrV4,
    remote_ip: Ipv4Addr,
}

impl NatKey {
    pub fn new(local: SocketAddrV4, remote_ip: Ipv4Addr) -> Self {
        Self { local, remote_ip }
    }

    pub fn from_flow(key: FlowKey) -> Self {
        Self::new(key.local, *key.remote.ip())
    }

    pub fn from_relay_reply(key: FlowKey) -> Self {
        // The outgoing relay reply runs from app_ip:relay_port to remote_ip:app_port.
        Self::new(
            SocketAddrV4::new(*key.local.ip(), key.remote.port()),
            *key.remote.ip(),
        )
    }
}

#[derive(Clone)]
pub(crate) struct Mapping {
    pub flow: FlowKey,
    pub id: u64,
    pub decision: Decision,
    pub bypass_hosts: Option<Arc<BypassHosts>>,
    /// Global bypassLan setting captured when the flow was routed. The relay applies it
    /// only after a deferred destination filter resolved to a proxy decision.
    pub lan_bypass: bool,
    pub interface: [u32; 2],
}

struct NatEntry {
    mapping: Mapping,
    expires: Option<Instant>,
    claimed: Option<oneshot::Sender<()>>,
    /// Domain sniffed from the connection payload, kept for policy re-evaluation.
    domain: Option<String>,
}

#[derive(Default)]
pub(crate) struct NatTable(Mutex<HashMap<NatKey, NatEntry>>);

impl NatTable {
    pub fn insert(&self, key: NatKey, mapping: Mapping) -> bool {
        let entry = NatEntry {
            mapping,
            expires: Some(Instant::now() + ACCEPT_TIMEOUT),
            claimed: None,
            domain: None,
        };
        match self.0.lock().unwrap().entry(key) {
            Entry::Occupied(mut slot)
                if slot.get().claimed.is_some() && slot.get().expires.is_some() =>
            {
                slot.insert(entry);
                true
            }
            Entry::Occupied(_) => false,
            Entry::Vacant(slot) => {
                slot.insert(entry);
                true
            }
        }
    }

    pub fn find(&self, key: NatKey) -> Option<Mapping> {
        self.0
            .lock()
            .unwrap()
            .get(&key)
            .map(|entry| entry.mapping.clone())
    }

    fn claim(&self, key: NatKey) -> Option<(Mapping, oneshot::Receiver<()>)> {
        let mut mappings = self.0.lock().unwrap();
        let entry = mappings.get_mut(&key)?;
        if entry.claimed.is_some() || entry.expires.is_some_and(|expiry| expiry <= Instant::now()) {
            return None;
        }
        let (retire, retired) = oneshot::channel();
        entry.claimed = Some(retire);
        entry.expires = None;
        Some((entry.mapping.clone(), retired))
    }

    fn close(&self, key: NatKey, id: u64) {
        let mut mappings = self.0.lock().unwrap();
        if let Some(entry) = mappings
            .get_mut(&key)
            .filter(|entry| entry.mapping.id == id)
        {
            entry.expires = Some(Instant::now() + CLOSE_LINGER);
        }
    }

    pub fn remove_unclaimed(&self, flow: FlowKey, id: u64) -> bool {
        let key = NatKey::from_flow(flow);
        let mut mappings = self.0.lock().unwrap();
        if mappings
            .get(&key)
            .is_some_and(|entry| entry.mapping.id == id && entry.claimed.is_none())
        {
            mappings.remove(&key);
            true
        } else {
            false
        }
    }

    /// Remove one mapping by key. Dropping a claimed entry retires its relay task.
    pub fn remove(&self, key: NatKey) -> Option<u64> {
        self.0
            .lock()
            .unwrap()
            .remove(&key)
            .map(|entry| entry.mapping.id)
    }

    /// Drop every mapping rejected by `keep` and return their connection ids.
    pub fn remove_unless(&self, mut keep: impl FnMut(&Mapping) -> bool) -> Vec<u64> {
        let keys: Vec<NatKey> = self
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, entry)| !keep(&entry.mapping))
            .map(|(&key, _)| key)
            .collect();
        keys.into_iter()
            .filter_map(|key| self.remove(key))
            .collect()
    }

    /// Record the domain sniffed by the relay so policy updates can re-evaluate the
    /// connection's final route without re-reading the socket.
    pub fn set_domain(&self, key: NatKey, domain: &str) {
        if let Some(entry) = self.0.lock().unwrap().get_mut(&key) {
            entry.domain = Some(domain.to_owned());
        }
    }

    pub fn domain(&self, key: NatKey) -> Option<String> {
        self.0
            .lock()
            .unwrap()
            .get(&key)
            .and_then(|entry| entry.domain.clone())
    }

    pub fn clear(&self) -> Vec<u64> {
        self.0
            .lock()
            .unwrap()
            .drain()
            .map(|(_, entry)| entry.mapping.id)
            .collect()
    }

    // Return only unaccepted handshakes. Connected streams finish their own telemetry.
    pub fn expire(&self) -> Vec<Mapping> {
        let now = Instant::now();
        let mut expired = Vec::new();
        self.0.lock().unwrap().retain(|_, entry| {
            let keep = entry.expires.is_none_or(|deadline| deadline > now);
            if !keep && entry.claimed.is_none() {
                expired.push(entry.mapping.clone());
            }
            keep
        });
        expired
    }
}

pub(crate) async fn run(
    listener: TcpListener,
    nat: Arc<NatTable>,
    telemetry: Arc<Telemetry>,
    mut cancel: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = wait_for_shutdown(&mut cancel) => return Ok(()),
            accepted = listener.accept() => {
                let (client, peer) = accepted?;
                let _ = client.set_nodelay(true);
                let (SocketAddr::V4(local), SocketAddr::V4(peer)) = (client.local_addr()?, peer) else { continue };
                let key = NatKey::new(SocketAddrV4::new(*local.ip(), peer.port()), *peer.ip());
                let Some((mapping, retired)) = nat.claim(key) else { continue };
                let nat = Arc::clone(&nat);
                let telemetry = Arc::clone(&telemetry);
                let mut cancel = cancel.clone();
                streams.spawn(async move {
                    tokio::select! {
                        biased;
                        _ = retired => telemetry.finish(mapping.id, None),
                        () = transfer(client, &mapping, &nat, &telemetry, &mut cancel) => {
                            nat.close(key, mapping.id);
                        }
                    }
                });
            }
            Some(result) = streams.join_next(), if !streams.is_empty() => {
                if let Err(error) = result {
                    tracing::error!(%error, "relay task failed");
                }
            }
        }
    }
}

async fn wait_for_shutdown(cancel: &mut watch::Receiver<bool>) {
    let _ = cancel.wait_for(|stopping| *stopping).await;
}

async fn transfer(
    client: TcpStream,
    mapping: &Mapping,
    nat: &NatTable,
    telemetry: &Telemetry,
    cancel: &mut watch::Receiver<bool>,
) {
    let id = mapping.id;
    let domain = tokio::select! {
        biased;
        () = wait_for_shutdown(cancel) => {
            telemetry.finish(id, None);
            return;
        }
        domain = async {
            if matches!(mapping.flow.remote.port(), 21 | 22 | 25 | 110 | 143 | 587 | 3306)
                && mapping.decision.pending_hosts.is_none() && mapping.bypass_hosts.is_none()
            {
                None
            } else {
                sniffer::peek_domain(&client).await
            }
        } => domain,
    };
    if let Some(domain) = &domain {
        telemetry.domain(id, domain.clone());
        nat.set_domain(NatKey::from_flow(mapping.flow), domain);
    }
    let deferred = mapping.decision.pending_hosts.is_some() || mapping.decision.pending.is_some();
    let (decision, reason) = resolve_mapping_decision(mapping, domain.as_deref());
    if deferred || reason.is_some() {
        telemetry.resolve_decision(id, &decision, reason);
    }
    if decision.action == RuleAction::Block {
        telemetry.route_detail(id, None, Some("blocked"));
        telemetry.finish(id, Some("Blocked by routing policy".into()));
        return;
    }

    let fail = |title, error: &UpstreamError| {
        telemetry.log(
            LogLevel::Warn,
            LogCategory::Proxy,
            title,
            Some(format!("{}: {error}", mapping.flow.remote)),
        );
        telemetry.route_detail(id, None, Some(error.code));
        telemetry.finish(id, Some(error.to_string()));
    };
    let generation = telemetry.health_generation();
    let (stream, used_proxy) = match connect_upstream(
        mapping,
        &decision,
        telemetry,
        domain.as_deref(),
        generation,
        cancel,
    )
    .await
    {
        Ok(upstream) => upstream,
        Err(error) if error.io.kind() == io::ErrorKind::Interrupted => {
            telemetry.finish(id, None);
            return;
        }
        Err(error) => {
            let title = match decision.action {
                RuleAction::Proxy if decision.network_lock => "Locked proxy connection failed",
                RuleAction::Proxy => "Proxy connection failed",
                _ => "Direct relay connection failed",
            };
            fail(title, &error);
            return;
        }
    };

    telemetry.activate(id);
    let proxy = decision.proxy.as_ref().filter(|_| used_proxy);
    let progress = Arc::new(TransferProgress::default());
    let mut client = Counted {
        stream: client,
        telemetry,
        id,
        progress: Arc::clone(&progress),
        health: None,
        is_upstream: false,
    };
    let mut upstream = Counted {
        stream,
        telemetry,
        id,
        progress: Arc::clone(&progress),
        health: proxy.map(|proxy| (proxy, generation)),
        is_upstream: true,
    };
    // The first-response probe is an independent observer: its deadline never
    // interrupts copy_bidirectional, so a slow but healthy response is not killed.
    let mut copy = std::pin::pin!(aio::copy_bidirectional(&mut client, &mut upstream));
    let mut watch_response = std::pin::pin!(observe_first_response(
        &progress, telemetry, proxy, generation
    ));
    let mut observing = proxy.is_some();
    let copied = loop {
        tokio::select! {
            biased;
            () = wait_for_shutdown(cancel) => {
                telemetry.finish(id, None);
                return;
            }
            copied = &mut copy => break copied,
            () = &mut watch_response, if observing => observing = false,
        }
    };
    let mut blackhole = None;
    if let Some(proxy) = proxy {
        if !progress.responded.load(Ordering::Relaxed)
            && !progress.client_reset.load(Ordering::Relaxed)
        {
            if progress.wrote.load(Ordering::Relaxed) {
                let failure = if progress.upstream_eof.load(Ordering::Relaxed) {
                    UpstreamError::protocol(
                        "Proxy tunnel closed without returning any response bytes",
                    )
                } else if let Err(error) = &copied {
                    classify_relay_io(error)
                } else {
                    UpstreamError::timeout(
                        "Proxy tunnel returned no response bytes before the deadline",
                    )
                };
                if !progress.health_observed.load(Ordering::Relaxed) {
                    telemetry.record_proxy_result(proxy, generation, Err(&failure));
                }
                blackhole = Some(failure);
            } else if copied.is_ok() && !progress.health_observed.load(Ordering::Relaxed) {
                telemetry.record_proxy_result(proxy, generation, Ok(()));
            }
        }
    }
    match (blackhole, copied) {
        (Some(error), _) => fail("Proxy tunnel failed", &error),
        (_, Err(error)) if !is_graceful_teardown(&error) => {
            fail("Relay I/O failed", &error.into());
        }
        _ => telemetry.finish(id, None),
    }
}

/// Independent first-response health probe. When the first request byte reached the
/// upstream but no response byte arrives within `RESPONSE_TIMEOUT`, the proxy health is
/// penalized. The relay itself is never cancelled by this deadline.
async fn observe_first_response(
    progress: &TransferProgress,
    telemetry: &Telemetry,
    proxy: Option<&ProxyConfig>,
    generation: u64,
) {
    let Some(proxy) = proxy else {
        return;
    };
    while !progress.wrote.load(Ordering::Relaxed) {
        progress.changed.notified().await;
    }
    let deadline = tokio::time::sleep(RESPONSE_TIMEOUT);
    tokio::pin!(deadline);
    loop {
        if progress.responded.load(Ordering::Relaxed)
            || progress.upstream_eof.load(Ordering::Relaxed)
        {
            return;
        }
        tokio::select! {
            biased;
            () = &mut deadline => break,
            () = progress.changed.notified() => {}
        }
    }
    if progress.responded.load(Ordering::Relaxed)
        || progress.upstream_eof.load(Ordering::Relaxed)
        || progress.client_reset.load(Ordering::Relaxed)
    {
        return;
    }
    progress.health_observed.store(true, Ordering::Relaxed);
    telemetry.record_proxy_result(
        proxy,
        generation,
        Err(&UpstreamError::timeout(
            "Proxy tunnel returned no response bytes before the deadline",
        )),
    );
}

/// Finish a mapping's decision once the sniffed domain is known. bypassHosts and the
/// LAN policy are applied only after the final rule is known, so a deferred rule that
/// does not match cannot hide a later Block or proxy node.
fn resolve_mapping_decision(
    mapping: &Mapping,
    domain: Option<&str>,
) -> (Decision, Option<&'static str>) {
    let remote_ip = *mapping.flow.remote.ip();
    let mut decision = mapping.decision.resolve_domain(remote_ip, domain);
    let mut reason = None;
    if decision.action == RuleAction::Proxy {
        if mapping
            .bypass_hosts
            .as_ref()
            .is_some_and(|hosts| hosts.matches(remote_ip, domain))
        {
            decision.use_direct();
            reason = Some("Bypassed via bypassHosts");
        } else if mapping.lan_bypass && !proxy_allows_lan(&decision) {
            decision.use_direct();
            reason = Some("Private LAN fallback (allowLan=false)");
        }
    }
    (decision, reason)
}

fn classify_relay_io(error: &io::Error) -> UpstreamError {
    UpstreamError::from(io::Error::new(error.kind(), error.to_string()))
}

fn is_graceful_teardown(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotConnected
            | io::ErrorKind::UnexpectedEof
    ) || matches!(error.raw_os_error(), Some(10053 | 10054 | 10058))
}

async fn connect_upstream(
    mapping: &Mapping,
    decision: &Decision,
    telemetry: &Telemetry,
    domain: Option<&str>,
    generation: u64,
    cancel: &mut watch::Receiver<bool>,
) -> Result<(UpstreamStream, bool), UpstreamError> {
    tokio::select! {
        biased;
        () = wait_for_shutdown(cancel) => Err(io::Error::new(io::ErrorKind::Interrupted, "Relay shutting down").into()),
        upstream = dial_upstream(mapping, decision, telemetry, domain, generation) => upstream,
    }
}

async fn dial_upstream(
    mapping: &Mapping,
    decision: &Decision,
    telemetry: &Telemetry,
    domain: Option<&str>,
    generation: u64,
) -> Result<(UpstreamStream, bool), UpstreamError> {
    let remote = mapping.flow.remote;
    if decision.action == RuleAction::Proxy {
        let proxy = decision
            .proxy
            .as_ref()
            .ok_or_else(|| UpstreamError::protocol("No enabled upstream proxy is configured"))?;
        match upstream::connect(proxy, remote, domain).await {
            Ok(stream) => return Ok((stream, true)),
            Err(error) => {
                telemetry.record_proxy_result(proxy, generation, Err(&error));
                if decision.network_lock || !proxy.fallback_direct {
                    return Err(error);
                }
                telemetry.log(
                    LogLevel::Warn,
                    LogCategory::Proxy,
                    "Proxy connect failed; retrying directly",
                    Some(format!("{remote}: {error}")),
                );
                telemetry.resolve_route(mapping.id, RuleAction::Direct, decision.rule_id.is_some());
                telemetry.route_detail(
                    mapping.id,
                    Some("Fallback direct after proxy failure"),
                    Some(error.code),
                );
            }
        }
    }
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(remote))
        .await
        .map_err(|_| UpstreamError::timeout("Direct connection timed out"))?
        .map_err(UpstreamError::destination)?;
    Ok((UpstreamStream::Tcp(stream), false))
}

#[derive(Default)]
struct TransferProgress {
    wrote: AtomicBool,
    responded: AtomicBool,
    upstream_eof: AtomicBool,
    client_reset: AtomicBool,
    health_observed: AtomicBool,
    changed: Notify,
}

impl TransferProgress {
    fn mark(&self, flag: &AtomicBool) -> bool {
        let first = !flag.swap(true, Ordering::Relaxed);
        if first {
            // notify_one keeps a permit when the observer is not waiting yet.
            self.changed.notify_one();
        }
        first
    }
}

struct Counted<'a, S> {
    stream: S,
    telemetry: &'a Telemetry,
    id: u64,
    progress: Arc<TransferProgress>,
    health: Option<(&'a ProxyConfig, u64)>,
    is_upstream: bool,
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buffer);
        match &result {
            Poll::Ready(Ok(())) if self.is_upstream => {
                if buffer.filled().len() > before {
                    if self.progress.mark(&self.progress.responded) {
                        if let Some((proxy, generation)) = self.health {
                            self.telemetry
                                .record_proxy_result(proxy, generation, Ok(()));
                        }
                    }
                } else {
                    self.progress.mark(&self.progress.upstream_eof);
                }
            }
            Poll::Ready(Err(error)) if !self.is_upstream && is_graceful_teardown(error) => {
                self.progress.mark(&self.progress.client_reset);
            }
            _ => {}
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, bytes);
        match &result {
            Poll::Ready(Ok(count)) => {
                let (up, down) = if self.is_upstream {
                    if *count > 0 {
                        self.progress.mark(&self.progress.wrote);
                    }
                    (*count, 0)
                } else {
                    (0, *count)
                };
                self.telemetry.bytes(self.id, up, down);
            }
            Poll::Ready(Err(error)) if !self.is_upstream && is_graceful_teardown(error) => {
                self.progress.mark(&self.progress.client_reset);
            }
            _ => {}
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_shutdown(cx);
        if matches!(&result, Poll::Ready(Err(error)) if !self.is_upstream && is_graceful_teardown(error))
        {
            self.progress.mark(&self.progress.client_reset);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::{Process, Rules};
    use shared::{
        AppConfig, ConnectionState, ProxyAuth, ProxyConfig, ProxyProtocol, Rule, RuleMatcher,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        time::timeout,
    };

    #[test]
    fn graceful_teardown_matches_socket_shutdown_errors() {
        use io::ErrorKind::*;

        for kind in [
            ConnectionReset,
            ConnectionAborted,
            BrokenPipe,
            NotConnected,
            UnexpectedEof,
        ] {
            assert!(is_graceful_teardown(&io::Error::from(kind)), "{kind:?}");
        }
        for code in [10053, 10054, 10058] {
            assert!(
                is_graceful_teardown(&io::Error::from_raw_os_error(code)),
                "{code}"
            );
        }
        for kind in [TimedOut, ConnectionRefused] {
            assert!(!is_graceful_teardown(&io::Error::from(kind)), "{kind:?}");
        }
    }

    #[tokio::test]
    async fn established_proxy_transfer_closes_without_warning_after_client_resets() {
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(relay.local_addr().unwrap())
            .await
            .unwrap();
        let (accepted, _) = relay.accept().await.unwrap();
        let flow = FlowKey {
            local: client.local_addr().unwrap().to_string().parse().unwrap(),
            remote: "203.0.113.1:443".parse().unwrap(),
        };
        let decision = Decision {
            action: RuleAction::Proxy,
            proxy: Some(ProxyConfig {
                id: "mock".into(),
                name: "Mock".into(),
                protocol: ProxyProtocol::Socks5,
                host: "127.0.0.1".into(),
                port: proxy.local_addr().unwrap().port(),
                auth: None,
                interface_name: None,
                allow_lan: false,
                udp_relay: false,
                skip_tls_verify: false,
                fallback_direct: false,
                enabled: true,
            }),
            ..Decision::direct()
        };
        let telemetry = Telemetry::new(None);
        let id = telemetry.open(
            flow,
            &crate::process::Process::unknown(1),
            &decision,
            true,
            None,
        );
        let mapping = Mapping {
            flow,
            id,
            decision,
            bypass_hosts: None,
            lan_bypass: false,
            interface: [0, 0],
        };
        let (_shutdown, mut cancel) = watch::channel(false);
        let nat = NatTable::default();

        let proxy_side = async {
            let (mut socket, _) = proxy.accept().await.unwrap();
            let mut greeting = [0; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            socket.write_all(&[5, 0]).await.unwrap();
            let mut connect = [0; 10];
            socket.read_exact(&mut connect).await.unwrap();
            assert_eq!(connect, [5, 1, 0, 1, 203, 0, 113, 1, 1, 187]);
            socket
                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();

            let mut request = [0; 4];
            socket.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"ping");
            socket.write_all(b"pong").await.unwrap();
            // Keep the proxy open so the client reset is what ends the relay.
            assert_eq!(socket.read(&mut [0; 1]).await.unwrap(), 0);
        };
        let client_side = async move {
            let mut client = client;
            client.write_all(b"ping").await.unwrap();
            let mut response = [0; 4];
            client.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"pong");
            client.set_zero_linger().unwrap();
            drop(client);
        };

        timeout(Duration::from_secs(3), async {
            tokio::join!(
                proxy_side,
                client_side,
                transfer(accepted, &mapping, &nat, &telemetry, &mut cancel)
            )
        })
        .await
        .unwrap();

        let snapshot = telemetry.connections(true, Some(1)).remove(0);
        assert_eq!(snapshot.state, ConnectionState::Closed);
        assert!(snapshot.error.is_none());
        assert_eq!((snapshot.bytes_up, snapshot.bytes_down), (4, 4));
        assert!(telemetry.logs(None).is_empty());
    }

    #[tokio::test]
    async fn zero_byte_tunnel_penalizes_health_but_client_reset_does_not() {
        use shared::{AppConfig, IpcEvent, ProxyHealthStatus, ServiceStatus};

        for client_reset in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (accepted, _) = listener.accept().await.unwrap();
            let proxy = upstream::mock_proxy(
                ProxyProtocol::Socks5,
                proxy_listener.local_addr().unwrap().port(),
            );
            let telemetry = Telemetry::new(None);
            let mut config = AppConfig::default();
            config.proxies.push(proxy.clone());
            telemetry.update_config(&config);
            let decision = Decision {
                action: RuleAction::Proxy,
                proxy: Some(proxy),
                ..Decision::direct()
            };
            let flow = FlowKey {
                local: client.local_addr().unwrap().to_string().parse().unwrap(),
                remote: "203.0.113.1:443".parse().unwrap(),
            };
            let id = telemetry.open(
                flow,
                &crate::process::Process::unknown(1),
                &decision,
                true,
                None,
            );
            let mapping = Mapping {
                flow,
                id,
                decision,
                bypass_hosts: None,
                lan_bypass: false,
                interface: [0, 0],
            };
            let (_shutdown, mut cancel) = watch::channel(false);
            let nat = NatTable::default();
            let (sent, seen) = oneshot::channel();
            let proxy_side = async {
                let (mut stream, _) = proxy_listener.accept().await.unwrap();
                stream.read_exact(&mut [0; 3]).await.unwrap();
                stream.write_all(&[5, 0]).await.unwrap();
                stream.read_exact(&mut [0; 10]).await.unwrap();
                stream
                    .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                    .await
                    .unwrap();
                let mut request = [0; 4];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(&request, b"ping");
                sent.send(()).unwrap();
                if client_reset {
                    assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
                } else {
                    stream.shutdown().await.unwrap();
                }
            };
            let client_side = async {
                let mut client = client;
                client.write_all(b"ping").await.unwrap();
                seen.await.unwrap();
                if client_reset {
                    client.set_zero_linger().unwrap();
                    drop(client);
                } else {
                    // Keep the client write side open. Upstream EOF must end the relay.
                    assert_eq!(client.read(&mut [0; 1]).await.unwrap(), 0);
                }
            };
            timeout(Duration::from_secs(3), async {
                tokio::join!(
                    proxy_side,
                    client_side,
                    transfer(accepted, &mapping, &nat, &telemetry, &mut cancel)
                )
            })
            .await
            .unwrap();
            let snapshot = telemetry.connections(true, Some(1)).remove(0);
            let mut events = telemetry.events.subscribe();
            telemetry.tick(&ServiceStatus {
                running: true,
                started_at_ms: None,
                uptime_secs: 1,
                service_pid: 0,
                core_version: "test".into(),
                driver_ready: false,
                active_profile_id: "default".into(),
                last_error: None,
                config_error: None,
                invalid_rule_ids: Vec::new(),
            });
            let IpcEvent::StatsTick(stats) = events.try_recv().unwrap() else {
                panic!("expected stats")
            };
            let health = &stats.proxy_health[0];
            if client_reset {
                assert_eq!(snapshot.state, ConnectionState::Closed);
                assert_eq!(snapshot.failure_code, None);
                assert_eq!(health.status, ProxyHealthStatus::Unknown);
            } else {
                assert_eq!(snapshot.state, ConnectionState::Failed);
                assert_eq!(snapshot.failure_code.as_deref(), Some("protocol_error"));
                assert_eq!(health.status, ProxyHealthStatus::Unreachable);
                assert_eq!(health.last_error_code.as_deref(), Some("protocol_error"));
            }
        }
    }

    #[test]
    fn remove_unclaimed_checks_id_and_preserves_claimed_mappings() {
        let nat = NatTable::default();
        let flow = FlowKey {
            local: "192.0.2.1:55000".parse().unwrap(),
            remote: "203.0.113.2:443".parse().unwrap(),
        };
        let key = NatKey::from_flow(flow);
        let mapping = Mapping {
            flow,
            id: 1,
            decision: Decision::direct(),
            bypass_hosts: None,
            lan_bypass: false,
            interface: [0, 0],
        };
        assert!(!nat.remove_unclaimed(flow, 1));
        assert!(nat.insert(key, mapping.clone()));
        assert!(!nat.remove_unclaimed(flow, 2));
        assert!(nat.remove_unclaimed(flow, 1));
        assert!(nat.find(key).is_none());

        assert!(nat.insert(key, mapping));
        assert_eq!(nat.claim(key).unwrap().0.id, 1);
        assert!(!nat.remove_unclaimed(flow, 1));
        assert_eq!(nat.find(key).unwrap().id, 1);
        nat.close(key, 1);
        assert!(!nat.remove_unclaimed(flow, 1));
        // A closed relay keeps the mapping for late TCP replies and expires it normally.
        nat.0.lock().unwrap().get_mut(&key).unwrap().expires = Some(Instant::now());
        assert!(nat.expire().is_empty());
        assert!(nat.find(key).is_none());
    }

    #[test]
    fn insert_replaces_lingering_nat_entry_after_relay_closes() {
        let nat = NatTable::default();
        let flow = FlowKey {
            local: "192.0.2.1:55000".parse().unwrap(),
            remote: "203.0.113.2:443".parse().unwrap(),
        };
        let key = NatKey::from_flow(flow);
        let original = Mapping {
            flow,
            id: 1,
            decision: Decision::direct(),
            bypass_hosts: None,
            lan_bypass: false,
            interface: [0, 0],
        };
        let replacement = Mapping {
            id: 2,
            ..original.clone()
        };
        assert!(nat.insert(key, original));
        assert!(!nat.insert(key, replacement.clone()));
        assert_eq!(nat.claim(key).unwrap().0.id, 1);
        assert!(!nat.insert(key, replacement.clone()));

        nat.close(key, 1);
        assert!(nat.insert(key, replacement));
        assert_eq!(nat.claim(key).unwrap().0.id, 2);
        nat.close(key, 1);
        assert!(nat.0.lock().unwrap().get(&key).unwrap().expires.is_none());
    }

    #[test]
    fn clearing_nat_cancels_claimed_relays_and_removes_lingering_entries() {
        let nat = NatTable::default();
        let flow = FlowKey {
            local: "192.0.2.1:55000".parse().unwrap(),
            remote: "203.0.113.2:443".parse().unwrap(),
        };
        let lingering_flow = FlowKey {
            local: "192.0.2.1:55001".parse().unwrap(),
            ..flow
        };
        for (flow, id) in [(flow, 1), (lingering_flow, 2)] {
            assert!(nat.insert(
                NatKey::from_flow(flow),
                Mapping {
                    flow,
                    id,
                    decision: Decision::direct(),
                    bypass_hosts: None,
                    lan_bypass: false,
                    interface: [0, 0],
                }
            ));
        }
        let active = NatKey::from_flow(flow);
        let lingering = NatKey::from_flow(lingering_flow);
        let (_, mut retired) = nat.claim(active).unwrap();
        let _ = nat.claim(lingering).unwrap();
        nat.close(lingering, 2);
        assert_eq!(retired.try_recv(), Err(oneshot::error::TryRecvError::Empty));

        let mut ids = nat.clear();
        ids.sort_unstable();
        assert_eq!(ids, [1, 2]);
        assert_eq!(
            retired.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        );
        assert!(nat.find(active).is_none());
        assert!(nat.find(lingering).is_none());
    }

    #[test]
    fn nat_lookup_matches_original_flow_and_relay_reply() {
        let key = FlowKey {
            local: "192.0.2.1:55000".parse().unwrap(),
            remote: "203.0.113.2:443".parse().unwrap(),
        };
        let reply = FlowKey {
            local: "192.0.2.1:61000".parse().unwrap(),
            remote: "203.0.113.2:55000".parse().unwrap(),
        };
        assert_eq!(NatKey::from_flow(key), NatKey::from_relay_reply(reply));
    }

    #[tokio::test]
    async fn proxy_failure_retries_directly_only_when_enabled_and_unlocked() {
        for (fallback_direct, network_lock) in
            [(false, false), (false, true), (true, true), (true, false)]
        {
            let destination = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let flow = FlowKey {
                local: "127.0.0.1:50000".parse().unwrap(),
                remote: destination
                    .local_addr()
                    .unwrap()
                    .to_string()
                    .parse()
                    .unwrap(),
            };
            let decision = Decision {
                action: RuleAction::Proxy,
                network_lock,
                proxy: Some(ProxyConfig {
                    id: "rejecting".into(),
                    name: "Rejecting proxy".into(),
                    protocol: ProxyProtocol::Socks5,
                    host: "127.0.0.1".into(),
                    port: proxy.local_addr().unwrap().port(),
                    auth: None,
                    interface_name: None,
                    allow_lan: false,
                    udp_relay: false,
                    skip_tls_verify: false,
                    fallback_direct,
                    enabled: true,
                }),
                ..Decision::direct()
            };
            let telemetry = Telemetry::new(None);
            let id = telemetry.open(
                flow,
                &crate::process::Process::unknown(1),
                &decision,
                true,
                None,
            );
            let mapping = Mapping {
                flow,
                id,
                decision,
                bypass_hosts: None,
                lan_bypass: false,
                interface: [0, 0],
            };
            let (_shutdown, mut cancel) = watch::channel(false);
            let reject = async {
                let (mut socket, _) = proxy.accept().await.unwrap();
                let mut greeting = [0; 3];
                socket.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, 0]);
                socket.write_all(&[5, 0]).await.unwrap();
                let mut request = [0; 10];
                socket.read_exact(&mut request).await.unwrap();
                assert_eq!(&request[..4], &[5, 1, 0, 1]);
                socket
                    .write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0])
                    .await
                    .unwrap();
            };
            let connect = connect_upstream(
                &mapping,
                &mapping.decision,
                &telemetry,
                None,
                0,
                &mut cancel,
            );
            let ((), result) = timeout(Duration::from_secs(2), async {
                tokio::join!(reject, connect)
            })
            .await
            .unwrap();
            let snapshot = telemetry.connections(false, Some(1)).remove(0);
            if fallback_direct && !network_lock {
                let (UpstreamStream::Tcp(stream), false) = result.unwrap() else {
                    panic!("expected a direct TCP fallback")
                };
                assert_eq!(
                    stream.peer_addr().unwrap(),
                    destination.local_addr().unwrap()
                );
                assert_eq!(snapshot.action, RuleAction::Direct);
                assert!(snapshot.proxy_id.is_none());
                assert!(telemetry
                    .logs(None)
                    .iter()
                    .any(|entry| matches!(entry.level, LogLevel::Warn)));
            } else {
                assert!(result.err().unwrap().to_string().contains("reply 0x05"));
                assert_eq!(snapshot.action, RuleAction::Proxy);
                assert!(telemetry.logs(None).is_empty());
            }
        }
    }

    #[tokio::test]
    async fn shutdown_cancels_a_stalled_socks5_handshake() {
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mapping = Mapping {
            flow: FlowKey {
                local: "192.0.2.1:55000".parse().unwrap(),
                remote: "203.0.113.2:443".parse().unwrap(),
            },
            id: 1,
            decision: Decision {
                action: RuleAction::Proxy,
                proxy: Some(ProxyConfig {
                    id: "stalled".into(),
                    name: "Stalled proxy".into(),
                    protocol: ProxyProtocol::Socks5,
                    host: "127.0.0.1".into(),
                    port: proxy.local_addr().unwrap().port(),
                    auth: None,
                    interface_name: None,
                    allow_lan: false,
                    udp_relay: false,
                    skip_tls_verify: false,
                    fallback_direct: false,
                    enabled: true,
                }),
                ..Decision::direct()
            },
            bypass_hosts: None,
            lan_bypass: false,
            interface: [0, 0],
        };
        let telemetry = Telemetry::new(None);
        let (shutdown, mut cancel) = watch::channel(false);
        let proxy_side = async {
            let (mut socket, _) = proxy.accept().await.unwrap();
            let mut greeting = [0; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            let cancelled_at = Instant::now();
            shutdown.send(true).unwrap();
            assert_eq!(
                timeout(Duration::from_millis(300), socket.read(&mut [0; 1]))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
            cancelled_at
        };
        let connect = async {
            let result = connect_upstream(
                &mapping,
                &mapping.decision,
                &telemetry,
                None,
                0,
                &mut cancel,
            )
            .await;
            assert_eq!(result.err().unwrap().io.kind(), io::ErrorKind::Interrupted);
            Instant::now()
        };
        let (cancelled_at, finished_at) = timeout(Duration::from_secs(2), async {
            tokio::join!(proxy_side, connect)
        })
        .await
        .unwrap();
        assert!(finished_at.duration_since(cancelled_at) < Duration::from_millis(300));
    }

    fn domain_filter(remote: SocketAddrV4) -> Option<Arc<crate::targets::HostPatterns>> {
        let rule = shared::Rule {
            id: "domains".into(),
            profile_id: "default".into(),
            name: "Domains".into(),
            enabled: true,
            matcher: shared::RuleMatcher::ProcessName {
                name: "curl.exe".into(),
                include_children: false,
            },
            action: RuleAction::Proxy,
            proxy_id: None,
            network_lock: true,
            priority: 0,
            target_hosts: vec!["*.example.org".into(), "-ads.example.org".into()],
            target_ports: Vec::new(),
        };
        crate::targets::Targets::parse(&rule)
            .unwrap()
            .check(*remote.ip(), remote.port())
            .unwrap()
    }

    #[tokio::test]
    async fn relay_dials_original_ip_for_unmatched_excluded_and_bypassed_domains() {
        for (host, action, bypass) in [
            ("other.test", RuleAction::Proxy, false),
            ("ads.example.org", RuleAction::Proxy, false),
            ("ads.example.org", RuleAction::Block, false),
            ("www.example.org", RuleAction::Proxy, true),
        ] {
            let destination = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut client = TcpStream::connect(relay.local_addr().unwrap())
                .await
                .unwrap();
            let (accepted, _) = relay.accept().await.unwrap();
            let flow = FlowKey {
                local: client.local_addr().unwrap().to_string().parse().unwrap(),
                remote: destination
                    .local_addr()
                    .unwrap()
                    .to_string()
                    .parse()
                    .unwrap(),
            };
            let decision = Decision {
                action,
                pending_hosts: domain_filter(flow.remote),
                network_lock: true,
                rule_id: Some("domains".into()),
                ..Decision::direct()
            };
            let telemetry = Telemetry::new(None);
            let id = telemetry.open(
                flow,
                &crate::process::Process::unknown(1),
                &decision,
                true,
                None,
            );
            let mapping = Mapping {
                flow,
                id,
                decision,
                bypass_hosts: if bypass {
                    BypassHosts::parse(&["*.example.org".into()]).unwrap()
                } else {
                    None
                },
                lan_bypass: false,
                interface: [0, 0],
            };
            let (_shutdown, mut cancel) = watch::channel(false);
            let nat = NatTable::default();
            let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
            let response = b"HTTP/1.1 204 No Content\r\n\r\n";
            let server = async {
                let (mut socket, _) = destination.accept().await.unwrap();
                let mut bytes = vec![0; request.len()];
                socket.read_exact(&mut bytes).await.unwrap();
                assert_eq!(bytes, request.as_bytes());
                socket.write_all(response).await.unwrap();
                socket.shutdown().await.unwrap();
            };
            let client = async {
                client.write_all(request.as_bytes()).await.unwrap();
                client.shutdown().await.unwrap();
                let mut bytes = Vec::new();
                client.read_to_end(&mut bytes).await.unwrap();
                assert_eq!(bytes, response);
            };
            timeout(Duration::from_secs(2), async {
                tokio::join!(
                    server,
                    client,
                    transfer(accepted, &mapping, &nat, &telemetry, &mut cancel)
                )
            })
            .await
            .unwrap();
            let snapshot = telemetry.connections(true, Some(1)).remove(0);
            assert_eq!(snapshot.domain.as_deref(), Some(host));
            assert_eq!(snapshot.action, RuleAction::Direct);
            assert_eq!(snapshot.state, ConnectionState::Closed);
            assert_eq!(snapshot.rule_id.as_deref(), bypass.then_some("domains"));
            assert_eq!(
                (snapshot.bytes_up, snapshot.bytes_down),
                (request.len() as u64, response.len() as u64)
            );
        }
    }

    #[tokio::test]
    async fn loopback_relay_peeks_domain_authenticates_and_copies_both_ways() {
        let relay = TcpListener::bind("0.0.0.0:0").await.unwrap();
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = (Ipv4Addr::LOCALHOST, relay.local_addr().unwrap().port());
        let mut client = TcpStream::connect(relay_addr).await.unwrap();
        let local: SocketAddrV4 = client.local_addr().unwrap().to_string().parse().unwrap();
        let flow = FlowKey {
            local,
            remote: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 443),
        };
        let decision = Decision {
            action: RuleAction::Proxy,
            network_lock: true,
            pending_hosts: domain_filter(flow.remote),
            proxy: Some(ProxyConfig {
                id: "mock".into(),
                name: "Mock".into(),
                protocol: ProxyProtocol::Socks5,
                host: "127.0.0.1".into(),
                port: proxy.local_addr().unwrap().port(),
                auth: Some(ProxyAuth {
                    username: "alice".into(),
                    password: "secret".into(),
                }),
                interface_name: None,
                allow_lan: false,
                udp_relay: false,
                skip_tls_verify: false,
                fallback_direct: true,
                enabled: true,
            }),
            ..Decision::direct()
        };
        let telemetry = Telemetry::new(None);
        let id = telemetry.open(
            flow,
            &crate::process::Process::unknown(1),
            &decision,
            true,
            None,
        );
        let nat = Arc::new(NatTable::default());
        assert!(nat.insert(
            NatKey::from_flow(flow),
            Mapping {
                flow,
                id,
                decision,
                bypass_hosts: None,
                lan_bypass: false,
                interface: [0, 0]
            }
        ));
        let (shutdown, cancel) = watch::channel(false);
        let relay_task = tokio::spawn(run(relay, Arc::clone(&nat), Arc::clone(&telemetry), cancel));
        let request = b"GET / HTTP/1.1\r\nHost: WWW.Example.org\r\n\r\n";
        let response = b"HTTP/1.1 204 No Content\r\n\r\n";
        let proxy_side = async {
            let (mut socket, _) = proxy.accept().await.unwrap();
            let mut greeting = [0; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 2]);
            socket.write_all(&[5, 2]).await.unwrap();
            let mut credentials = [0; 14];
            socket.read_exact(&mut credentials).await.unwrap();
            assert_eq!(&credentials, b"\x01\x05alice\x06secret");
            socket.write_all(&[1, 0]).await.unwrap();
            let mut header = [0; 5];
            socket.read_exact(&mut header).await.unwrap();
            assert_eq!(header, [5, 1, 0, 3, 15]);
            let mut target = [0; 17];
            socket.read_exact(&mut target).await.unwrap();
            assert_eq!(&target, b"www.example.org\x01\xbb");
            socket
                .write_all(&[5, 0, 0, 3, 1, b'x', 0, 0])
                .await
                .unwrap();
            let mut received = vec![0; request.len()];
            socket.read_exact(&mut received).await.unwrap();
            assert_eq!(received, request);
            socket.write_all(response).await.unwrap();
            socket.shutdown().await.unwrap();
        };
        let client_side = async {
            client.write_all(&request[..9]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            client.write_all(&request[9..]).await.unwrap();
            client.shutdown().await.unwrap();
            let mut received = Vec::new();
            client.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, response);
        };
        timeout(Duration::from_secs(3), async {
            tokio::join!(proxy_side, client_side)
        })
        .await
        .unwrap();
        let snapshot = timeout(Duration::from_secs(1), async {
            loop {
                let snapshot = telemetry.connections(true, Some(1)).remove(0);
                if snapshot.state == ConnectionState::Closed {
                    break snapshot;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(snapshot.domain.as_deref(), Some("www.example.org"));
        assert_eq!(
            (snapshot.bytes_up, snapshot.bytes_down),
            (request.len() as u64, response.len() as u64)
        );
        shutdown.send(true).unwrap();
        relay_task.await.unwrap().unwrap();
    }

    const OWNER: u32 = u32::MAX - 7;

    fn owner() -> Process {
        Process::unknown(OWNER)
    }

    fn proxy(id: &str, port: u16) -> ProxyConfig {
        let mut proxy = crate::upstream::mock_proxy(ProxyProtocol::Socks5, port);
        proxy.id = id.into();
        proxy.name = format!("Proxy {id}");
        proxy
    }

    fn rule(
        id: &str,
        priority: i32,
        action: RuleAction,
        proxy_id: Option<&str>,
        hosts: &[&str],
    ) -> Rule {
        Rule {
            id: id.into(),
            profile_id: "default".into(),
            name: format!("Rule {id}"),
            enabled: true,
            matcher: RuleMatcher::ProcessName {
                name: owner().name,
                include_children: false,
            },
            action,
            proxy_id: proxy_id.map(str::to_owned),
            network_lock: false,
            priority,
            target_hosts: hosts.iter().map(|host| (*host).into()).collect(),
            target_ports: Vec::new(),
        }
    }

    fn config(proxies: Vec<ProxyConfig>, rules: Vec<Rule>) -> AppConfig {
        AppConfig {
            proxies,
            rules,
            ..AppConfig::default()
        }
    }

    async fn socks5_connect(socket: &mut TcpStream) {
        let mut greeting = [0; 3];
        socket.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting[..2], [5, 1]);
        socket.write_all(&[5, 0]).await.unwrap();
        let mut header = [0; 4];
        socket.read_exact(&mut header).await.unwrap();
        assert_eq!(&header[..3], &[5, 1, 0]);
        let rest = match header[3] {
            1 => 6,
            3 => {
                let mut len = [0; 1];
                socket.read_exact(&mut len).await.unwrap();
                usize::from(len[0]) + 2
            }
            4 => 18,
            other => panic!("unexpected SOCKS5 address type {other}"),
        };
        let mut target = vec![0; rest];
        socket.read_exact(&mut target).await.unwrap();
        socket
            .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
    }

    struct Harness {
        relay: TcpListener,
        telemetry: Arc<Telemetry>,
        nat: NatTable,
        client: TcpStream,
        flow: FlowKey,
        decision: Decision,
    }

    async fn harness(config: &AppConfig, remote: SocketAddrV4) -> Harness {
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(relay.local_addr().unwrap())
            .await
            .unwrap();
        let flow = FlowKey {
            local: client.local_addr().unwrap().to_string().parse().unwrap(),
            remote,
        };
        let decision = Rules::compile(config).decide(std::slice::from_ref(&owner()), remote);
        let telemetry = Telemetry::new(None);
        Harness {
            relay,
            telemetry,
            nat: NatTable::default(),
            client,
            flow,
            decision,
        }
    }

    impl Harness {
        fn mapping(&self) -> (u64, Mapping) {
            let id = self
                .telemetry
                .open(self.flow, &owner(), &self.decision, true, None);
            (
                id,
                Mapping {
                    flow: self.flow,
                    id,
                    decision: self.decision.clone(),
                    bypass_hosts: None,
                    lan_bypass: false,
                    interface: [0, 0],
                },
            )
        }
    }

    #[tokio::test]
    async fn deferred_domain_rule_falls_through_to_the_next_matching_proxy() {
        let proxy_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = config(
            vec![
                proxy("proxy-a", proxy_a.local_addr().unwrap().port()),
                proxy("proxy-b", proxy_b.local_addr().unwrap().port()),
            ],
            vec![
                rule(
                    "rule-a",
                    0,
                    RuleAction::Proxy,
                    Some("proxy-a"),
                    &["*.first.example"],
                ),
                rule(
                    "rule-b",
                    1,
                    RuleAction::Proxy,
                    Some("proxy-b"),
                    &["*.second.example"],
                ),
            ],
        );
        let harness = harness(&config, "203.0.113.9:443".parse().unwrap()).await;
        assert_eq!(harness.decision.rule_id.as_deref(), Some("rule-a"));
        assert!(harness.decision.pending_hosts.is_some());
        let (accepted, _) = harness.relay.accept().await.unwrap();
        let (_, mapping) = harness.mapping();
        let (_shutdown, mut cancel) = watch::channel(false);
        let request = b"GET / HTTP/1.1\r\nHost: www.second.example\r\n\r\n";
        let response = b"HTTP/1.1 204 No Content\r\n\r\n";
        let proxy_side = async {
            let (mut socket, _) = proxy_b.accept().await.unwrap();
            socks5_connect(&mut socket).await;
            let mut received = vec![0; request.len()];
            socket.read_exact(&mut received).await.unwrap();
            assert_eq!(received, request);
            socket.write_all(response).await.unwrap();
            socket.shutdown().await.unwrap();
        };
        let client_side = async {
            let mut client = harness.client;
            client.write_all(request).await.unwrap();
            client.shutdown().await.unwrap();
            let mut bytes = Vec::new();
            client.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, response);
        };
        timeout(Duration::from_secs(3), async {
            tokio::join!(
                proxy_side,
                client_side,
                transfer(
                    accepted,
                    &mapping,
                    &harness.nat,
                    &harness.telemetry,
                    &mut cancel
                )
            )
        })
        .await
        .unwrap();
        let snapshot = harness.telemetry.connections(true, Some(1)).remove(0);
        assert_eq!(snapshot.action, RuleAction::Proxy);
        assert_eq!(snapshot.rule_id.as_deref(), Some("rule-b"));
        assert_eq!(snapshot.rule_name.as_deref(), Some("Rule rule-b"));
        assert_eq!(snapshot.proxy_id.as_deref(), Some("proxy-b"));
        assert_eq!(snapshot.proxy_name.as_deref(), Some("Proxy proxy-b"));
        assert_eq!(
            snapshot.match_reason.as_deref(),
            Some("Matched rule: Rule rule-b")
        );
        assert_eq!(snapshot.state, ConnectionState::Closed);
        // The first rule's node must never be dialed.
        assert!(timeout(Duration::from_millis(150), proxy_a.accept())
            .await
            .is_err());
    }

    #[tokio::test]
    async fn deferred_domain_rule_falls_through_to_a_later_block_rule() {
        let proxy_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = config(
            vec![proxy("proxy-a", proxy_a.local_addr().unwrap().port())],
            vec![
                rule(
                    "rule-a",
                    0,
                    RuleAction::Proxy,
                    Some("proxy-a"),
                    &["*.first.example"],
                ),
                rule("rule-b", 1, RuleAction::Block, None, &["*.second.example"]),
            ],
        );
        let harness = harness(&config, "203.0.113.9:443".parse().unwrap()).await;
        let (accepted, _) = harness.relay.accept().await.unwrap();
        let (_, mapping) = harness.mapping();
        let (_shutdown, mut cancel) = watch::channel(false);
        let request = b"GET / HTTP/1.1\r\nHost: www.second.example\r\n\r\n";
        let client_side = async {
            let mut client = harness.client;
            client.write_all(request).await.unwrap();
            let mut bytes = Vec::new();
            // A blocked flow is closed immediately, so a reset is expected here.
            let _ = client.read_to_end(&mut bytes).await;
            assert!(bytes.is_empty());
        };
        timeout(Duration::from_secs(3), async {
            tokio::join!(
                client_side,
                transfer(
                    accepted,
                    &mapping,
                    &harness.nat,
                    &harness.telemetry,
                    &mut cancel
                )
            )
        })
        .await
        .unwrap();
        let snapshot = harness.telemetry.connections(true, Some(1)).remove(0);
        assert_eq!(snapshot.action, RuleAction::Block);
        assert_eq!(snapshot.rule_id.as_deref(), Some("rule-b"));
        assert_eq!(snapshot.failure_code.as_deref(), Some("blocked"));
        assert_eq!(snapshot.state, ConnectionState::Failed);
        assert!(timeout(Duration::from_millis(150), proxy_a.accept())
            .await
            .is_err());
    }

    #[tokio::test]
    async fn deferred_domain_rule_falls_back_to_the_profile_default_proxy() {
        let proxy_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_default = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = config(
            vec![
                proxy("proxy-a", proxy_a.local_addr().unwrap().port()),
                proxy("proxy-default", proxy_default.local_addr().unwrap().port()),
            ],
            vec![rule(
                "rule-a",
                0,
                RuleAction::Proxy,
                Some("proxy-a"),
                &["*.first.example"],
            )],
        );
        config.profiles[0].default_action = RuleAction::Proxy;
        config.profiles[0].default_proxy_id = Some("proxy-default".into());
        let harness = harness(&config, "203.0.113.9:443".parse().unwrap()).await;
        let (accepted, _) = harness.relay.accept().await.unwrap();
        let (_, mapping) = harness.mapping();
        let (_shutdown, mut cancel) = watch::channel(false);
        let request = b"GET / HTTP/1.1\r\nHost: www.other.example\r\n\r\n";
        let response = b"HTTP/1.1 204 No Content\r\n\r\n";
        let proxy_side = async {
            let (mut socket, _) = proxy_default.accept().await.unwrap();
            socks5_connect(&mut socket).await;
            let mut received = vec![0; request.len()];
            socket.read_exact(&mut received).await.unwrap();
            assert_eq!(received, request);
            socket.write_all(response).await.unwrap();
            socket.shutdown().await.unwrap();
        };
        let client_side = async {
            let mut client = harness.client;
            client.write_all(request).await.unwrap();
            client.shutdown().await.unwrap();
            let mut bytes = Vec::new();
            client.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, response);
        };
        timeout(Duration::from_secs(3), async {
            tokio::join!(
                proxy_side,
                client_side,
                transfer(
                    accepted,
                    &mapping,
                    &harness.nat,
                    &harness.telemetry,
                    &mut cancel
                )
            )
        })
        .await
        .unwrap();
        let snapshot = harness.telemetry.connections(true, Some(1)).remove(0);
        assert_eq!(snapshot.action, RuleAction::Proxy);
        assert!(snapshot.rule_id.is_none());
        assert!(snapshot.rule_name.is_none());
        assert_eq!(snapshot.proxy_id.as_deref(), Some("proxy-default"));
        assert_eq!(
            snapshot.match_reason.as_deref(),
            Some("Profile default action")
        );
        assert_eq!(snapshot.state, ConnectionState::Closed);
        assert!(timeout(Duration::from_millis(150), proxy_a.accept())
            .await
            .is_err());
    }

    #[tokio::test]
    async fn deferred_domain_rule_falls_back_to_a_blocking_profile_default() {
        let proxy_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut config = config(
            vec![proxy("proxy-a", proxy_a.local_addr().unwrap().port())],
            vec![rule(
                "rule-a",
                0,
                RuleAction::Proxy,
                Some("proxy-a"),
                &["*.first.example"],
            )],
        );
        config.profiles[0].default_action = RuleAction::Block;
        let harness = harness(&config, "203.0.113.9:443".parse().unwrap()).await;
        let (accepted, _) = harness.relay.accept().await.unwrap();
        let (_, mapping) = harness.mapping();
        let (_shutdown, mut cancel) = watch::channel(false);
        let request = b"GET / HTTP/1.1\r\nHost: www.other.example\r\n\r\n";
        let client_side = async {
            let mut client = harness.client;
            client.write_all(request).await.unwrap();
            let mut bytes = Vec::new();
            // A blocked flow is closed immediately, so a reset is expected here.
            let _ = client.read_to_end(&mut bytes).await;
            assert!(bytes.is_empty());
        };
        timeout(Duration::from_secs(3), async {
            tokio::join!(
                client_side,
                transfer(
                    accepted,
                    &mapping,
                    &harness.nat,
                    &harness.telemetry,
                    &mut cancel
                )
            )
        })
        .await
        .unwrap();
        let snapshot = harness.telemetry.connections(true, Some(1)).remove(0);
        assert_eq!(snapshot.action, RuleAction::Block);
        assert!(snapshot.rule_id.is_none());
        assert_eq!(snapshot.failure_code.as_deref(), Some("blocked"));
        assert_eq!(snapshot.state, ConnectionState::Failed);
        assert_eq!(snapshot.error.as_deref(), Some("Blocked by routing policy"));
        assert!(timeout(Duration::from_millis(150), proxy_a.accept())
            .await
            .is_err());
    }

    #[tokio::test]
    async fn missing_domain_skips_domain_rules_and_uses_later_rules_or_default() {
        // Case A: a later rule without a destination filter matches.
        let destination = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = destination
            .local_addr()
            .unwrap()
            .to_string()
            .parse()
            .unwrap();
        let direct_config = config(
            vec![proxy("proxy-a", proxy_a.local_addr().unwrap().port())],
            vec![
                rule(
                    "rule-a",
                    0,
                    RuleAction::Proxy,
                    Some("proxy-a"),
                    &["*.first.example"],
                ),
                rule("rule-b", 1, RuleAction::Direct, None, &[]),
            ],
        );
        let direct_harness = harness(&direct_config, remote).await;
        let (accepted, _) = direct_harness.relay.accept().await.unwrap();
        let (_, mapping) = direct_harness.mapping();
        let (_shutdown, mut cancel) = watch::channel(false);
        let request = b"\x00\x01\x02\x03";
        let response = b"ok";
        let server = async {
            let (mut socket, _) = destination.accept().await.unwrap();
            let mut received = vec![0; request.len()];
            socket.read_exact(&mut received).await.unwrap();
            assert_eq!(received, request);
            socket.write_all(response).await.unwrap();
            socket.shutdown().await.unwrap();
        };
        let client_side = async {
            let mut client = direct_harness.client;
            client.write_all(request).await.unwrap();
            client.shutdown().await.unwrap();
            let mut bytes = Vec::new();
            client.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, response);
        };
        timeout(Duration::from_secs(3), async {
            tokio::join!(
                server,
                client_side,
                transfer(
                    accepted,
                    &mapping,
                    &direct_harness.nat,
                    &direct_harness.telemetry,
                    &mut cancel
                )
            )
        })
        .await
        .unwrap();
        let snapshot = direct_harness
            .telemetry
            .connections(true, Some(1))
            .remove(0);
        assert_eq!(snapshot.action, RuleAction::Direct);
        assert_eq!(snapshot.rule_id.as_deref(), Some("rule-b"));
        assert!(snapshot.proxy_id.is_none());
        assert!(snapshot.domain.is_none());
        assert_eq!(snapshot.state, ConnectionState::Closed);
        assert!(timeout(Duration::from_millis(150), proxy_a.accept())
            .await
            .is_err());

        // Case B: without another candidate the profile default applies.
        let destination = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = destination
            .local_addr()
            .unwrap()
            .to_string()
            .parse()
            .unwrap();
        let default_config = config(
            vec![proxy("proxy-a", proxy_a.local_addr().unwrap().port())],
            vec![rule(
                "rule-a",
                0,
                RuleAction::Proxy,
                Some("proxy-a"),
                &["*.first.example"],
            )],
        );
        let default_harness = harness(&default_config, remote).await;
        let (accepted, _) = default_harness.relay.accept().await.unwrap();
        let (_, mapping) = default_harness.mapping();
        let (_shutdown, mut cancel) = watch::channel(false);
        let request = b"\x00\x01\x02\x03";
        let response = b"ok";
        let server = async {
            let (mut socket, _) = destination.accept().await.unwrap();
            let mut received = vec![0; request.len()];
            socket.read_exact(&mut received).await.unwrap();
            assert_eq!(received, request);
            socket.write_all(response).await.unwrap();
            socket.shutdown().await.unwrap();
        };
        let client_side = async {
            let mut client = default_harness.client;
            client.write_all(request).await.unwrap();
            client.shutdown().await.unwrap();
            let mut bytes = Vec::new();
            client.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, response);
        };
        timeout(Duration::from_secs(3), async {
            tokio::join!(
                server,
                client_side,
                transfer(
                    accepted,
                    &mapping,
                    &default_harness.nat,
                    &default_harness.telemetry,
                    &mut cancel
                )
            )
        })
        .await
        .unwrap();
        let snapshot = default_harness
            .telemetry
            .connections(true, Some(1))
            .remove(0);
        assert_eq!(snapshot.action, RuleAction::Direct);
        assert!(snapshot.rule_id.is_none());
        assert!(snapshot.proxy_id.is_none());
        assert!(snapshot.domain.is_none());
    }

    #[test]
    fn deferred_proxy_decision_applies_bypass_hosts_and_the_lan_policy_after_the_domain() {
        let mut config = AppConfig::default();
        config.settings.bypass_lan = true;
        let mut allow_lan = proxy("proxy-a", 1080);
        allow_lan.allow_lan = true;
        config.proxies = vec![proxy("proxy-a", 1080), allow_lan.clone()];
        config.rules = vec![rule(
            "rule-a",
            0,
            RuleAction::Proxy,
            Some("proxy-a"),
            &["*.corp.example"],
        )];
        let remote: SocketAddrV4 = "192.168.1.10:443".parse().unwrap();
        let decision = Rules::compile(&config).decide(&[owner()], remote);
        assert!(decision.pending_hosts.is_some());
        let flow = FlowKey {
            local: "192.0.2.1:55000".parse().unwrap(),
            remote,
        };
        let mapping = |lan_bypass: bool| Mapping {
            flow,
            id: 1,
            decision: decision.clone(),
            bypass_hosts: None,
            lan_bypass,
            interface: [0, 0],
        };

        // Private destination + bypassLan: the final proxy decision becomes direct.
        let (resolved, reason) = resolve_mapping_decision(&mapping(true), Some("www.corp.example"));
        assert_eq!(resolved.action, RuleAction::Direct);
        assert_eq!(resolved.rule_id.as_deref(), Some("rule-a"));
        assert_eq!(reason, Some("Private LAN fallback (allowLan=false)"));

        // A proxy that allows LAN overrides the global bypass.
        let mut lan_mapping = mapping(true);
        lan_mapping.decision.proxy = Some(allow_lan.clone());
        let (resolved, reason) = resolve_mapping_decision(&lan_mapping, Some("www.corp.example"));
        assert_eq!(resolved.action, RuleAction::Proxy);
        assert_eq!(
            resolved.proxy.as_ref().map(|proxy| proxy.id.as_str()),
            Some("proxy-a")
        );
        assert!(reason.is_none());

        // bypassLan disabled: private destinations stay proxied.
        let (resolved, reason) =
            resolve_mapping_decision(&mapping(false), Some("www.corp.example"));
        assert_eq!(resolved.action, RuleAction::Proxy);
        assert!(reason.is_none());

        // Public destinations are never LAN-bypassed.
        let public_mapping = Mapping {
            flow: FlowKey {
                remote: "203.0.113.2:443".parse().unwrap(),
                ..flow
            },
            id: 1,
            decision: decision.clone(),
            bypass_hosts: None,
            lan_bypass: false,
            interface: [0, 0],
        };
        let (resolved, reason) =
            resolve_mapping_decision(&public_mapping, Some("www.corp.example"));
        assert_eq!(resolved.action, RuleAction::Proxy);
        assert!(reason.is_none());

        // bypassHosts wins before the LAN policy and keeps the matched rule.
        let mut bypass_mapping = mapping(true);
        bypass_mapping.bypass_hosts = BypassHosts::parse(&["*.corp.example".into()]).unwrap();
        let (resolved, reason) =
            resolve_mapping_decision(&bypass_mapping, Some("www.corp.example"));
        assert_eq!(resolved.action, RuleAction::Direct);
        assert_eq!(reason, Some("Bypassed via bypassHosts"));
        assert_eq!(resolved.rule_id.as_deref(), Some("rule-a"));
    }

    #[tokio::test]
    async fn slow_response_after_the_health_deadline_is_delivered_intact() {
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let harness = harness(&AppConfig::default(), "203.0.113.9:443".parse().unwrap()).await;
        let decision = Decision {
            action: RuleAction::Proxy,
            proxy: Some(proxy("slow", proxy_listener.local_addr().unwrap().port())),
            ..Decision::direct()
        };
        let (accepted, _) = harness.relay.accept().await.unwrap();
        let id = harness
            .telemetry
            .open(harness.flow, &owner(), &decision, true, None);
        let mapping = Mapping {
            flow: harness.flow,
            id,
            decision,
            bypass_hosts: None,
            lan_bypass: false,
            interface: [0, 0],
        };
        let (_shutdown, mut cancel) = watch::channel(false);
        let request = b"ping";
        let response = b"pong";
        let proxy_side = async {
            let (mut socket, _) = proxy_listener.accept().await.unwrap();
            socks5_connect(&mut socket).await;
            let mut received = vec![0; request.len()];
            socket.read_exact(&mut received).await.unwrap();
            assert_eq!(received, request);
            // Deliberately slower than RESPONSE_TIMEOUT: the relay must not abort.
            tokio::time::sleep(Duration::from_secs(9)).await;
            socket.write_all(response).await.unwrap();
            socket.shutdown().await.unwrap();
        };
        let client_side = async {
            let mut client = harness.client;
            client.write_all(request).await.unwrap();
            client.shutdown().await.unwrap();
            let mut bytes = Vec::new();
            client.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, response);
        };
        timeout(Duration::from_secs(20), async {
            tokio::join!(
                proxy_side,
                client_side,
                transfer(
                    accepted,
                    &mapping,
                    &harness.nat,
                    &harness.telemetry,
                    &mut cancel
                )
            )
        })
        .await
        .unwrap();
        let snapshot = harness.telemetry.connections(true, Some(1)).remove(0);
        assert_eq!(snapshot.state, ConnectionState::Closed);
        assert!(snapshot.error.is_none());
        assert_eq!((snapshot.bytes_up, snapshot.bytes_down), (4, 4));
    }
}
