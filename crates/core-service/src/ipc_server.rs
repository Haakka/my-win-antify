use std::{
    ffi::c_void, io, mem::size_of, os::windows::io::AsRawHandle, path::PathBuf, ptr, sync::Arc,
    time::Duration,
};

use shared::{IpcError, IpcErrorCode, IpcRequest, IpcResponse, RpcRequest, RpcResult, ServerFrame};
use tokio::{
    io::{self as aio, AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::windows::named_pipe::{NamedPipeServer, ServerOptions},
    sync::{broadcast, mpsc, Semaphore},
    task::JoinSet,
};

use crate::{config, service::Service};

// Keep the standard authenticated-user, SYSTEM and administrator access, and
// explicitly grant the creator read/write access when run in a restricted console.
const PIPE_SDDL: &str = "D:(A;;GRGW;;;AU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;OW)";
const MAX_CLIENTS: usize = 32;
const FRAME_LIMIT: usize = 32 * 1024 * 1024;
// Responses and events buffered per connection: large enough that probe results and
// control replies never block the reader, small enough to bound per-client memory.
const REPLY_QUEUE: usize = 64;
// Proxy probes allowed to run at once on a single connection. Slow nodes stay
// parallel without letting a batch of probes starve the rest of the service.
const MAX_CONCURRENT_PROXY_TESTS: usize = 8;
// Proxy probes allowed to be queued on a single connection before new ones are
// rejected, so a misbehaving client cannot grow the probe set without bound.
const MAX_INFLIGHT_PROXY_TESTS: usize = 64;

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit_handle: i32,
}

#[link(name = "advapi32")]
extern "system" {
    fn ImpersonateNamedPipeClient(pipe: isize) -> i32;
    fn RevertToSelf() -> i32;
    fn OpenThreadToken(thread: isize, access: u32, open_as_self: i32, token: *mut isize) -> i32;
    fn SetThreadToken(thread: *const isize, token: isize) -> i32;
    fn GetTokenInformation(
        token: isize,
        class: u32,
        data: *mut c_void,
        size: u32,
        returned: *mut u32,
    ) -> i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        length: *mut u32,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
    fn GetCurrentThread() -> isize;
    fn CloseHandle(handle: isize) -> i32;
}

struct Descriptor(*mut c_void);

impl Drop for Descriptor {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

struct Impersonation;

impl Drop for Impersonation {
    fn drop(&mut self) {
        if unsafe { RevertToSelf() } == 0 {
            // This thread cannot safely serve more requests with a client token.
            std::process::abort();
        }
    }
}

struct ClientToken(isize);

impl ClientToken {
    fn from_pipe(pipe: isize) -> io::Result<Self> {
        const TOKEN_QUERY_AND_IMPERSONATE: u32 = 0x0008 | 0x0004;
        const TOKEN_IMPERSONATION_LEVEL: u32 = 9;
        const SECURITY_IMPERSONATION: u32 = 2;
        if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _guard = Impersonation;
        let mut token = 0;
        if unsafe {
            OpenThreadToken(
                GetCurrentThread(),
                TOKEN_QUERY_AND_IMPERSONATE,
                1,
                &mut token,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let token = Self(token);
        let mut level = 0u32;
        let mut size = 0;
        if unsafe {
            GetTokenInformation(
                token.0,
                TOKEN_IMPERSONATION_LEVEL,
                (&mut level as *mut u32).cast(),
                size_of::<u32>() as u32,
                &mut size,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if level < SECURITY_IMPERSONATION {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Client permits identification only",
            ));
        }
        Ok(token)
    }

    fn with_identity<T>(&self, work: impl FnOnce() -> T) -> io::Result<T> {
        if unsafe { SetThreadToken(ptr::null(), self.0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _guard = Impersonation;
        Ok(work())
    }
}

impl Drop for ClientToken {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

fn client_access(error: io::Error) -> IpcError {
    IpcError::new(
        IpcErrorCode::AccessDenied,
        format!("Cannot use the diagnostic requester's identity: {error}"),
    )
}

async fn dispatch(
    service: &Arc<Service>,
    pipe: isize,
    request: RpcRequest,
) -> Result<RpcResult, IpcError> {
    if let RpcRequest::CollectDiagnosticBundle {
        output_path: Some(path),
    } = request
    {
        // Capture the last reader's token while the pipe is live. Only the scoped file
        // write uses it, and impersonation never spans an await.
        let token = ClientToken::from_pipe(pipe).map_err(client_access)?;
        let bundle = service
            .collect_diagnostics(Some(PathBuf::from(path)), move |path, bytes| {
                token
                    .with_identity(|| config::atomic_write(path, bytes))
                    .map_err(client_access)?
            })
            .await?;
        return Ok(RpcResult::DiagnosticBundle(bundle));
    }
    service.dispatch(request).await
}

pub(crate) fn create(name: &str, first: bool) -> io::Result<NamedPipeServer> {
    let sddl: Vec<_> = PIPE_SDDL.encode_utf16().chain([0]).collect();
    let mut descriptor = ptr::null_mut();
    let success = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            ptr::null_mut(),
        )
    };
    if success == 0 {
        return Err(io::Error::last_os_error());
    }
    let descriptor = Descriptor(descriptor);
    let mut attributes = SecurityAttributes {
        length: size_of::<SecurityAttributes>() as u32,
        descriptor: descriptor.0,
        inherit_handle: 0,
    };
    let mut options = ServerOptions::new();
    options
        .first_pipe_instance(first)
        .reject_remote_clients(true);
    // CreateNamedPipe copies the security descriptor during this synchronous call.
    unsafe {
        options.create_with_security_attributes_raw(
            name,
            (&mut attributes as *mut SecurityAttributes).cast(),
        )
    }
}

pub(crate) async fn run(
    name: &str,
    mut listener: NamedPipeServer,
    service: Arc<Service>,
) -> io::Result<()> {
    let mut clients = JoinSet::new();
    loop {
        if clients.len() >= MAX_CLIENTS {
            clients.join_next().await;
            continue;
        }
        tokio::select! {
            result = listener.connect() => {
                result?;
                let client = std::mem::replace(&mut listener, create(name, false)?);
                let service = Arc::clone(&service);
                clients.spawn(async move {
                    if let Err(error) = serve(client, service).await {
                        tracing::debug!(%error, "Named Pipe client disconnected");
                    }
                });
            }
            _ = clients.join_next(), if !clients.is_empty() => {}
        }
    }
}

async fn serve(pipe: NamedPipeServer, service: Arc<Service>) -> io::Result<()> {
    let mut events = service.telemetry.events.subscribe();
    let pipe_handle = pipe.as_raw_handle() as isize;
    let (read, mut write) = aio::split(pipe);
    let mut reader = BufReader::new(read);
    let (reply, mut replies) = mpsc::channel(REPLY_QUEUE);
    // Proxy probes are dispatched asynchronously so a slow node can never delay the
    // control requests that share this pipe. The semaphore bounds how many probes
    // actually run at once, and every probe task belongs to this connection's
    // JoinSet so a disconnect cancels them immediately.
    let probe_slots = Arc::new(Semaphore::new(MAX_CONCURRENT_PROXY_TESTS));
    let mut probes = JoinSet::new();
    let result = {
        let read = async {
            let mut frame = Vec::new();
            loop {
                if !read_frame(&mut reader, &mut frame).await? {
                    break;
                }
                // Reap completed probes without ever waiting for one.
                while let Some(finished) = probes.try_join_next() {
                    if let Err(error) = finished {
                        tracing::warn!(%error, "Named Pipe proxy test task failed");
                    }
                }
                let request = match serde_json::from_slice::<IpcRequest>(&frame) {
                    Ok(request) => request,
                    Err(error) => {
                        let id = serde_json::from_slice::<serde_json::Value>(&frame)
                            .ok()
                            .and_then(|value| value.get("id")?.as_u64())
                            .unwrap_or(0);
                        let response = IpcResponse::err(
                            id,
                            IpcError::new(IpcErrorCode::InvalidRequest, error.to_string()),
                        );
                        if reply.send(ServerFrame::Response(response)).await.is_err() {
                            break;
                        }
                        continue;
                    }
                };
                if let RpcRequest::TestProxy { .. } = request.request {
                    if probes.len() >= MAX_INFLIGHT_PROXY_TESTS {
                        let response = IpcResponse::err(
                            request.id,
                            IpcError::new(
                                IpcErrorCode::Internal,
                                "Too many proxy tests are already in flight on this connection",
                            ),
                        );
                        if reply.send(ServerFrame::Response(response)).await.is_err() {
                            break;
                        }
                        continue;
                    }
                    let service = Arc::clone(&service);
                    let reply = reply.clone();
                    let probe_slots = Arc::clone(&probe_slots);
                    probes.spawn(async move {
                        // A probe slot is awaited inside the spawned task only: the
                        // read loop must never wait for a test or for its slot.
                        let _slot = probe_slots.acquire_owned().await;
                        let response = match dispatch(&service, pipe_handle, request.request).await
                        {
                            Ok(result) => IpcResponse::ok(request.id, result),
                            Err(error) => IpcResponse::err(request.id, error),
                        };
                        let _ = reply.send(ServerFrame::Response(response)).await;
                    });
                    continue;
                }
                // Configuration writes and control operations stay strictly ordered
                // with the order in which the client submitted them.
                let response = match dispatch(&service, pipe_handle, request.request).await {
                    Ok(result) => IpcResponse::ok(request.id, result),
                    Err(error) => IpcResponse::err(request.id, error),
                };
                if reply.send(ServerFrame::Response(response)).await.is_err() {
                    break;
                }
            }
            Ok(())
        };
        let write = async {
            loop {
                let frame = tokio::select! {
                    biased;
                    response = replies.recv() => {
                        let Some(response) = response else { return Ok(()) };
                        response
                    }
                    event = events.recv() => match event {
                        Ok(event) => ServerFrame::Event(event),
                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                            tracing::debug!(skipped, "Named Pipe client missed events");
                            continue;
                        }
                        Err(broadcast::error::RecvError::Closed) => return Ok(()),
                    }
                };
                let mut bytes = serde_json::to_vec(&frame)?;
                bytes.push(b'\n');
                tokio::time::timeout(Duration::from_secs(5), write.write_all(&bytes)).await??;
            }
        };
        tokio::select! { result = read => result, result = write => result }
    };
    // The client disconnected or the pipe failed: cancel every probe still in flight
    // for this connection so slow sockets close and their slots are released.
    probes.abort_all();
    while probes.join_next().await.is_some() {}
    result
}

async fn read_frame(
    reader: &mut (impl AsyncBufRead + Unpin),
    frame: &mut Vec<u8>,
) -> io::Result<bool> {
    frame.clear();
    let count = reader
        .take((FRAME_LIMIT + 1) as u64)
        .read_until(b'\n', frame)
        .await?;
    if count == 0 {
        return Ok(false);
    }
    if count > FRAME_LIMIT || frame.last() != Some(&b'\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Oversized or unterminated NDJSON frame",
        ));
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared::{AppConfig, IpcEvent, ProxyConfig, ProxyProtocol, IPC_PROTOCOL_VERSION};
    use std::time::Instant;
    use tokio::{
        net::windows::named_pipe::ClientOptions,
        net::{TcpListener, TcpStream},
        sync::oneshot,
    };

    #[tokio::test]
    async fn pipe_dacl_multiple_clients_and_ndjson_round_trip() {
        let name = format!(
            r"\\.\pipe\my-win-antify-test-{}-{}",
            std::process::id(),
            crate::now_ms()
        );
        let server = create(&name, true).unwrap();
        assert_eq!(
            create(&name, true).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        let config_path = std::env::temp_dir().join(format!(
            "my-win-antify-pipe-{}-{}.json",
            std::process::id(),
            crate::now_ms()
        ));
        let service = Service::new(config_path.clone()).await.unwrap();
        let listener_name = name.clone();
        let task_service = Arc::clone(&service);
        let listener = tokio::spawn(async move { run(&listener_name, server, task_service).await });
        let ticker = tokio::spawn(async move { service.telemetry_loop().await });
        let test = async {
            let (mut first, mut second) = (connect(&name).await, connect(&name).await);
            send(&mut first, 1, RpcRequest::Ping).await;
            let pong = response(&mut first, 1).await;
            assert!(
                matches!(pong, RpcResult::Pong(pong) if pong.protocol_version == IPC_PROTOCOL_VERSION)
            );
            // Confirm both peers are being served before broadcasting a config update.
            send(&mut second, 2, RpcRequest::GetConfig).await;
            assert_eq!(
                response(&mut second, 2).await,
                RpcResult::Config(AppConfig::default())
            );
            let mut config = AppConfig::default();
            config.settings.language = "en-US".into();
            send(
                &mut first,
                3,
                RpcRequest::SaveConfig {
                    config: config.clone(),
                },
            )
            .await;
            assert_eq!(
                response(&mut first, 3).await,
                RpcResult::Config(config.clone())
            );
            loop {
                if let ServerFrame::Event(IpcEvent::ConfigChanged(saved)) = recv(&mut second).await
                {
                    assert_eq!(saved, config);
                    break;
                }
            }
            send(&mut second, 4, RpcRequest::GetConfig).await;
            assert_eq!(response(&mut second, 4).await, RpcResult::Config(config));
            send(&mut second, 5, RpcRequest::ListNetworkInterfaces).await;
            assert!(
                matches!(response(&mut second, 5).await, RpcResult::NetworkInterfaces(interfaces)
                if interfaces.iter().all(|iface| iface.ipv4.parse::<std::net::Ipv4Addr>().is_ok()))
            );
            loop {
                if let ServerFrame::Event(IpcEvent::StatsTick(stats)) = recv(&mut second).await {
                    assert!(!stats.running);
                    break;
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(5), test)
            .await
            .unwrap();
        listener.abort();
        ticker.abort();
        std::fs::remove_file(config_path).unwrap();
    }

    #[tokio::test]
    async fn custom_diagnostic_path_requires_client_impersonation() {
        const SECURITY_IMPERSONATION: u32 = 0x0002_0000;
        let scope = format!(
            "antify-diagnostic-pipe-{}-{}",
            std::process::id(),
            crate::now_ms()
        );
        let name = format!(r"\\.\pipe\{scope}");
        let server = create(&name, true).unwrap();
        let dir = std::env::temp_dir().join(scope);
        let config_path = dir.join("config.json");
        let path = dir.join("custom.json");
        let service = Service::new(config_path.clone()).await.unwrap();
        let listener_name = name.clone();
        let listener = tokio::spawn(async move { run(&listener_name, server, service).await });
        let request = || RpcRequest::CollectDiagnosticBundle {
            output_path: Some(path.to_string_lossy().into_owned()),
        };

        tokio::time::timeout(Duration::from_secs(5), async {
            let mut identified = connect(&name).await;
            send(&mut identified, 1, request()).await;
            let ServerFrame::Response(denied) = recv(&mut identified).await else {
                panic!("Expected a diagnostic response");
            };
            assert_eq!(denied.error.unwrap().code, IpcErrorCode::AccessDenied);
            assert!(!path.exists());

            let mut client = BufReader::new(
                ClientOptions::new()
                    .security_qos_flags(SECURITY_IMPERSONATION)
                    .open(&name)
                    .unwrap(),
            );
            send(&mut client, 2, request()).await;
            let RpcResult::DiagnosticBundle(summary) = response(&mut client, 2).await else {
                panic!("Expected a diagnostic bundle");
            };
            assert_eq!(PathBuf::from(summary.path), path);
            assert!(
                serde_json::from_slice::<serde_json::Value>(&std::fs::read(&path).unwrap()).is_ok()
            );
        })
        .await
        .unwrap();
        listener.abort();
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_file(&config_path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    const PROBE_DELAY: Duration = Duration::from_millis(1_200);

    struct TestServer {
        name: String,
        config_path: PathBuf,
        listener: tokio::task::JoinHandle<io::Result<()>>,
    }

    impl TestServer {
        async fn start(test: &str, config: AppConfig) -> Self {
            let scope = format!(
                "my-win-antify-ipc-{test}-{}-{}",
                std::process::id(),
                crate::now_ms()
            );
            let name = format!(r"\\.\pipe\{scope}");
            let server = create(&name, true).unwrap();
            let config_path = std::env::temp_dir().join(&scope).join("config.json");
            let service = Service::new(config_path.clone()).await.unwrap();
            assert_eq!(
                service
                    .dispatch(RpcRequest::SaveConfig {
                        config: config.clone()
                    })
                    .await
                    .unwrap(),
                RpcResult::Config(config),
            );
            let listener_name = name.clone();
            let listener = tokio::spawn(async move { run(&listener_name, server, service).await });
            Self {
                name,
                config_path,
                listener,
            }
        }
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.listener.abort();
            let Some(directory) = self.config_path.parent() else {
                return;
            };
            if let Ok(entries) = std::fs::read_dir(directory) {
                for entry in entries.flatten() {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
            let _ = std::fs::remove_dir(directory);
        }
    }

    fn config_with_proxies(proxies: &[(&str, u16)]) -> AppConfig {
        AppConfig {
            proxies: proxies
                .iter()
                .map(|(id, port)| ProxyConfig {
                    id: (*id).into(),
                    name: (*id).into(),
                    protocol: ProxyProtocol::Socks5,
                    host: "127.0.0.1".into(),
                    port: *port,
                    auth: None,
                    interface_name: None,
                    allow_lan: false,
                    udp_relay: false,
                    fallback_direct: false,
                    skip_tls_verify: false,
                    enabled: true,
                })
                .collect(),
            ..AppConfig::default()
        }
    }

    /// Minimal SOCKS5 proxy that completes the greeting, delays the CONNECT reply by
    /// the given duration and then answers the HTTP probe like a slow healthy node.
    async fn start_slow_proxy(delay: Duration) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socks5_greeting(&mut socket).await;
            socks5_connect_request(&mut socket).await;
            tokio::time::sleep(delay).await;
            socket
                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            read_http_probe(&mut socket).await;
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        });
        port
    }

    /// SOCKS5 proxy that accepts a probe, never answers the CONNECT request and
    /// reports how long the probe socket stayed open after the handshake.
    async fn start_hanging_proxy(
        reached: oneshot::Sender<()>,
        closed: oneshot::Sender<Duration>,
    ) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socks5_greeting(&mut socket).await;
            let connected_at = Instant::now();
            let _ = reached.send(());
            let mut buffer = [0u8; 256];
            loop {
                match socket.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            let _ = closed.send(connected_at.elapsed());
        });
        port
    }

    async fn socks5_greeting(socket: &mut TcpStream) {
        let mut greeting = [0u8; 3];
        socket.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting[0], 5);
        socket.write_all(&[5, 0]).await.unwrap();
    }

    async fn socks5_connect_request(socket: &mut TcpStream) {
        let mut header = [0u8; 4];
        socket.read_exact(&mut header).await.unwrap();
        assert_eq!((header[0], header[1]), (5, 1));
        let address = match header[3] {
            1 => 4,
            4 => 16,
            3 => {
                let mut length = [0u8; 1];
                socket.read_exact(&mut length).await.unwrap();
                length[0] as usize
            }
            other => panic!("unexpected SOCKS5 address type {other}"),
        };
        let mut rest = vec![0u8; address + 2];
        socket.read_exact(&mut rest).await.unwrap();
    }

    async fn read_http_probe(socket: &mut TcpStream) {
        let mut request = Vec::new();
        let mut byte = [0u8; 1];
        while !request.ends_with(b"\r\n\r\n") {
            socket.read_exact(&mut byte).await.unwrap();
            request.push(byte[0]);
        }
        assert!(
            request.starts_with(b"HEAD "),
            "{:?}",
            String::from_utf8_lossy(&request)
        );
    }

    async fn recv_response(client: &mut Client) -> IpcResponse {
        loop {
            if let ServerFrame::Response(response) = recv(client).await {
                return response;
            }
        }
    }

    #[tokio::test]
    async fn proxy_tests_run_in_parallel_without_blocking_control_requests() {
        let first = start_slow_proxy(PROBE_DELAY).await;
        let second = start_slow_proxy(PROBE_DELAY).await;
        let server = TestServer::start(
            "parallel-probes",
            config_with_proxies(&[("slow-one", first), ("slow-two", second)]),
        )
        .await;
        tokio::time::timeout(Duration::from_secs(10), async {
            let mut client = connect(&server.name).await;
            let start = Instant::now();
            send(
                &mut client,
                1,
                RpcRequest::TestProxy {
                    proxy_id: "slow-one".into(),
                },
            )
            .await;
            send(
                &mut client,
                2,
                RpcRequest::TestProxy {
                    proxy_id: "slow-two".into(),
                },
            )
            .await;
            send(&mut client, 3, RpcRequest::GetStatus).await;

            let status = recv_response(&mut client).await;
            assert_eq!(status.id, 3);
            assert!(status.ok, "{:?}", status.error);
            assert!(matches!(status.result, Some(RpcResult::Status(_))));
            assert!(
                start.elapsed() < Duration::from_millis(500),
                "GetStatus waited {:?} for the slow proxy tests",
                start.elapsed()
            );

            let completed = [
                recv_response(&mut client).await,
                recv_response(&mut client).await,
            ];
            let mut ids = [completed[0].id, completed[1].id];
            ids.sort_unstable();
            assert_eq!(ids, [1, 2], "responses must keep their request ids");
            for response in &completed {
                let Some(RpcResult::ProxyTest(result)) = &response.result else {
                    panic!("Expected a proxy test result, got {response:?}");
                };
                assert!(result.reachable, "{:?}", result.error);
                assert!(result.latency_ms.unwrap_or_default() >= PROBE_DELAY.as_millis() as u32);
            }
            assert!(
                start.elapsed() < PROBE_DELAY * 2 - Duration::from_millis(400),
                "probes finished after {:?}; running them serially would take {:?}",
                start.elapsed(),
                PROBE_DELAY * 2
            );
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn writes_keep_submission_order_while_proxy_tests_are_in_flight() {
        let slow = start_slow_proxy(PROBE_DELAY).await;
        let server = TestServer::start("write-order", config_with_proxies(&[("slow", slow)])).await;
        tokio::time::timeout(Duration::from_secs(10), async {
            let mut client = connect(&server.name).await;
            let base = config_with_proxies(&[("slow", slow)]);
            let mut first = base.clone();
            first.settings.language = "en-US".into();
            let mut second = base;
            second.settings.language = "zh-CN".into();

            send(
                &mut client,
                1,
                RpcRequest::SaveConfig {
                    config: first.clone(),
                },
            )
            .await;
            send(
                &mut client,
                2,
                RpcRequest::TestProxy {
                    proxy_id: "slow".into(),
                },
            )
            .await;
            send(
                &mut client,
                3,
                RpcRequest::SaveConfig {
                    config: second.clone(),
                },
            )
            .await;

            let saved = [
                recv_response(&mut client).await,
                recv_response(&mut client).await,
            ];
            assert_eq!(
                [saved[0].id, saved[1].id],
                [1, 3],
                "writes must run in submission order without waiting for the probe"
            );
            assert_eq!(saved[0].result, Some(RpcResult::Config(first)));
            assert_eq!(saved[1].result, Some(RpcResult::Config(second.clone())));

            let tested = recv_response(&mut client).await;
            assert_eq!(tested.id, 2);
            assert!(matches!(tested.result, Some(RpcResult::ProxyTest(_))));

            send(&mut client, 4, RpcRequest::GetConfig).await;
            let current = recv_response(&mut client).await;
            assert_eq!(current.id, 4);
            assert_eq!(current.result, Some(RpcResult::Config(second)));
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn disconnecting_the_pipe_cancels_in_flight_proxy_tests() {
        let (reached, reached_probe) = oneshot::channel();
        let (closed, closed_probe) = oneshot::channel();
        let port = start_hanging_proxy(reached, closed).await;
        let server = TestServer::start(
            "cancelled-probes",
            config_with_proxies(&[("hanging", port)]),
        )
        .await;
        tokio::time::timeout(Duration::from_secs(10), async {
            let mut client = connect(&server.name).await;
            send(
                &mut client,
                1,
                RpcRequest::TestProxy {
                    proxy_id: "hanging".into(),
                },
            )
            .await;
            reached_probe
                .await
                .expect("the proxy test never reached the mock proxy");
            let dropped_at = Instant::now();
            drop(client);
            let observed = tokio::time::timeout(Duration::from_secs(3), closed_probe)
                .await
                .expect("the in-flight proxy test was not cancelled")
                .expect("the mock proxy task failed");
            assert!(
                observed < Duration::from_secs(2),
                "the probe socket stayed open for {observed:?} after the disconnect"
            );
            assert!(
                dropped_at.elapsed() < Duration::from_secs(2),
                "cancellation took {:?}",
                dropped_at.elapsed()
            );
        })
        .await
        .unwrap();
    }

    /// SOCKS5 proxy that accepts any number of probes and never answers them.
    async fn start_stalled_proxy() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buffer = [0u8; 256];
                    while let Ok(read) = socket.read(&mut buffer).await {
                        if read == 0 {
                            break;
                        }
                    }
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn a_connection_rejects_proxy_tests_beyond_its_in_flight_limit() {
        let port = start_stalled_proxy().await;
        let server =
            TestServer::start("inflight-limit", config_with_proxies(&[("stalled", port)])).await;
        tokio::time::timeout(Duration::from_secs(10), async {
            let mut client = connect(&server.name).await;
            let burst = MAX_INFLIGHT_PROXY_TESTS as u64 + 1;
            for id in 1..=burst {
                send(
                    &mut client,
                    id,
                    RpcRequest::TestProxy {
                        proxy_id: "stalled".into(),
                    },
                )
                .await;
            }
            // Every earlier probe is stalled, so the first response can only be the
            // rejection of the request that exceeds the bounded in-flight queue.
            let rejected = recv_response(&mut client).await;
            assert_eq!(rejected.id, burst);
            assert!(!rejected.ok);
            let error = rejected.error.unwrap();
            assert_eq!(error.code, IpcErrorCode::Internal);
            assert!(
                error.message.contains("in flight"),
                "unexpected error: {}",
                error.message
            );
        })
        .await
        .unwrap();
    }

    type Client = BufReader<tokio::net::windows::named_pipe::NamedPipeClient>;

    async fn connect(name: &str) -> Client {
        loop {
            match ClientOptions::new().open(name) {
                Ok(client) => return BufReader::new(client),
                Err(error) if error.raw_os_error() == Some(231) => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Err(error) => panic!("pipe open failed: {error}"),
            }
        }
    }

    async fn send(client: &mut Client, id: u64, request: RpcRequest) {
        let mut bytes = serde_json::to_vec(&IpcRequest { id, request }).unwrap();
        bytes.push(b'\n');
        client.get_mut().write_all(&bytes).await.unwrap();
    }

    async fn recv(client: &mut Client) -> ServerFrame {
        let mut frame = Vec::new();
        assert!(read_frame(client, &mut frame).await.unwrap());
        serde_json::from_slice(&frame).unwrap()
    }

    async fn response(client: &mut Client, id: u64) -> RpcResult {
        loop {
            if let ServerFrame::Response(response) = recv(client).await {
                assert_eq!(response.id, id);
                assert!(response.ok, "{:?}", response.error);
                return response.result.unwrap();
            }
        }
    }
}
