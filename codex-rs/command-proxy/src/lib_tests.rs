use super::*;
use base64::Engine as _;
use pretty_assertions::assert_eq;
use std::sync::Mutex;

/// A fake upstream proxy that records request heads and accepts every tunnel.
async fn fake_upstream() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let recorded = Arc::clone(&recorded);
            tokio::spawn(async move {
                let (request, _) = head::read_head(&mut stream).await.expect("head");
                let request = String::from_utf8(request).expect("utf-8");
                let response: &[u8] = if request.starts_with("CONNECT ") {
                    b"HTTP/1.1 200 Connection Established\r\n\r\n"
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nupstream"
                };
                recorded.lock().expect("seen").push(request);
                stream.write_all(response).await.expect("respond");
                stream.shutdown().await.ok();
            });
        }
    });
    (address, seen)
}

async fn command_proxy(upstream: SocketAddr) -> SocketAddr {
    let required = Arc::new(
        RequiredProxy::new(&format!("http://user:secret@{upstream}"), &[]).expect("valid proxy"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    spawn(listener, move || Some(Arc::clone(&required))).expect("spawn")
}

fn identity_header(identity: &str) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{identity}:"));
    format!("Proxy-Authorization: Basic {encoded}\r\n")
}

/// Sends `request` and returns the response head, or the whole response when it closes.
async fn exchange(proxy: SocketAddr, request: String) -> String {
    let mut stream = TcpStream::connect(proxy).await.expect("connect");
    stream.write_all(request.as_bytes()).await.expect("write");
    if request.starts_with("CONNECT ") {
        let (response, _) = head::read_head(&mut stream).await.expect("response");
        return String::from_utf8(response).expect("utf-8");
    }
    let mut response = String::new();
    stream.read_to_string(&mut response).await.expect("read");
    response
}

#[tokio::test]
async fn codex_traffic_uses_the_upstream_proxy_with_its_credentials() {
    let (upstream, seen) = fake_upstream().await;
    let proxy = command_proxy(upstream).await;

    let tunnel = exchange(
        proxy,
        "CONNECT example.invalid:443 HTTP/1.1\r\nHost: example.invalid:443\r\n\r\n".to_string(),
    )
    .await;
    assert!(tunnel.starts_with("HTTP/1.1 200 "), "{tunnel}");

    let plain = exchange(
        proxy,
        "GET http://example.invalid/a?b=c HTTP/1.1\r\nHost: example.invalid\r\n\
         Proxy-Authorization: Basic Y29kZXg6\r\n\r\n"
            .to_string(),
    )
    .await;
    assert!(plain.ends_with("\r\n\r\nupstream"), "{plain}");

    let seen = seen.lock().expect("seen").clone();
    assert_eq!(
        seen,
        vec![
            "CONNECT example.invalid:443 HTTP/1.1\r\nHost: example.invalid:443\r\n\
             Proxy-Authorization: Basic dXNlcjpzZWNyZXQ=\r\n\r\n"
                .to_string(),
            "GET http://example.invalid/a?b=c HTTP/1.1\r\nHost: example.invalid\r\n\
             Connection: close\r\nProxy-Authorization: Basic dXNlcjpzZWNyZXQ=\r\n\r\n"
                .to_string(),
        ]
    );
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn login_agent_recovers_a_stale_socket_and_serves_a_separate_cli_process() -> io::Result<()> {
    use codex_required_proxy::LiveProxy;
    use std::os::unix::fs::DirBuilderExt;
    use std::path::Path;

    const CHILD_HOME: &str = "CODEX_TEST_PROXY_AGENT_HOME";
    if let Some(home) = std::env::var_os(CHILD_HOME) {
        let address = login_agent::attach(Path::new(&home)).await?.unwrap();
        let request = "GET http://example.invalid/child HTTP/1.1\r\nHost: example.invalid\r\n\r\n";
        assert!(
            exchange(address, request.into())
                .await
                .ends_with("\r\n\r\nupstream")
        );
        return Ok(());
    }

    let home = tempfile::tempdir_in("/tmp")?;
    let dir = home.path().join("login-proxy");
    std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    drop(std::os::unix::net::UnixListener::bind(dir.join("v1.sock"))?);
    let (upstream, seen) = fake_upstream().await;
    let serve = login_agent::serve(home.path(), move || {
        let proxy = RequiredProxy::new(&format!("http://user:secret@{upstream}"), &[]).unwrap();
        Some(LiveProxy::new(proxy, /*reloader*/ None))
    });
    let mut child = std::process::Command::new(std::env::current_exe()?);
    child
        .args([
            "--exact",
            "tests::login_agent_recovers_a_stale_socket_and_serves_a_separate_cli_process",
        ])
        .env(CHILD_HOME, home.path());
    tokio::select! {
        biased;
        result = serve => panic!("login agent exited: {result:?}"),
        result = async {
            // Wait until the stale listener has been replaced before spawning the client.
            while !login_agent::available(home.path()).await? {
                tokio::task::yield_now().await;
            }
            tokio::task::spawn_blocking(move || child.output()).await?
        } => {
            let output = result?;
            assert!(output.status.success(), "{output:?}");
        }
    }
    assert_eq!(
        seen.lock().unwrap().as_slice(),
        [
            "GET http://example.invalid/child HTTP/1.1\r\nHost: example.invalid\r\n\
          Connection: close\r\nProxy-Authorization: Basic dXNlcjpzZWNyZXQ=\r\n\r\n"
        ]
    );
    Ok(())
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn login_agent_forwards_streams_and_isolates_route_changes_between_clients() {
    use codex_required_proxy::LiveProxy;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::Ordering;

    let home = tempfile::tempdir_in("/tmp").unwrap();
    let (upstream, seen) = fake_upstream().await;
    let configured = Arc::new(AtomicBool::new(true));
    let available = Arc::clone(&configured);
    let serve = login_agent::serve(home.path(), move || {
        let proxy = RequiredProxy::new(&format!("http://user:secret@{upstream}"), &[]).unwrap();
        available
            .load(Ordering::Acquire)
            .then(|| LiveProxy::new(proxy, /*reloader*/ None))
    });
    // Poll the listener through bind before connecting, without a timing dependency.
    tokio::select! {
        biased;
        result = serve => panic!("login agent exited: {result:?}"),
        () = async {
            let first = login_agent::attach(home.path()).await.unwrap().unwrap();
            let second = login_agent::attach(home.path()).await.unwrap().unwrap();
            let thread = identity_header("thread-t1");
            let update = r#"{"default":"direct"}"#;
            let post = format!(
                "POST http://{CONTROL_HOST}{ROUTING_PATH} HTTP/1.1\r\nHost: {CONTROL_HOST}\r\n\
                 {thread}Content-Length: {}\r\n\r\n{update}", update.len()
            );
            assert!(exchange(first, post).await.contains(r#""default":"direct""#));
            let get = format!(
                "GET http://{CONTROL_HOST}{ROUTING_PATH} HTTP/1.1\r\nHost: {CONTROL_HOST}\r\n{thread}\r\n"
            );
            assert!(exchange(second, get).await.contains(r#""default":"proxy""#));
            let connect = format!("CONNECT api.openai.com:443 HTTP/1.1\r\n{thread}\r\n");
            let get = "GET http://example.invalid/a HTTP/1.1\r\nHost: example.invalid\r\n\r\n";
            let (tunnel, plain) = tokio::join!(exchange(first, connect), exchange(first, get.into()));
            assert!(tunnel.starts_with("HTTP/1.1 200 "));
            assert!(plain.ends_with("\r\n\r\nupstream"));
            configured.store(false, Ordering::Release);
            assert!(login_agent::attach(home.path()).await.is_err());
        } => {}
    }
    let requests = seen.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(
        requests
            .iter()
            .all(|head| head.contains("Proxy-Authorization: Basic dXNlcjpzZWNyZXQ="))
    );
}

#[tokio::test]
async fn forwards_tunnel_bytes_buffered_with_the_upstream_connect_response() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let proxy = command_proxy(upstream.local_addr().expect("address")).await;
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.expect("accept");
        let (head, _) = head::read_head(&mut stream).await.expect("read CONNECT");
        assert!(head.starts_with(b"CONNECT example.invalid:22 HTTP/1.1\r\n"));
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nSSH-2.0-fixture\r\n")
            .await
            .expect("send response and tunnel bytes");
        stream.shutdown().await.expect("close upstream");
    });
    let mut client = TcpStream::connect(proxy)
        .await
        .expect("connect to local proxy");
    client
        .write_all(b"CONNECT example.invalid:22 HTTP/1.1\r\nHost: example.invalid:22\r\n\r\n")
        .await
        .expect("send CONNECT");
    let mut response = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        client.read_to_end(&mut response),
    )
    .await
    .expect("proxy responds")
    .expect("read response");
    assert_eq!(
        response,
        b"HTTP/1.1 200 Connection Established\r\n\r\nSSH-2.0-fixture\r\n"
    );
    upstream_task.await.expect("upstream handled CONNECT");
}

#[tokio::test]
async fn agent_threads_choose_their_own_routing_but_not_for_openai() {
    let (upstream, seen) = fake_upstream().await;
    let proxy = command_proxy(upstream).await;
    let thread = identity_header("thread-t1");
    let update = r#"{"default":"direct","add":["registry.npmjs.org"]}"#;

    let changed = exchange(
        proxy,
        format!(
            "POST http://{CONTROL_HOST}{ROUTING_PATH} HTTP/1.1\r\nHost: {CONTROL_HOST}\r\n\
             {thread}Content-Length: {}\r\n\r\n{update}",
            update.len()
        ),
    )
    .await;
    let body = changed.split("\r\n\r\n").nth(1).expect("body");
    let routing: ThreadRouting = serde_json::from_str(body).expect("routing");
    assert_eq!(
        (routing.default, routing.direct.len()),
        (DefaultRoute::Direct, PACKAGE_REGISTRIES.len())
    );

    // The thread's direct route never reaches the upstream proxy; whether the destination
    // itself answers depends on local DNS.
    exchange(
        proxy,
        format!("CONNECT example.invalid:443 HTTP/1.1\r\n{thread}\r\n"),
    )
    .await;
    let pinned = exchange(
        proxy,
        format!("CONNECT api.openai.com:443 HTTP/1.1\r\n{thread}\r\n"),
    )
    .await;
    assert!(pinned.starts_with("HTTP/1.1 200 "), "{pinned}");
    let mcp = exchange(
        proxy,
        "CONNECT example.invalid:443 HTTP/1.1\r\n\r\n".to_string(),
    )
    .await;
    assert!(mcp.starts_with("HTTP/1.1 200 "), "{mcp}");
    let tunnels: Vec<String> = seen
        .lock()
        .expect("seen")
        .iter()
        .map(|request| request.lines().next().unwrap_or_default().to_string())
        .collect();
    assert_eq!(
        tunnels,
        vec![
            "CONNECT api.openai.com:443 HTTP/1.1".to_string(),
            "CONNECT example.invalid:443 HTTP/1.1".to_string(),
        ]
    );

    let forbidden = exchange(
        proxy,
        format!(
            "POST http://{CONTROL_HOST}{ROUTING_PATH} HTTP/1.1\r\nContent-Length: 2\r\n\r\n{{}}"
        ),
    )
    .await;
    assert!(forbidden.starts_with("HTTP/1.1 403 "), "{forbidden}");
    let pinned_update = r#"{"add":["api.openai.com"]}"#;
    let rejected = exchange(
        proxy,
        format!(
            "POST http://{CONTROL_HOST}{ROUTING_PATH} HTTP/1.1\r\n{thread}Content-Length: {}\r\n\r\n\
             {pinned_update}",
            pinned_update.len()
        ),
    )
    .await;
    assert!(
        rejected.starts_with("HTTP/1.1 400 ")
            && rejected.ends_with("OpenAI destinations always use the proxy"),
        "{rejected}"
    );
}
