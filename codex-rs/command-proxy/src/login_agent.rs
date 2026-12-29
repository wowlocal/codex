//! The GUI login agent owns Keychain access. Each CLI keeps its usual private
//! loopback listener and transfers accepted sockets to a distinct routing session.
//! The agent never listens on TCP, and cannot return a credential over IPC.

mod peer;
mod socket;

use super::Policies;
use super::State;
use codex_required_proxy::LiveProxy;
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::net::UnixListener;
use tokio::net::UnixStream;
use tokio::time::timeout;

const HANDSHAKE: Duration = Duration::from_secs(5);
const DIRECTORY: &str = "login-proxy";
const SOCKET: &str = "v1.sock";

fn socket_path(home: &Path) -> io::Result<PathBuf> {
    let dir = home.join(DIRECTORY);
    let meta = fs::symlink_metadata(&dir)?;
    // SAFETY: geteuid has no preconditions.
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(dir.join(SOCKET))
}

async fn connect(home: &Path) -> io::Result<UnixStream> {
    timeout(HANDSHAKE, async {
        let control = UnixStream::connect(socket_path(home)?).await?;
        let mut control = peer::verified(control).await?;
        // A socket moved between homes must not select another home's credential.
        let path = home.as_os_str().as_bytes();
        control.write_u32(path.len() as u32).await?;
        control.write_all(path).await?;
        if control.read_u8().await? != 1 {
            return Err(io::Error::other("login agent has no usable upstream proxy"));
        }
        Ok(control)
    })
    .await?
}

async fn session(home: &Path) -> io::Result<Option<(PathBuf, UnixStream)>> {
    if !home.join(DIRECTORY).try_exists()? {
        return Ok(None);
    }
    let home = fs::canonicalize(home)?;
    let control = match connect(&home).await {
        Ok(stream) => stream,
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    Ok(Some((home, control)))
}

/// Check authentication and proxy availability without opening a TCP port.
pub async fn available(home: &Path) -> io::Result<bool> {
    Ok(session(home).await?.is_some())
}

/// Open an authenticated channel to the agent for this home, if installed.
pub async fn attach(home: &Path) -> io::Result<Option<std::net::SocketAddr>> {
    let Some((home, control)) = session(home).await? else {
        return Ok(None);
    };
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    tokio::spawn(async move {
        let mut session = Some(control);
        loop {
            let Ok((client, _)) = listener.accept().await else {
                // Keep the address reserved even during descriptor exhaustion.
                tokio::time::sleep(Duration::from_millis(/*millis*/ 100)).await;
                continue;
            };
            if let Some(stream) = &session
                && socket::send(stream, &client).await.is_ok()
            {
                continue;
            }
            // A failed one-byte send transferred no descriptor. Reconnect
            // after an agent restart without ever opening a direct route.
            session = connect(&home).await.ok();
            if let Some(stream) = &session
                && socket::send(stream, &client).await.is_err()
            {
                session = None;
            }
        }
    });
    Ok(Some(address))
}

/// Serve one home in its GUI login session. Each new client must obtain a
/// fresh, valid proxy even when an older session retains its last good route.
pub async fn serve(
    home: &Path,
    load: impl Fn() -> Option<LiveProxy> + Send + Sync + 'static,
) -> io::Result<()> {
    let home = fs::canonicalize(home)?;
    if let Err(e) = fs::DirBuilder::new()
        .mode(0o700)
        .create(home.join(DIRECTORY))
        && e.kind() != io::ErrorKind::AlreadyExists
    {
        return Err(e);
    }
    let path = socket_path(&home)?;
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if !meta.file_type().is_socket()
            || !matches!(UnixStream::connect(&path).await, Err(e) if e.kind() == io::ErrorKind::ConnectionRefused)
        {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        fs::remove_file(&path)?;
    }
    let listener = UnixListener::bind(path)?;
    let load = Arc::new(load);
    let slots = Arc::new(tokio::sync::Semaphore::new(/*permits*/ 128));
    loop {
        let (control, _) = listener.accept().await?;
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            continue;
        };
        let load = Arc::clone(&load);
        let home = home.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let handshake = async {
                let mut control = peer::verified(control).await?;
                let path = home.as_os_str().as_bytes();
                if control.read_u32().await? as usize != path.len() {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                let mut requested = vec![0; path.len()];
                control.read_exact(&mut requested).await?;
                if requested != path {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                let proxy = tokio::task::spawn_blocking(move || load()).await?;
                control.write_u8(u8::from(proxy.is_some())).await?;
                Ok::<_, io::Error>((control, proxy))
            };
            let Ok(Ok((control, Some(proxy)))) = timeout(HANDSHAKE, handshake).await else {
                return;
            };
            let state = Arc::new(State {
                required: Box::new(move || Some(proxy.current())),
                policies: Policies::default(),
            });
            while let Ok(client) = socket::receive(&control).await {
                state.dispatch(client);
            }
        });
    }
}
