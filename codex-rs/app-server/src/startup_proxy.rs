//! Fork kill switch: install the upstream proxy from the OS credential store before any network
//! client starts, then follow `codex proxy` changes without restarting long-lived processes.

use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

#[cfg(target_os = "macos")]
use anyhow::Context;
use codex_keyring_store::CredentialStoreError;
use codex_keyring_store::DefaultKeyringStore;
use codex_keyring_store::KeyringStore;
use codex_required_proxy::Reloader;
use codex_required_proxy::RequiredProxy;

use crate::startup_env;
use crate::startup_env::StartupProxyConfig;

const KEYCHAIN_SERVICE: &str = "Codex Fork Proxy";
const ALLOW_DIRECT_ENV: &str = "CODEX_FORK_DANGEROUSLY_ALLOW_DIRECT";
const REQUIRE_PROXY_ENV: &str = "CODEX_FORK_REQUIRE_PROXY";
/// Touched by `codex proxy` so running processes reload the credential store.
const REVISION_FILE: &str = ".codex-fork-proxy-revision";
const RELOAD_INTERVAL: Duration = Duration::from_secs(2);

/// Whether a process may start without an upstream proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enforcement {
    Required,
    AllowDirect,
}

impl Enforcement {
    /// Release builds always require the proxy unless explicitly overridden. Debug builds,
    /// including tests with temporary Codex homes, require it only when one is stored.
    pub fn from_env() -> Self {
        let enabled = |key| std::env::var_os(key).is_some_and(|value| value == "1");
        if enabled(ALLOW_DIRECT_ENV) || (cfg!(debug_assertions) && !enabled(REQUIRE_PROXY_ENV)) {
            Self::AllowDirect
        } else {
            Self::Required
        }
    }
}

/// Where one Codex home keeps its upstream proxy: each home has its own credential.
#[derive(Clone)]
pub struct ProxyStore {
    codex_home: PathBuf,
    account: String,
}

impl ProxyStore {
    pub fn for_codex_home() -> anyhow::Result<Self> {
        let codex_home = codex_core::config::find_codex_home()?.to_path_buf();
        let account = std::fs::canonicalize(&codex_home)
            .unwrap_or_else(|_| codex_home.clone())
            .display()
            .to_string();
        Ok(Self {
            codex_home,
            account,
        })
    }

    pub fn codex_home(&self) -> &Path {
        &self.codex_home
    }

    pub fn load(&self) -> Result<Option<String>, CredentialStoreError> {
        DefaultKeyringStore.load(KEYCHAIN_SERVICE, &self.account)
    }

    /// Stores the URL, confirms it reads back, and tells running processes to reload.
    pub fn save(&self, url: &str) -> anyhow::Result<()> {
        DefaultKeyringStore.save(KEYCHAIN_SERVICE, &self.account, url)?;
        anyhow::ensure!(
            self.load()?.as_deref() == Some(url),
            "the system credential store did not return the saved upstream proxy"
        );
        self.notify_running_processes()
    }

    pub fn delete(&self) -> anyhow::Result<bool> {
        let deleted = DefaultKeyringStore.delete(KEYCHAIN_SERVICE, &self.account)?;
        self.notify_running_processes()?;
        Ok(deleted)
    }

    fn revision_path(&self) -> PathBuf {
        self.codex_home.join(REVISION_FILE)
    }

    fn notify_running_processes(&self) -> anyhow::Result<()> {
        let revision = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::fs::write(self.revision_path(), revision.to_string())?;
        Ok(())
    }
}

fn validate_startup(startup: &StartupProxyConfig) -> anyhow::Result<()> {
    anyhow::ensure!(
        startup.env_proxy_keys.is_empty(),
        "{} sets {} in [env], which no longer configures the proxy. Run `codex proxy import` \
         to move the proxy into the system credential store.",
        startup.path.display(),
        startup.env_proxy_keys.join(", ")
    );
    Ok(())
}

/// Serve the signed CLI's loopback connections in the GUI login session.
#[cfg(target_os = "macos")]
pub async fn serve_login_agent(startup: &StartupProxyConfig) -> anyhow::Result<()> {
    validate_startup(startup)?;
    let store = ProxyStore::for_codex_home()?;
    let home = store.codex_home().to_owned();
    let path = home.join("config.toml");
    anyhow::ensure!(
        startup.path == path,
        "The login agent uses CODEX_HOME/config.toml"
    );
    codex_command_proxy::login_agent::serve(&home, move || {
        let proxy = reload(&store, &path).ok()?;
        let reloader = watch(store.clone(), path.clone());
        Some(codex_required_proxy::LiveProxy::new(proxy, Some(reloader)))
    })
    .await?;
    Ok(())
}

/// Install the required proxy before creating clients. A custom startup
/// configuration must not inherit another configuration's direct routes.
#[allow(clippy::print_stderr)]
pub async fn install(startup: &StartupProxyConfig) -> anyhow::Result<()> {
    validate_startup(startup)?;
    let store = ProxyStore::for_codex_home()?;
    #[cfg(target_os = "macos")]
    if startup.path == store.codex_home().join("config.toml")
        && let Some(address) = codex_command_proxy::login_agent::attach(store.codex_home())
            .await
            .context("Cannot establish a trusted connection to the macOS proxy login agent")?
    {
        // Preserve the client's own direct routes (including plaintext HTTP/2).
        // The agent independently applies the same policy to child commands.
        let url = format!("http://{address}");
        let proxy = RequiredProxy::new(&url, &startup.direct)?;
        let path = startup.path.clone();
        let reloader = Reloader::new(vec![path.clone()], RELOAD_INTERVAL, move || {
            let direct = startup_env::read_direct(&path).map_err(|error| error.to_string())?;
            RequiredProxy::new(&url, &direct).map_err(|error| error.to_string())
        });
        codex_required_proxy::install(proxy, Some(reloader))?;
        codex_required_proxy::set_command_proxy(address)?;
        return Ok(());
    }
    let url = match (store.load(), Enforcement::from_env()) {
        (Ok(Some(url)), _) => url,
        (Ok(None), Enforcement::AllowDirect) => return Ok(()),
        (Ok(None), Enforcement::Required) => anyhow::bail!(
            "No upstream proxy is stored for {}. Run `codex proxy import` to move it from [env], \
             or `codex proxy set`. Refusing to start without the proxy (kill switch).",
            store.codex_home().display()
        ),
        // A fresh development home may have no default Keychain at all.
        // Keep the same quiet startup as an empty store. A locked Keychain,
        // a previously configured proxy or a required proxy still reports the error.
        #[cfg(all(debug_assertions, target_os = "macos"))]
        (Err(error), Enforcement::AllowDirect)
            if error.failure_reason() == Some("no_default_keychain")
                && !store.revision_path().try_exists()? =>
        {
            return Ok(());
        }
        (Err(error), Enforcement::AllowDirect) => {
            let message = format!(
                "cannot read the upstream proxy from the system credential store \
                 ({error}); continuing without it"
            );
            // Startup runs before the app-server installs its log subscriber.
            // Keep stderr machine-readable even in a home with no default Keychain.
            match crate::log_format_from_env() {
                crate::LogFormat::Json => {
                    let subscriber = tracing_subscriber::fmt()
                        .json()
                        .with_writer(codex_app_server_daemon::stderr_writer)
                        .finish();
                    tracing::subscriber::with_default(subscriber, || tracing::warn!("{message}"));
                }
                crate::LogFormat::Default => eprintln!("warning: {message}"),
            }
            return Ok(());
        }
        (Err(error), Enforcement::Required) => anyhow::bail!(
            "Cannot read the upstream proxy from the system credential store ({error}). \
             Refusing to start without the proxy (kill switch)."
        ),
    };
    let proxy = RequiredProxy::new(&url, &startup.direct)?;
    let reloader = watch(store, startup.path.clone());
    codex_required_proxy::install(proxy, Some(reloader))?;

    // Programs started by Codex reach the network through a loopback proxy without credentials.
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let address = codex_command_proxy::spawn(
        tokio::net::TcpListener::from_std(listener)?,
        codex_required_proxy::current,
    )?;
    codex_required_proxy::set_command_proxy(address)?;
    Ok(())
}

fn watch(store: ProxyStore, config_path: PathBuf) -> Reloader {
    let watched = vec![store.revision_path(), config_path.clone()];
    Reloader::new(watched, RELOAD_INTERVAL, move || {
        reload(&store, &config_path)
    })
}

fn reload(store: &ProxyStore, config_path: &Path) -> Result<RequiredProxy, String> {
    let direct = startup_env::read_direct(config_path).map_err(|error| error.to_string())?;
    let url = store
        .load()
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "the upstream proxy was removed from the credential store".to_string())?;
    RequiredProxy::new(&url, &direct).map_err(|error| error.to_string())
}
