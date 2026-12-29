//! Conservative outbound proxy selection for resolver-aware HTTP clients.
//!
//! Explicit environment proxies take precedence over system discovery. Once a proxy is
//! selected, transport failures are returned without retrying a direct route.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::io;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::OnceLock;
use std::time::Duration;
use std::time::Instant;
#[cfg(any(target_os = "windows", target_os = "macos"))]
use tokio::sync::Semaphore;

use http::HeaderValue;

use crate::NetworkPolicy;
use crate::chatgpt_cloudflare_cookies::ChatGptCookieStore;
use crate::client_builder::ProxyRouting;
use crate::custom_ca::BuildCustomCaTransportError;
use crate::custom_ca::build_reqwest_client_with_custom_ca;
use sha2::Digest;
use sha2::Sha256;
use thiserror::Error;

const SYSTEM_PROXY_SUCCESS_CACHE_TTL: Duration = Duration::from_secs(60);
const SYSTEM_PROXY_UNAVAILABLE_CACHE_TTL: Duration = Duration::from_secs(5);
const SYSTEM_PROXY_CACHE_MAX_ENTRIES: usize = 256;
#[cfg(any(target_os = "windows", target_os = "macos"))]
static ASYNC_SYSTEM_PROXY_RESOLUTION_PERMIT: Semaphore = Semaphore::const_new(1);

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

/// Coarse semantic bucket for the HTTP or WebSocket client being constructed.
///
/// This is not the selected proxy route or a concrete endpoint. It labels the
/// product path that owns the client so proxy-resolution diagnostics can
/// distinguish auth, API, WebSocket, and miscellaneous traffic without exposing
/// endpoint details.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientRouteClass {
    /// Login, token refresh/revoke, PAT, and agent identity auth traffic.
    Auth,
    /// First-party API traffic that is not part of the auth flow.
    Api,
    /// WebSocket traffic.
    WebSocket,
    /// Call sites without a more specific route class.
    Other,
}

impl fmt::Display for ClientRouteClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Auth => "auth",
            Self::Api => "api",
            Self::WebSocket => "wss",
            Self::Other => "other",
        })
    }
}

/// Coarse failure class for route selection errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteFailureClass {
    ProxyResolutionUnavailable,
    ConnectTimeout,
    ProxyAuthenticationRequired,
    TlsError,
    InvalidProxyConfig,
    UnsupportedProxyScheme,
    ResolverError,
}

impl fmt::Display for RouteFailureClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ProxyResolutionUnavailable => "proxy_resolution_unavailable",
            Self::ConnectTimeout => "connect_timeout",
            Self::ProxyAuthenticationRequired => "proxy_407",
            Self::TlsError => "tls_error",
            Self::InvalidProxyConfig => "invalid_proxy_config",
            Self::UnsupportedProxyScheme => "unsupported_proxy_scheme",
            Self::ResolverError => "resolver_error",
        })
    }
}

/// Resolved outbound proxy behavior for HTTP clients.
///
/// Callers must choose a policy explicitly so omitting feature resolution cannot silently select
/// legacy behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundProxyPolicy {
    /// Preserve reqwest's built-in proxy behavior.
    ReqwestDefault,
    /// Resolve explicit environment proxies, then system/PAC/WPAD settings.
    RespectSystemProxy,
}

/// Privacy-safe macOS system proxy configuration for one outbound destination.
#[cfg(target_os = "macos")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacosSystemProxyConfiguration {
    /// A PAC script or automatic proxy-discovery route applies to the destination.
    Automatic,
    /// An explicitly configured HTTP or HTTPS proxy applies.
    Manual,
    /// macOS selected a direct connection for the destination.
    Direct,
    /// The destination or system proxy settings could not be inspected.
    Unavailable,
}

/// Inspects macOS proxy configuration without executing PAC scripts or exposing proxy URLs.
#[cfg(target_os = "macos")]
pub fn macos_system_proxy_configuration(request_url: &str) -> MacosSystemProxyConfiguration {
    macos::configuration(request_url)
}

/// Resolved proxy route for a concrete outbound destination.
///
/// `TransportDefault` preserves the underlying transport behavior only when system-proxy support
/// is disabled and no explicit environment proxy is set. Otherwise routes are resolved
/// explicitly so the transport cannot repeat system discovery. Proxy URLs and no-proxy settings
/// are intentionally redacted from `Debug` output because they may contain credentials or private
/// hostnames.
#[derive(Clone, Hash, PartialEq, Eq)]
pub enum OutboundProxyRoute {
    /// Proxy discovery failed; opening a direct connection is forbidden.
    Unavailable,
    /// Preserve the underlying transport's existing proxy behavior.
    TransportDefault,
    /// Connect directly and bypass transport-level proxy discovery.
    Direct,
    /// Connect through the selected proxy URL.
    Proxy {
        url: String,
        no_proxy: Option<String>,
    },
}

impl OutboundProxyRoute {
    /// Whether this explicit proxy route exempts the destination via its own NO_PROXY list.
    /// Does not inspect the environment again or change the selected proxy.
    pub fn bypasses(&self, request_url: &str) -> bool {
        let Self::Proxy {
            no_proxy: Some(no_proxy),
            ..
        } = self
        else {
            return false;
        };
        let Some(origin) = RequestOrigin::parse(&proxy_resolution_url(request_url)) else {
            return false;
        };
        match codex_required_proxy::current() {
            // One matcher selects direct destinations for every transport.
            Some(required) => required.bypasses_host(&origin.host),
            None => no_proxy_matches_origin(no_proxy, &origin),
        }
    }
}

impl fmt::Debug for OutboundProxyRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str("Unavailable"),
            Self::TransportDefault => f.write_str("TransportDefault"),
            Self::Direct => f.write_str("Direct"),
            Self::Proxy { .. } => f
                .debug_struct("Proxy")
                .field("url", &"<redacted>")
                .field("no_proxy", &"<redacted>")
                .finish(),
        }
    }
}

/// Builds route-specific HTTP clients using one resolved outbound proxy policy.
///
/// Construct this once from the effective application configuration and carry it with the
/// session or component that owns outbound requests. Individual request paths should supply only
/// their destination and route class rather than resolving feature state themselves.
#[derive(Clone)]
pub struct HttpClientFactory {
    outbound_proxy_policy: OutboundProxyPolicy,
    system_proxy_fallback: bool,
    protect_sensitive_headers: bool,
    chatgpt_cookie_store: Option<Arc<ChatGptCookieStore>>,
    network_policy: NetworkPolicy,
}

/// A pool is valid only for the same proxy route and native trust settings.
/// If a lazy build falls back to another configuration, discard it on the next request.
#[derive(PartialEq, Eq)]
pub struct HttpClientReuseKey {
    #[cfg(target_os = "macos")]
    trust: crate::native_roots::PlatformTrust,
    pub(crate) proxy: ProxyRouting,
    pub(crate) fallback: OnceLock<()>,
}

#[cfg(target_os = "macos")]
fn reusable_default_proxy(
    env: &dyn EnvSource,
    disabled: fn() -> Option<bool>,
) -> Option<ProxyRouting> {
    let configured = |name: &str| proxy_env_value(env, name).is_some();
    let http = configured("HTTP_PROXY");
    let https = configured("HTTPS_PROXY");
    if http && https {
        return Some(ProxyRouting::TransportDefault);
    }
    // Partial overrides can still pick up the missing values from the OS.
    if http || https || configured("ALL_PROXY") {
        return None;
    }
    disabled()?.then_some(ProxyRouting::Direct)
}

impl PartialEq for HttpClientFactory {
    fn eq(&self, other: &Self) -> bool {
        self.outbound_proxy_policy == other.outbound_proxy_policy
            && self.system_proxy_fallback == other.system_proxy_fallback
            && self.protect_sensitive_headers == other.protect_sensitive_headers
            && self.network_policy == other.network_policy
            && self
                .chatgpt_cookie_store
                .as_ref()
                .map(|store| store.configured_cookies())
                == other
                    .chatgpt_cookie_store
                    .as_ref()
                    .map(|store| store.configured_cookies())
    }
}

impl Eq for HttpClientFactory {}

impl fmt::Debug for HttpClientFactory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpClientFactory")
            .field("outbound_proxy_policy", &self.outbound_proxy_policy)
            .field("system_proxy_fallback", &self.system_proxy_fallback)
            .field("protect_sensitive_headers", &self.protect_sensitive_headers)
            .field("network_policy", &self.network_policy)
            .finish()
    }
}

impl HttpClientFactory {
    /// Only the default transport without custom trust can share a pool.
    /// macOS proxy and certificate lookups can block, even on a cache hit.
    pub async fn reuse_key(&self) -> Option<HttpClientReuseKey> {
        if self.outbound_proxy_policy != OutboundProxyPolicy::ReqwestDefault
            || crate::custom_ca::has_custom_trust()
        {
            return None;
        }
        // On Windows reqwest can fill missing proxy settings from the OS.
        #[cfg(windows)]
        if ["HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"]
            .iter()
            .any(|name| proxy_env_value(&ProcessEnv, name).is_none())
        {
            return None;
        }
        #[cfg(target_os = "macos")]
        let (proxy, trust) = tokio::task::spawn_blocking(|| {
            let proxy = reusable_default_proxy(&ProcessEnv, macos::manual_proxies_disabled)?;
            Some((proxy, crate::native_roots::platform_trust()?))
        })
        .await
        .ok()??;
        Some(HttpClientReuseKey {
            #[cfg(target_os = "macos")]
            trust,
            #[cfg(target_os = "macos")]
            proxy,
            #[cfg(not(target_os = "macos"))]
            proxy: ProxyRouting::TransportDefault,
            fallback: OnceLock::new(),
        })
    }

    /// Creates a factory from the outbound proxy policy resolved by the application.
    pub const fn new(outbound_proxy_policy: OutboundProxyPolicy) -> Self {
        Self {
            outbound_proxy_policy,
            system_proxy_fallback: false,
            protect_sensitive_headers: false,
            chatgpt_cookie_store: None,
            network_policy: NetworkPolicy::unmanaged(),
        }
    }

    /// Follows redirects while keeping headers marked sensitive on the original origin.
    /// Reqwest's default redirect handling only recognizes standard credential headers.
    pub fn with_sensitive_header_protection(mut self) -> Self {
        self.protect_sensitive_headers = true;
        self
    }

    /// Whether redirect handling removes sensitive headers when the origin changes.
    pub fn protects_sensitive_headers(&self) -> bool {
        self.protect_sensitive_headers
    }

    /// Carries the account/configuration owner's application policy into every transport.
    pub fn with_network_policy(mut self, policy: NetworkPolicy) -> Self {
        self.network_policy = policy;
        self
    }

    pub fn network_policy(&self) -> &NetworkPolicy {
        &self.network_policy
    }

    /// Changes the route policy while retaining the configured cookies and network policy.
    pub fn with_outbound_proxy_policy(mut self, policy: OutboundProxyPolicy) -> Self {
        self.outbound_proxy_policy = policy;
        self
    }

    /// Allows bootstrap callers to retry through the system proxy when their request is safe
    /// to replay. This does not change routing or enable retries for ordinary HTTP requests.
    pub fn with_system_proxy_fallback(mut self) -> Self {
        self.system_proxy_fallback = true;
        self
    }

    pub fn allows_system_proxy_fallback(&self) -> bool {
        self.system_proxy_fallback
            && self.outbound_proxy_policy == OutboundProxyPolicy::ReqwestDefault
    }

    /// Adds process-scoped cookies to requests made by ChatGPT cookie-store clients.
    pub fn with_chatgpt_cookies(mut self, cookies: impl IntoIterator<Item = HeaderValue>) -> Self {
        let cookies = cookies.into_iter().collect::<Vec<_>>();
        self.chatgpt_cookie_store =
            (!cookies.is_empty()).then(|| Arc::new(ChatGptCookieStore::new(cookies)));
        self
    }

    pub(crate) fn chatgpt_cookie_store(&self) -> Option<Arc<ChatGptCookieStore>> {
        self.chatgpt_cookie_store.clone()
    }

    /// Returns the outbound proxy policy used for clients built by this factory.
    pub const fn outbound_proxy_policy(&self) -> OutboundProxyPolicy {
        self.outbound_proxy_policy
    }

    /// Resolves the proxy route for a concrete destination.
    ///
    /// WebSocket schemes are resolved through their HTTP equivalents so platform PAC and system
    /// proxy APIs apply the same policy to `ws`/`wss` and `http`/`https` destinations. Explicit
    /// environment settings take precedence; failed system resolution cannot select a direct route.
    pub fn resolve_proxy_route(&self, request_url: &str) -> OutboundProxyRoute {
        resolve_proxy_route(
            &ProcessEnv,
            request_url,
            self.outbound_proxy_policy,
            resolve_system_proxy,
        )
    }

    /// Resolves the proxy route for a concrete destination without blocking a Tokio worker.
    pub async fn resolve_proxy_route_async(
        &self,
        request_url: String,
    ) -> io::Result<OutboundProxyRoute> {
        let env_route =
            resolve_env_proxy_route(&ProcessEnv, EnvProxyKind::from_request_url(&request_url));
        if matches!(env_route, OutboundProxyRoute::Proxy { .. }) {
            return Ok(env_route);
        }
        if matches!(
            self.outbound_proxy_policy,
            OutboundProxyPolicy::ReqwestDefault
        ) {
            return Ok(OutboundProxyRoute::TransportDefault);
        }

        if let Some(route) = self.cached_proxy_route(&request_url) {
            return Ok(route);
        }

        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        return Ok(self.resolve_proxy_route(&request_url));

        #[cfg(any(target_os = "windows", target_os = "macos"))]
        {
            let permit = ASYNC_SYSTEM_PROXY_RESOLUTION_PERMIT
                .acquire()
                .await
                .map_err(io::Error::other)?;
            let factory = self.clone();
            tokio::task::spawn_blocking(move || {
                // Keep the permit with the blocking task: cancelling the caller must not allow a
                // second PAC/WinHTTP lookup to start while this one is still running.
                let _permit = permit;
                factory.resolve_proxy_route(&request_url)
            })
            .await
            .map_err(io::Error::other)
        }
    }

    /// Resolves a WebSocket destination with explicit environment proxy routing.
    ///
    /// Resolving once prevents transport-level discovery from replacing the selected proxy.
    /// Scheme-less URLs are normalized for the connector, which also supports TLS-to-proxy.
    pub async fn resolve_websocket_proxy_route_async(
        &self,
        request_url: String,
    ) -> io::Result<OutboundProxyRoute> {
        match self.outbound_proxy_policy {
            OutboundProxyPolicy::ReqwestDefault => Ok(
                resolve_transport_default_websocket_proxy_route(&ProcessEnv, &request_url),
            ),
            OutboundProxyPolicy::RespectSystemProxy => self
                .resolve_proxy_route_async(request_url)
                .await
                .map(normalize_websocket_proxy_route),
        }
    }

    fn cached_proxy_route(&self, request_url: &str) -> Option<OutboundProxyRoute> {
        let env_proxy_kind = EnvProxyKind::from_request_url(request_url);
        let request_url = proxy_resolution_url(request_url);
        if RequestOrigin::parse(&request_url).is_none() {
            return Some(OutboundProxyRoute::Direct);
        }
        cached_system_proxy_decision(&request_url)
            .map(|decision| route_from_system_decision(&ProcessEnv, env_proxy_kind, decision))
    }
}

fn resolve_proxy_route(
    env: &dyn EnvSource,
    request_url: &str,
    outbound_proxy_policy: OutboundProxyPolicy,
    resolve_system_proxy: impl FnOnce(&str, &RequestOrigin) -> SystemProxyDecision,
) -> OutboundProxyRoute {
    let env_route = resolve_env_proxy_route(env, EnvProxyKind::from_request_url(request_url));
    if matches!(env_route, OutboundProxyRoute::Proxy { .. }) {
        return env_route;
    }
    if matches!(outbound_proxy_policy, OutboundProxyPolicy::ReqwestDefault) {
        return OutboundProxyRoute::TransportDefault;
    }

    let env_proxy_kind = EnvProxyKind::from_request_url(request_url);
    let request_url = proxy_resolution_url(request_url);
    let Some(origin) = RequestOrigin::parse(&request_url) else {
        return OutboundProxyRoute::Direct;
    };

    route_from_system_decision(
        env,
        env_proxy_kind,
        resolve_system_proxy(&request_url, &origin),
    )
}

fn route_from_system_decision(
    env: &dyn EnvSource,
    env_proxy_kind: EnvProxyKind,
    decision: SystemProxyDecision,
) -> OutboundProxyRoute {
    let env_route = resolve_env_proxy_route(env, env_proxy_kind);
    if matches!(env_route, OutboundProxyRoute::Proxy { .. }) {
        return env_route;
    }
    match decision {
        SystemProxyDecision::Direct => OutboundProxyRoute::Direct,
        SystemProxyDecision::Proxy { url } => OutboundProxyRoute::Proxy {
            url,
            no_proxy: None,
        },
        SystemProxyDecision::Unavailable { .. } => OutboundProxyRoute::Unavailable,
    }
}

fn resolve_env_proxy_route(
    env: &dyn EnvSource,
    env_proxy_kind: EnvProxyKind,
) -> OutboundProxyRoute {
    let proxy_url = env_proxy_url(env, env_proxy_kind);
    match proxy_url {
        Some(url) => OutboundProxyRoute::Proxy {
            url,
            no_proxy: proxy_env_value(env, "NO_PROXY"),
        },
        None => OutboundProxyRoute::Direct,
    }
}

fn env_proxy_url(env: &dyn EnvSource, env_proxy_kind: EnvProxyKind) -> Option<String> {
    match env_proxy_kind {
        EnvProxyKind::Https => proxy_env_value(env, "HTTPS_PROXY")
            .or_else(|| proxy_env_value(env, "ALL_PROXY"))
            .or_else(|| proxy_env_value(env, "HTTP_PROXY")),
        EnvProxyKind::SecureWebSocket => proxy_env_value(env, "HTTPS_PROXY")
            .or_else(|| proxy_env_value(env, "HTTP_PROXY"))
            .or_else(|| proxy_env_value(env, "ALL_PROXY")),
        EnvProxyKind::Http => proxy_env_value(env, "HTTP_PROXY")
            .or_else(|| proxy_env_value(env, "ALL_PROXY"))
            .or_else(|| proxy_env_value(env, "HTTPS_PROXY")),
        EnvProxyKind::Other => proxy_env_value(env, "ALL_PROXY"),
    }
}

fn resolve_transport_default_websocket_proxy_route(
    env: &dyn EnvSource,
    request_url: &str,
) -> OutboundProxyRoute {
    let env_proxy_kind = EnvProxyKind::from_request_url(request_url);
    let Some(proxy_url) = env_proxy_url(env, env_proxy_kind) else {
        return OutboundProxyRoute::TransportDefault;
    };
    let proxy_url = proxy_url.trim();
    let url = match proxy_url_scheme(proxy_url).as_deref() {
        Some("https") => proxy_url.to_string(),
        None => format!("http://{proxy_url}"),
        Some(_) => proxy_url.to_string(),
    };
    OutboundProxyRoute::Proxy {
        url,
        no_proxy: proxy_env_value(env, "NO_PROXY"),
    }
}

fn normalize_websocket_proxy_route(route: OutboundProxyRoute) -> OutboundProxyRoute {
    match route {
        OutboundProxyRoute::Proxy { url, no_proxy } if proxy_url_scheme(&url).is_none() => {
            OutboundProxyRoute::Proxy {
                url: format!("http://{}", url.trim()),
                no_proxy,
            }
        }
        route => route,
    }
}

fn proxy_url_scheme(value: &str) -> Option<String> {
    let (scheme, _) = value.trim().split_once("://")?;
    Some(scheme.to_ascii_lowercase())
}

#[derive(Clone, Copy)]
enum EnvProxyKind {
    Http,
    Https,
    SecureWebSocket,
    Other,
}

impl EnvProxyKind {
    fn from_request_url(request_url: &str) -> Self {
        let scheme = request_url
            .parse::<http::Uri>()
            .ok()
            .and_then(|uri| uri.scheme_str().map(str::to_ascii_lowercase));
        match scheme.as_deref() {
            Some("http" | "ws") => Self::Http,
            Some("https") => Self::Https,
            Some("wss") => Self::SecureWebSocket,
            Some(_) | None => Self::Other,
        }
    }
}

fn proxy_resolution_url(request_url: &str) -> Cow<'_, str> {
    if let Some(suffix) = request_url.strip_prefix("wss://") {
        Cow::Owned(format!("https://{suffix}"))
    } else if let Some(suffix) = request_url.strip_prefix("ws://") {
        Cow::Owned(format!("http://{suffix}"))
    } else {
        Cow::Borrowed(request_url)
    }
}

/// Error while building a resolver-aware reqwest client.
#[derive(Debug, Error)]
pub enum BuildRouteAwareHttpClientError {
    #[error("Outbound proxy discovery failed for {route_class}; direct fallback is disabled")]
    ProxyUnavailable { route_class: ClientRouteClass },
    #[error(transparent)]
    CustomCa(#[from] BuildCustomCaTransportError),

    #[error("Failed to build HTTP client with explicit TLS configuration: {0}")]
    ExplicitTls(reqwest::Error),

    #[error("Failed to configure outbound proxy selected for {route_class}")]
    InvalidProxyConfig { route_class: ClientRouteClass },
}

impl From<BuildRouteAwareHttpClientError> for io::Error {
    fn from(error: BuildRouteAwareHttpClientError) -> Self {
        match error {
            BuildRouteAwareHttpClientError::CustomCa(error) => error.into(),
            BuildRouteAwareHttpClientError::InvalidProxyConfig { .. }
            | BuildRouteAwareHttpClientError::ExplicitTls(_)
            | BuildRouteAwareHttpClientError::ProxyUnavailable { .. } => io::Error::other(error),
        }
    }
}

/// Builds a reqwest client with conservative route selection and shared CA handling.
///
/// Explicit environment proxies take precedence over platform resolution. Discovery failures and
/// errors after a route is selected are returned without trying a direct route. PAC candidates are
/// currently collapsed to one route on both Windows and macOS; later proxy or `DIRECT` candidates
/// are not retried after a connection failure.
pub(crate) fn build_reqwest_client_for_route(
    builder: reqwest::ClientBuilder,
    route_class: ClientRouteClass,
    route: &OutboundProxyRoute,
) -> Result<reqwest::Client, BuildRouteAwareHttpClientError> {
    let builder = configure_builder_for_resolved_route(builder, route_class, route)?;
    build_reqwest_client_with_custom_ca(builder).map_err(Into::into)
}

#[cfg(test)]
fn configure_proxy_for_route(
    env: &dyn EnvSource,
    builder: reqwest::ClientBuilder,
    request_url: &str,
    route_class: ClientRouteClass,
    outbound_proxy_policy: OutboundProxyPolicy,
    resolve_system_proxy: impl FnOnce(&str, &RequestOrigin) -> SystemProxyDecision,
) -> Result<reqwest::ClientBuilder, BuildRouteAwareHttpClientError> {
    let route = resolve_proxy_route(
        env,
        request_url,
        outbound_proxy_policy,
        resolve_system_proxy,
    );
    configure_builder_for_resolved_route(builder, route_class, &route)
}

pub(crate) fn configure_builder_for_resolved_route(
    builder: reqwest::ClientBuilder,
    route_class: ClientRouteClass,
    route: &OutboundProxyRoute,
) -> Result<reqwest::ClientBuilder, BuildRouteAwareHttpClientError> {
    // The fork's required route takes precedence over platform discovery and caller overrides.
    if codex_required_proxy::is_active() {
        return Ok(configure_required_reqwest_proxy(builder));
    }
    match route {
        OutboundProxyRoute::Unavailable => {
            Err(BuildRouteAwareHttpClientError::ProxyUnavailable { route_class })
        }
        OutboundProxyRoute::TransportDefault => Ok(builder),
        OutboundProxyRoute::Direct => Ok(builder.no_proxy()),
        OutboundProxyRoute::Proxy { url, no_proxy } => {
            let no_proxy = no_proxy.as_deref().and_then(reqwest::NoProxy::from_string);
            configure_concrete_proxy(builder, route_class, url, no_proxy)
        }
    }
}

/// Every proxied destination fails when no required proxy can be selected.
const REFUSE_ALL_PROXY_URL: &str = "http://127.0.0.1:0";

pub(crate) fn configure_required_reqwest_proxy(
    builder: reqwest::ClientBuilder,
) -> reqwest::ClientBuilder {
    builder
        .no_proxy()
        .proxy(required_reqwest_proxy())
        // Hyper pools by destination, independently of the route. Open a fresh connection so
        // the matcher runs after changes to the direct list, including on redirect hops.
        .pool_max_idle_per_host(0)
}

/// Apply the fork's required proxy and reload semantics to a blocking HTTP client.
pub fn configure_required_blocking_reqwest_proxy(
    builder: reqwest::blocking::ClientBuilder,
) -> reqwest::blocking::ClientBuilder {
    builder
        .no_proxy()
        .proxy(required_reqwest_proxy())
        .pool_max_idle_per_host(0)
}

fn required_reqwest_proxy() -> reqwest::Proxy {
    reqwest::Proxy::custom(|destination| {
        if codex_required_proxy::current()
            .is_some_and(|required| required.proxy_for(destination).is_none())
        {
            // An explicitly direct endpoint can use plaintext HTTP/2 (e.g. local gRPC).
            return None;
        }
        // Keep the upstream credentials out of reqwest. The gateway applies them on its own
        // upstream socket. Without a gateway, fail closed for destinations that need one.
        Some(codex_required_proxy::command_proxy_address().map_or_else(
            || REFUSE_ALL_PROXY_URL.to_string(),
            |address| format!("http://{address}"),
        ))
    })
}

fn configure_concrete_proxy(
    builder: reqwest::ClientBuilder,
    route_class: ClientRouteClass,
    proxy_url: &str,
    no_proxy: Option<reqwest::NoProxy>,
) -> Result<reqwest::ClientBuilder, BuildRouteAwareHttpClientError> {
    let proxy = match reqwest::Proxy::all(proxy_url) {
        Ok(proxy) => proxy,
        Err(_source) => {
            return Err(BuildRouteAwareHttpClientError::InvalidProxyConfig { route_class });
        }
    };
    Ok(builder.proxy(proxy.no_proxy(no_proxy)))
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
struct RequestOrigin {
    scheme: String,
    host: String,
    port: u16,
}

impl RequestOrigin {
    fn parse(request_url: &str) -> Option<Self> {
        let uri = request_url.parse::<http::Uri>().ok()?;
        let scheme = uri.scheme_str()?.to_ascii_lowercase();
        let host = uri.host()?.trim_matches(['[', ']']).to_ascii_lowercase();
        let port = uri.port_u16().or(match scheme.as_str() {
            "http" | "ws" => Some(80),
            "https" | "wss" => Some(443),
            _ => None,
        })?;
        Some(Self { scheme, host, port })
    }
}

#[cfg_attr(
    not(any(target_os = "windows", target_os = "macos")),
    allow(
        dead_code,
        reason = "Direct and Proxy are constructed only by platform-specific resolvers"
    )
)]
#[derive(Debug, Clone, PartialEq, Eq)]
enum SystemProxyDecision {
    Direct,
    Proxy { url: String },
    Unavailable { failure: RouteFailureClass },
}

fn resolve_system_proxy(request_url: &str, origin: &RequestOrigin) -> SystemProxyDecision {
    let cache = SYSTEM_PROXY_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    resolve_system_proxy_with(cache, request_url, origin, resolve_platform_system_proxy)
}

fn resolve_system_proxy_with(
    cache: &Mutex<HashMap<String, CachedSystemProxyDecision>>,
    request_url: &str,
    origin: &RequestOrigin,
    resolve_platform_system_proxy: impl FnOnce(&str, &RequestOrigin) -> SystemProxyDecision,
) -> SystemProxyDecision {
    let mut cache = match cache.lock() {
        Ok(cache) => cache,
        Err(error) => panic!("system proxy cache lock should not be poisoned: {error}"),
    };
    let cache_key = system_proxy_cache_key(request_url);
    if let Some(decision) =
        cached_system_proxy_decision_from_cache(&mut cache, &cache_key, Instant::now())
    {
        return decision;
    }

    // Keep cache misses single-flight. Platform PAC/WPAD APIs are synchronous, so async callers
    // run this work on the blocking pool; serializing misses prevents concurrent requests from
    // consuming an unbounded number of blocking workers while system lookup is pending.
    let decision = resolve_platform_system_proxy(request_url, origin);
    insert_system_proxy_cache_entry(&mut cache, &cache_key, decision.clone(), Instant::now());
    decision
}

#[cfg(target_os = "macos")]
fn resolve_platform_system_proxy(request_url: &str, origin: &RequestOrigin) -> SystemProxyDecision {
    macos::resolve(request_url, origin)
}

#[cfg(target_os = "windows")]
fn resolve_platform_system_proxy(request_url: &str, origin: &RequestOrigin) -> SystemProxyDecision {
    windows::resolve(request_url, origin)
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn resolve_platform_system_proxy(
    _request_url: &str,
    _origin: &RequestOrigin,
) -> SystemProxyDecision {
    // This platform has no system discovery; explicit environment routes were handled first.
    SystemProxyDecision::Direct
}

#[derive(Debug, Clone)]
struct CachedSystemProxyDecision {
    decision: SystemProxyDecision,
    expires_at: Instant,
}

static SYSTEM_PROXY_CACHE: OnceLock<Mutex<HashMap<String, CachedSystemProxyDecision>>> =
    OnceLock::new();

fn cached_system_proxy_decision(request_url: &str) -> Option<SystemProxyDecision> {
    let cache = SYSTEM_PROXY_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    // Platform resolution holds this mutex. Let contended async callers wait in the resolver
    // lane instead of blocking their executor while checking the cache.
    let mut cache = cache.try_lock().ok()?;
    let key = system_proxy_cache_key(request_url);
    cached_system_proxy_decision_from_cache(&mut cache, &key, Instant::now())
}

fn cached_system_proxy_decision_from_cache(
    cache: &mut HashMap<String, CachedSystemProxyDecision>,
    cache_key: &str,
    now: Instant,
) -> Option<SystemProxyDecision> {
    let cached = cache.get(cache_key)?;
    if cached.expires_at > now {
        return Some(cached.decision.clone());
    }
    cache.remove(cache_key);
    None
}

fn cache_system_proxy_decision(request_url: &str, decision: SystemProxyDecision) {
    let cache = SYSTEM_PROXY_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(mut cache) = cache.lock() {
        let cache_key = system_proxy_cache_key(request_url);
        insert_system_proxy_cache_entry(&mut cache, &cache_key, decision, Instant::now());
    }
}

/// Primes one proxy decision for cross-crate integration tests.
///
/// This is public only so tests in HTTP-client consumers can exercise system-proxy routing
/// deterministically on every supported platform.
pub fn cache_system_proxy_route_for_test(request_url: &str, proxy_url: impl Into<Option<String>>) {
    let decision = proxy_url.into().map_or(SystemProxyDecision::Direct, |url| {
        SystemProxyDecision::Proxy { url }
    });
    cache_system_proxy_decision(request_url, decision);
}

fn insert_system_proxy_cache_entry(
    cache: &mut HashMap<String, CachedSystemProxyDecision>,
    cache_key: &str,
    decision: SystemProxyDecision,
    now: Instant,
) {
    let ttl = match &decision {
        SystemProxyDecision::Direct | SystemProxyDecision::Proxy { .. } => {
            SYSTEM_PROXY_SUCCESS_CACHE_TTL
        }
        SystemProxyDecision::Unavailable { .. } => SYSTEM_PROXY_UNAVAILABLE_CACHE_TTL,
    };

    cache.retain(|_, cached| cached.expires_at > now);
    if cache.len() >= SYSTEM_PROXY_CACHE_MAX_ENTRIES
        && !cache.contains_key(cache_key)
        && let Some(cache_key_to_evict) = cache
            .iter()
            .min_by_key(|(_, cached)| cached.expires_at)
            .map(|(cache_key, _)| cache_key.clone())
    {
        cache.remove(&cache_key_to_evict);
    }
    cache.insert(
        cache_key.to_string(),
        CachedSystemProxyDecision {
            decision,
            expires_at: now + ttl,
        },
    );
}

fn system_proxy_cache_key(request_url: &str) -> String {
    // Keep URL-specific PAC decisions without retaining the raw routed URL.
    let mut hasher = Sha256::new();
    hasher.update(b"system-proxy-cache-v1\0");
    hasher.update(request_url.as_bytes());
    format!("{:x}", hasher.finalize())
}

fn no_proxy_matches_origin(no_proxy: &str, origin: &RequestOrigin) -> bool {
    no_proxy
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .any(|entry| no_proxy_entry_matches_origin(entry, origin))
}

fn no_proxy_entry_matches_origin(entry: &str, origin: &RequestOrigin) -> bool {
    if entry == "*" {
        return true;
    }

    let mut entry = entry
        .strip_prefix("http://")
        .or_else(|| entry.strip_prefix("https://"))
        .unwrap_or(entry)
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    let mut port = None;
    let parsed_host_port = entry.rsplit_once(':').and_then(|(host, candidate_port)| {
        if host.contains(':') {
            return None;
        }
        candidate_port
            .parse::<u16>()
            .ok()
            .map(|parsed_port| (host.to_string(), parsed_port))
    });
    if let Some((host, parsed_port)) = parsed_host_port {
        entry = host;
        port = Some(parsed_port);
    }
    if port.is_some_and(|port| port != origin.port) {
        return false;
    }

    if let Some(suffix) = entry.strip_prefix('.') {
        return origin.host == suffix || origin.host.ends_with(&format!(".{suffix}"));
    }

    if entry.contains('*') {
        return wildcard_host_match(&entry, &origin.host);
    }

    origin.host == entry
}

fn wildcard_host_match(pattern: &str, host: &str) -> bool {
    let mut remaining = host;
    let mut first = true;
    for part in pattern.split('*') {
        if part.is_empty() {
            continue;
        }
        if first && !pattern.starts_with('*') {
            let Some(stripped) = remaining.strip_prefix(part) else {
                return false;
            };
            remaining = stripped;
        } else {
            let Some(index) = remaining.find(part) else {
                return false;
            };
            remaining = &remaining[index + part.len()..];
        }
        first = false;
    }
    pattern.ends_with('*') || remaining.is_empty()
}

#[cfg(any(test, target_os = "windows"))]
#[derive(Debug, Clone, PartialEq, Eq)]
enum ParsedProxyListDecision {
    Direct,
    Proxy(String),
    UnsupportedScheme,
    Unavailable,
}

#[cfg(any(test, target_os = "windows"))]
fn parse_proxy_list(input: &str, target_scheme: &str) -> ParsedProxyListDecision {
    let mut saw_unsupported = false;
    let mut saw_unavailable = false;

    {
        let mut process_token = |token: &str| {
            // A route for another scheme is not a failed candidate for this destination.
            if token
                .split_once('=')
                .is_some_and(|(key, _)| !key.trim().eq_ignore_ascii_case(target_scheme))
            {
                return None;
            }
            let decision = parse_proxy_token(token, target_scheme);
            match decision {
                ParsedProxyListDecision::Direct => Some(if saw_unsupported || saw_unavailable {
                    ParsedProxyListDecision::Unavailable
                } else {
                    ParsedProxyListDecision::Direct
                }),
                ParsedProxyListDecision::Proxy(url) => Some(ParsedProxyListDecision::Proxy(url)),
                ParsedProxyListDecision::UnsupportedScheme => {
                    saw_unsupported = true;
                    None
                }
                ParsedProxyListDecision::Unavailable => {
                    saw_unavailable = true;
                    None
                }
            }
        };

        for segment in input
            .split(';')
            .map(str::trim)
            .filter(|segment| !segment.is_empty())
        {
            let mut parts = segment.split_whitespace();
            let directive = parts.next();
            let hostport = parts.next();
            let extra = parts.next();
            let is_proxy_directive = matches!(
                directive.map(str::to_ascii_lowercase).as_deref(),
                Some("proxy" | "http" | "https" | "socks" | "socks4" | "socks5")
            ) && hostport.is_some()
                && extra.is_none();

            if is_proxy_directive {
                if let Some(decision) = process_token(segment) {
                    return decision;
                }
            } else {
                for token in segment.split_whitespace() {
                    if let Some(decision) = process_token(token) {
                        return decision;
                    }
                }
            }
        }
    }

    if saw_unsupported {
        ParsedProxyListDecision::UnsupportedScheme
    } else {
        ParsedProxyListDecision::Unavailable
    }
}

#[cfg(any(test, target_os = "windows"))]
fn parse_proxy_token(token: &str, target_scheme: &str) -> ParsedProxyListDecision {
    if token.eq_ignore_ascii_case("DIRECT") {
        return ParsedProxyListDecision::Direct;
    }

    if let Some(decision) = parse_proxy_key_token(token, target_scheme) {
        return decision;
    }
    if token.contains('=') {
        return ParsedProxyListDecision::Unavailable;
    }

    let mut parts = token.split_whitespace();
    let directive = parts.next();
    let hostport = parts.next();
    if let (Some(directive), Some(hostport), None) = (directive, hostport, parts.next()) {
        return match directive.to_ascii_lowercase().as_str() {
            "proxy" | "http" => proxy_url_from_hostport("http", hostport),
            "https" => proxy_url_from_hostport("https", hostport),
            "socks" | "socks4" | "socks5" => ParsedProxyListDecision::UnsupportedScheme,
            _ => ParsedProxyListDecision::Unavailable,
        };
    }

    proxy_url_from_hostport("http", token)
}

#[cfg(any(test, target_os = "windows"))]
fn parse_proxy_key_token(token: &str, target_scheme: &str) -> Option<ParsedProxyListDecision> {
    let (key, value) = token.split_once('=')?;
    if key.trim().eq_ignore_ascii_case(target_scheme) {
        Some(proxy_url_from_hostport("http", value.trim()))
    } else {
        Some(ParsedProxyListDecision::Unavailable)
    }
}

#[cfg(any(test, target_os = "windows"))]
fn proxy_url_from_hostport(proxy_scheme: &str, hostport: &str) -> ParsedProxyListDecision {
    if hostport.is_empty() {
        return ParsedProxyListDecision::Unavailable;
    }
    if hostport.contains("://") {
        return ParsedProxyListDecision::Proxy(hostport.to_string());
    }
    ParsedProxyListDecision::Proxy(format!("{proxy_scheme}://{hostport}"))
}

trait EnvSource {
    fn var(&self, key: &str) -> Option<String>;
}

struct ProcessEnv;

impl EnvSource for ProcessEnv {
    fn var(&self, key: &str) -> Option<String> {
        // The required proxy replaces environment proxy settings, so inherited or
        // agent-provided variables can neither redirect nor exempt Codex traffic.
        if let Some(required) = codex_required_proxy::current() {
            match key.to_ascii_uppercase().as_str() {
                "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY" => {
                    return Some(required.url().to_string());
                }
                "NO_PROXY" => return Some(required.no_proxy().to_string()),
                _ => {}
            }
        }
        std::env::var(key).ok()
    }
}

fn proxy_env_value(env: &dyn EnvSource, upper: &str) -> Option<String> {
    let lower = upper.to_ascii_lowercase();
    env.var(upper)
        .or_else(|| env.var(&lower))
        .filter(|value| !value.is_empty())
}

#[cfg(test)]
#[path = "route_aware_redirect_integration_tests.rs"]
mod redirect_integration_tests;

#[cfg(test)]
#[path = "outbound_proxy_tests.rs"]
mod tests;
