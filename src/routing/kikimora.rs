//! Kikimora managed route backend (plan section 12).
//!
//! In managed mode Kikimora is the single FIB writer for Leshy-selected
//! routes. This backend never touches the local kernel: it forwards typed
//! route intents over the framed JSON control socket (API v3) and maps the
//! controller's exact status back into the registry's outcome/error taxonomy.
//!
//! The managed wire is v2-only (`managed_selected_routes_v2` plus
//! `privileged_control_auth_v1`, 08D1 §31.5): the generated config must carry
//! the schema-2 activation fence, every intent names the exact
//! ActivationID/ModeGeneration, and every controller verdict is checked
//! against that fence so a stale Leshy is denied with zero mutation after
//! Disable/re-Enable. The legacy anonymous `managed_selected_routes_v1` wire
//! is gone; a controller that does not advertise the v2 capabilities keeps
//! managed mode inactive.
//!
//! The API framing version stays 3 (08D1 §31.5).
//!
//! Trust boundary (08D §2.2): a request carries only the zone, the canonical
//! prefix and the source kind. Gateway, interface, ifindex, table, metric,
//! protocol and parking state are derived by the controller from its own
//! authoritative role state.
//!
//! There is deliberately no fallback to the local writer: if the controller
//! is unreachable the intents fail and the DNS layer applies its failure
//! policy. A socket loss marks every entry's authority unknown through a
//! local `AuthorityLost` invalidation (never a bulk RPC), so a stale Verified
//! entry is never trusted for a new intent.

use crate::config::ZoneConfig;
use crate::routing::backend::{
    ControllerDenied, EnsureOutcome, EnsureResult, ReconcileMode, RouteBackend, RouteConflict,
    RouteInvalidation,
};
use crate::routing::model::{
    AddressFamily, ObservedRoute, RouteIntent, RouteOwnership, RouteSource, RouteTarget,
};
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Mutex};

/// API framing version spoken by this backend. It stays 3 for the v2-only
/// managed protocol (08D1 §31.5).
pub(crate) const API_VERSION: i32 = 3;

/// Managed capability: every intent carries ActivationID/ModeGeneration.
/// This is the only managed route capability this build speaks; the legacy
/// `managed_selected_routes_v1` wire is gone.
pub(crate) const MANAGED_CAPABILITY_V2: &str = "managed_selected_routes_v2";

/// Privileged route-control authentication capability (08D1 §31.6).
pub(crate) const PRIVILEGED_AUTH_CAPABILITY: &str = "privileged_control_auth_v1";

/// One framed transaction must not hang the DNS request path.
const CALL_TIMEOUT: Duration = Duration::from_secs(5);

/// Frame size cap, mirroring the controller's own limit.
const MAX_FRAME: usize = 1024 * 1024;

/// Subscription reconnect backoff bounds (no busy retry loop).
const RECONNECT_MIN: Duration = Duration::from_secs(1);
const RECONNECT_MAX: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------------------
// Wire types (mirror Kikimora internal/control API v3, 08D §2.1)
// ---------------------------------------------------------------------------

/// The only fields Leshy may specify about a route.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct LeshyRouteIntentWire {
    pub zone: String,
    /// Canonical `network/len` (host /32 or /128 for DNS source).
    pub prefix: String,
    /// "dns" or "static".
    pub source: String,
    /// Exact ActivationID for the current managed activation (schema 2).
    /// Always present on the v2 wire; the fields stay optional only to mirror
    /// the controller's own wire types.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activation_id: Option<String>,
    /// Exact committed ModeGeneration for the current activation. Always
    /// present on the v2 wire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode_generation: Option<u64>,
}

/// The controller's exact verdict for one intent.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct LeshyRouteResultWire {
    pub role: String,
    pub zone: String,
    pub prefix: String,
    /// 4 or 6.
    pub family: u8,
    /// Authoritative selected-route generation.
    pub generation: u64,
    /// ActivationID for this route (L13).
    #[serde(default)]
    pub activation_id: Option<String>,
    /// Mode generation for this route (L13).
    #[serde(default)]
    pub mode_generation: Option<u64>,
    /// applied | already-applied | denied | conflict
    pub state: String,
    /// Denial marker: "family N is not ready for this role" lets the DNS
    /// layer suppress that family with NODATA instead of SERVFAIL.
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ControlRequest {
    version: i32,
    id: String,
    method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    leshy_route: Option<LeshyRouteIntentWire>,
    /// Service-to-service bearer credential for privileged methods
    /// (08D1 §31.6). Absent on the wire when the install carries no
    /// credential file.
    #[serde(skip_serializing_if = "Option::is_none")]
    privileged_auth: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ControlResponse {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    error: String,
    #[serde(default)]
    capabilities: Vec<String>,
    #[serde(default)]
    leshy_route: Option<LeshyRouteResultWire>,
    #[serde(default)]
    snapshot: Option<CoreSnapshot>,
}

/// The slice of the controller snapshot the subscription pump consumes.
/// Family readiness is tracked separately because it can change while the
/// selected-route publication generation and interface stay the same.
/// Unknown fields are ignored, absent fields default.
#[derive(Debug, Clone, Deserialize)]
struct CoreSnapshot {
    #[serde(default)]
    roles: Vec<CoreRole>,
}

#[derive(Debug, Clone, Deserialize)]
struct CoreRole {
    id: String,
    #[serde(default)]
    publication: Option<CorePublication>,
    #[serde(default)]
    validation: Option<CoreValidation>,
}

#[derive(Debug, Clone, Deserialize)]
struct CorePublication {
    #[serde(default)]
    zone: Option<String>,
    #[serde(default)]
    generation: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
struct CoreValidation {
    #[serde(default)]
    families: Option<CoreFamilies>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
struct CoreFamilies {
    #[serde(default)]
    ipv4: Option<CoreFamily>,
    #[serde(default)]
    ipv6: Option<CoreFamily>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
struct CoreFamily {
    #[serde(default)]
    ready: Option<bool>,
}

#[derive(Debug, Clone, Default)]
struct ObservedRoleGeneration {
    publication: Option<u64>,
    families: Option<CoreFamilies>,
}

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

/// One request/response transaction with the controller, plus the
/// capabilities it advertised.
///
/// async_trait's generated #[must_use] on boxed futures trips this lint on
/// newer clippy versions; the futures are always awaited internally.
#[allow(clippy::double_must_use)]
#[async_trait]
pub(crate) trait ControlTransport: Send + Sync {
    async fn call(
        &self,
        method: &str,
        intent: Option<&LeshyRouteIntentWire>,
    ) -> Result<(Vec<String>, Option<LeshyRouteResultWire>)>;
}

/// Real transport over the Kikimora control socket. Every call dials a fresh
/// connection, exactly like the controller's own `Call` helper; the socket is
/// length-prefixed JSON frames.
pub(crate) struct SocketTransport {
    path: String,
    next_id: AtomicU64,
    credential: Option<String>,
}

impl SocketTransport {
    pub(crate) fn new(path: &str, credential: Option<String>) -> Self {
        Self {
            path: path.to_string(),
            next_id: AtomicU64::new(1),
            credential,
        }
    }

    fn next_id(&self) -> String {
        format!("leshy-{}", self.next_id.fetch_add(1, Ordering::Relaxed))
    }
}

#[async_trait]
impl ControlTransport for SocketTransport {
    async fn call(
        &self,
        method: &str,
        intent: Option<&LeshyRouteIntentWire>,
    ) -> Result<(Vec<String>, Option<LeshyRouteResultWire>)> {
        let request = ControlRequest {
            version: API_VERSION,
            id: self.next_id(),
            method: method.to_string(),
            leshy_route: intent.cloned(),
            privileged_auth: self.credential.clone(),
        };

        let io = async {
            let mut conn = connect(&self.path).await?;
            write_frame(&mut conn, &request).await?;
            let response: ControlResponse = read_frame(&mut conn).await?;
            anyhow::Ok(response)
        };

        let response = tokio::time::timeout(CALL_TIMEOUT, io)
            .await
            .map_err(|_| anyhow::anyhow!("kikimora call {method} timed out"))??;

        if !response.ok {
            bail!("kikimora {method} failed: {}", response.error);
        }
        Ok((response.capabilities, response.leshy_route))
    }
}

#[cfg(unix)]
type ControlStream = tokio::net::UnixStream;

#[cfg(windows)]
type ControlStream = uds_compat::UnixStream;

#[cfg(not(any(unix, windows)))]
// No transport exists on unsupported platforms; the type only keeps the
// `connect` signature type-correct while the function bails closed.
type ControlStream = tokio::io::DuplexStream;

#[cfg(unix)]
async fn connect(path: &str) -> Result<ControlStream> {
    Ok(tokio::net::UnixStream::connect(path).await?)
}

#[cfg(windows)]
async fn connect(path: &str) -> Result<ControlStream> {
    Ok(uds_compat::UnixStream::connect(path).await?)
}

#[cfg(not(any(unix, windows)))]
async fn connect(_path: &str) -> Result<ControlStream> {
    // Managed mode is Linux/macOS/Windows only until Kikimora ships a fallback.
    bail!("the Kikimora managed backend requires a Unix or AF_UNIX control socket")
}

// ---------------------------------------------------------------------------
// Framing (4-byte big-endian length prefix + JSON, mirroring the controller)
// ---------------------------------------------------------------------------

async fn write_frame<W, T>(writer: &mut W, value: &T) -> Result<()>
where
    W: AsyncWriteExt + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(value).context("encode control frame")?;
    if payload.is_empty() || payload.len() > MAX_FRAME {
        bail!("control frame size {} out of range", payload.len());
    }
    let header = (payload.len() as u32).to_be_bytes();
    writer.write_all(&header).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_frame<R, T>(reader: &mut R) -> Result<T>
where
    R: AsyncReadExt + Unpin,
    T: DeserializeOwned,
{
    let mut header = [0u8; 4];
    reader.read_exact(&mut header).await?;
    let size = u32::from_be_bytes(header) as usize;
    if size == 0 || size > MAX_FRAME {
        bail!("invalid control frame size {size}");
    }
    let mut payload = vec![0u8; size];
    reader.read_exact(&mut payload).await?;
    serde_json::from_slice(&payload).context("decode control frame")
}

// ---------------------------------------------------------------------------
// Activation identity (schema 2, 08D1 §31.4)
// ---------------------------------------------------------------------------

/// The schema-2 activation fence: the exact ActivationID and committed
/// ModeGeneration generated by the controller for this managed activation.
/// Every intent names it and every verdict is checked against it; there is
/// no anonymous (legacy v1) managed protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ManagedIdentity {
    activation_id: String,
    mode_generation: u64,
}

impl ManagedIdentity {
    /// Validate and pair the generated config fields. The complete schema-2
    /// fence is required: a managed kikimora backend without it (or with only
    /// half of it) is a configuration failure — the legacy v1 wire is gone.
    /// The config layer already rejects such configs; this repeats the check
    /// so the backend can never be constructed without a well-formed identity.
    pub(crate) fn from_config(
        activation_id: Option<&str>,
        mode_generation: Option<u64>,
    ) -> Result<Self> {
        match (activation_id, mode_generation) {
            (Some(id), Some(generation)) => {
                if id.len() != 32
                    || !id
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    bail!("kikimora activation id must be 32 lowercase hex characters");
                }
                if generation == 0 {
                    bail!("kikimora mode generation must be positive");
                }
                Ok(Self {
                    activation_id: id.to_string(),
                    mode_generation: generation,
                })
            }
            (None, None) => bail!(
                "the managed kikimora backend requires the schema-2 activation identity: \
                 set kikimora_activation_id and kikimora_mode_generation together \
                 (the legacy managed_selected_routes_v1 wire is no longer supported)"
            ),
            _ => bail!("kikimora activation id and mode generation must be set together"),
        }
    }
}

/// Capabilities the controller must advertise before this backend may use
/// any route method. The managed wire is v2-only, so the handshake must
/// always carry the fence capability plus privileged request auth; there is
/// no identity-independent (v1) capability set anymore.
fn required_capabilities() -> &'static [&'static str] {
    &[MANAGED_CAPABILITY_V2, PRIVILEGED_AUTH_CAPABILITY]
}

// ---------------------------------------------------------------------------
// Backend
// ---------------------------------------------------------------------------

pub(crate) struct KikimoraRouteBackend {
    transport: Box<dyn ControlTransport>,
    invalidation_rx: Mutex<Option<mpsc::UnboundedReceiver<RouteInvalidation>>>,
    /// Keeps the subscription pump alive for real transports.
    _pump: Option<tokio::task::JoinHandle<()>>,
    /// Schema-2 activation fence: names every intent and verifies every
    /// verdict against it.
    identity: ManagedIdentity,
    /// Test-visible proof that AuthorityOnDemand never asks for a local
    /// kernel snapshot (§18.3/§18.8).
    snapshot_calls: AtomicU64,
}

/// Loads the privileged bearer credential (08D1 §31.6): the file holds
/// exactly 64 lowercase hex characters plus one trailing newline. A
/// configured but unreadable/malformed file fails managed startup closed —
/// there is no local-writer fallback.
pub(crate) fn load_auth_credential(path: Option<&str>) -> Result<Option<String>> {
    let Some(path) = path else {
        return Ok(None);
    };
    let raw = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("read kikimora auth file {path}: {e}"))?;
    let text = raw
        .strip_suffix(char::from(0x0a))
        .ok_or_else(|| anyhow::anyhow!("kikimora auth file {path} must end with one newline"))?;
    if text.len() != 64
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        bail!("kikimora auth file {path} must hold 64 lowercase hex characters");
    }
    Ok(Some(text.to_string()))
}

impl KikimoraRouteBackend {
    /// Production constructor: real socket transport plus the subscription
    /// pump that invalidates registry entries on controller generation
    /// changes and marks authority unknown on socket loss. A configured
    /// auth file is loaded before any route call; failure is fatal.
    ///
    /// The schema-2 activation identity (ActivationID/ModeGeneration pair) is
    /// required: a managed backend without the complete fence fails
    /// construction — the legacy `managed_selected_routes_v1` wire is gone.
    pub(crate) fn new(
        socket_path: &str,
        auth_file: Option<&str>,
        activation_id: Option<&str>,
        mode_generation: Option<u64>,
    ) -> Result<Self> {
        let identity = ManagedIdentity::from_config(activation_id, mode_generation)?;
        let required = required_capabilities().to_vec();
        let credential = load_auth_credential(auth_file)?;
        let (tx, rx) = mpsc::unbounded_channel();
        let pump_socket = socket_path.to_string();
        let pump = tokio::spawn(async move {
            subscription_pump(pump_socket, tx, required).await;
        });
        Ok(Self::with_parts(
            Box::new(SocketTransport::new(socket_path, credential)),
            Mutex::new(Some(rx)),
            Some(pump),
            identity,
        ))
    }

    /// Test constructor around a scripted transport with the required
    /// schema-2 activation identity. The invalidation stream has no live
    /// sender, so the monitor sees a closed channel immediately.
    #[cfg(test)]
    pub(crate) fn with_test_transport_identity(
        transport: Box<dyn ControlTransport>,
        identity: ManagedIdentity,
    ) -> Self {
        let (_tx, rx) = mpsc::unbounded_channel();
        Self::with_parts(transport, Mutex::new(Some(rx)), None, identity)
    }

    fn with_parts(
        transport: Box<dyn ControlTransport>,
        invalidation_rx: Mutex<Option<mpsc::UnboundedReceiver<RouteInvalidation>>>,
        pump: Option<tokio::task::JoinHandle<()>>,
        identity: ManagedIdentity,
    ) -> Self {
        Self {
            transport,
            invalidation_rx,
            _pump: pump,
            identity,
            snapshot_calls: AtomicU64::new(0),
        }
    }

    /// Test-only snapshot invocation counter (must stay zero in managed mode).
    #[cfg(test)]
    pub(crate) fn snapshot_calls(&self) -> u64 {
        self.snapshot_calls.load(Ordering::SeqCst)
    }

    fn wire_intent(&self, intent: &RouteIntent) -> LeshyRouteIntentWire {
        LeshyRouteIntentWire {
            zone: intent.zone.clone(),
            prefix: format!(
                "{}/{}",
                intent.key.prefix.network, intent.key.prefix.prefix_len
            ),
            source: match intent.source {
                RouteSource::Dns => "dns".to_string(),
                RouteSource::Static => "static".to_string(),
            },
            activation_id: Some(self.identity.activation_id.clone()),
            mode_generation: Some(self.identity.mode_generation),
        }
    }

    /// Verify the controller's verdict fence before accepting it (08D1
    /// post-D7 audit D8 §8.2): the response activation/generation must equal
    /// the configured ManagedIdentity. An absent or mismatched fence is a
    /// protocol/authority failure and fails closed — the DNS layer never
    /// trusts a verdict from a foreign (or anonymous v1) activation.
    fn verify_result_fence(&self, result: &LeshyRouteResultWire) -> Result<()> {
        match (&result.activation_id, result.mode_generation) {
            (Some(id), Some(generation))
                if *id == self.identity.activation_id
                    && generation == self.identity.mode_generation =>
            {
                Ok(())
            }
            _ => bail!(
                "kikimora verdict fence mismatch: controller answered activation {:?}/generation {:?}, this Leshy runs activation {}/generation {}",
                result.activation_id,
                result.mode_generation,
                self.identity.activation_id,
                self.identity.mode_generation
            ),
        }
    }

    fn map_result(result: LeshyRouteResultWire) -> Result<EnsureOutcome> {
        match result.state.as_str() {
            "applied" => Ok(EnsureOutcome::Added),
            "already-applied" => Ok(EnsureOutcome::AlreadyMatching),
            "denied" => Err(anyhow::anyhow!(ControllerDenied {
                // The controller's own marker wins: a family-not-ready
                // denial is the family-suppression contract.
                reason: result.reason.clone().unwrap_or_else(|| {
                    format!(
                        "role '{}' generation {} refused {}",
                        result.role, result.generation, result.prefix
                    )
                }),
            })),
            "conflict" => Err(anyhow::anyhow!(RouteConflict {
                prefix: result.prefix.clone(),
                owner: format!("role '{}'", result.role),
            })),
            other => bail!("kikimora returned an unknown route state '{other}'"),
        }
    }
}

#[async_trait]
impl RouteBackend for KikimoraRouteBackend {
    async fn resolve_target(
        &self,
        zone: &ZoneConfig,
        family: AddressFamily,
    ) -> Result<RouteTarget> {
        // Family policy is still enforced locally: a disabled family must
        // not even reach the controller.
        if !zone.family_enabled(family) {
            bail!(
                "zone '{}': {family:?} routing is disabled for this zone",
                zone.name
            );
        }
        // The controller derives the real next hop from its own authoritative
        // role state; Leshy deliberately does not name a gateway, interface,
        // table or metric. The synthetic device target exists only for the
        // registry's equality checks and never reaches a kernel write.
        Ok(RouteTarget::Device {
            name: format!("kikimora:{}", zone.name),
            ifindex: None,
        })
    }

    async fn ensure_route(
        &self,
        intent: &RouteIntent,
        _previous: Option<&RouteOwnership>,
    ) -> Result<EnsureResult> {
        let wire = self.wire_intent(intent);
        let (_, result) = self.transport.call("EnsureLeshyRoute", Some(&wire)).await?;
        let Some(result) = result else {
            bail!("kikimora EnsureLeshyRoute returned no route result");
        };
        self.verify_result_fence(&result)?;
        tracing::debug!(
            zone = result.zone,
            prefix = result.prefix,
            generation = result.generation,
            state = result.state,
            "Kikimora route verdict"
        );
        let outcome = Self::map_result(result)?;
        // §18.2: Leshy does not own the kernel row in managed mode — the
        // controller does. Ownership is always owned=false + observed=None.
        Ok(EnsureResult {
            outcome,
            ownership: RouteOwnership {
                owned: false,
                observed: None,
            },
        })
    }

    async fn remove_route(
        &self,
        intent: &RouteIntent,
        _ownership: Option<&RouteOwnership>,
    ) -> Result<()> {
        // §18.2: explicit registry retirement reaches the controller through
        // ForgetLeshyRoute regardless of the local ownership flag — the flag
        // governs local kernel deletion only.
        let wire = self.wire_intent(intent);
        self.transport.call("ForgetLeshyRoute", Some(&wire)).await?;
        Ok(())
    }

    fn reconcile_mode(&self) -> ReconcileMode {
        ReconcileMode::AuthorityOnDemand
    }

    async fn snapshot(&self) -> Result<Vec<ObservedRoute>> {
        // §18.3: the managed backend has no local kernel snapshot — an empty
        // vector would be misread as "every route missing". Authority is
        // demand-driven; tests assert this counter stays zero.
        self.snapshot_calls.fetch_add(1, Ordering::SeqCst);
        anyhow::bail!(
            "managed Kikimora backend has no local kernel snapshot; authority is demand-driven"
        );
    }

    fn take_invalidation_receiver(&self) -> Option<mpsc::UnboundedReceiver<RouteInvalidation>> {
        self.invalidation_rx.try_lock().ok()?.take()
    }
}

// ---------------------------------------------------------------------------
// Subscription pump
// ---------------------------------------------------------------------------

/// Long-lived subscription loop: on every controller generation change for a
/// zone the matching registry entries are invalidated. Any connection loss,
/// malformed frame or failed reconnect marks global authority unknown. The
/// per-role generation memory survives reconnects so an unchanged controller
/// does not dirty anything merely because the socket came back.
///
/// Reconnects use the bounded 1s -> 30s backoff and never fall back to the
/// local writer. `Full` is a local-kernel signal and is never emitted here.
async fn subscription_pump(
    socket_path: String,
    tx: mpsc::UnboundedSender<RouteInvalidation>,
    required: Vec<&'static str>,
) {
    let mut backoff = RECONNECT_MIN;
    let mut generations: HashMap<String, ObservedRoleGeneration> = HashMap::new();
    loop {
        let started = tokio::time::Instant::now();
        match subscription_session(&socket_path, &tx, &required, &mut generations).await {
            Ok(()) => tracing::debug!("Kikimora subscription ended"),
            Err(e) => tracing::debug!(error = %e, "Kikimora subscription lost"),
        }
        // §18.4: the controller connection no longer vouches for any managed
        // route. Only the next demand revalidates a key; no bulk RPC here.
        let _ = tx.send(RouteInvalidation::AuthorityLost);
        if started.elapsed() >= Duration::from_secs(60) {
            backoff = RECONNECT_MIN;
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(RECONNECT_MAX);
    }
}

/// One subscription session: handshake, capability gate, then snapshot
/// frames. Returns Ok only when the connection ends cleanly.
async fn subscription_session(
    socket_path: &str,
    tx: &mpsc::UnboundedSender<RouteInvalidation>,
    required: &[&'static str],
    generations: &mut HashMap<String, ObservedRoleGeneration>,
) -> Result<()> {
    let mut conn = connect(socket_path).await?;

    // Handshake and capability gate.
    write_frame(
        &mut conn,
        &ControlRequest {
            version: API_VERSION,
            id: "leshy-sub-handshake".to_string(),
            method: "Handshake".to_string(),
            leshy_route: None,
            privileged_auth: None,
        },
    )
    .await?;
    let handshake: ControlResponse = read_frame(&mut conn).await?;
    if !handshake.ok {
        bail!("kikimora handshake failed: {}", handshake.error);
    }
    for required_capability in required {
        if !handshake
            .capabilities
            .iter()
            .any(|c| c == required_capability)
        {
            bail!(
                "kikimora does not advertise {required_capability}; managed mode stays inactive \
                 (never falls back to the local writer)"
            );
        }
    }

    // Subscribe: every material controller state change arrives as a frame.
    write_frame(
        &mut conn,
        &ControlRequest {
            version: API_VERSION,
            id: "leshy-sub".to_string(),
            method: "Subscribe".to_string(),
            leshy_route: None,
            privileged_auth: None,
        },
    )
    .await?;

    loop {
        let response: ControlResponse = read_frame(&mut conn).await?;
        if !response.ok {
            bail!("kikimora subscription failed: {}", response.error);
        }
        let Some(snapshot) = response.snapshot else {
            continue;
        };
        for invalidation in snapshot_invalidations(generations, &snapshot) {
            let _ = tx.send(invalidation);
        }
    }
}

/// Pure core of the pump: given prior per-role publication generations and
/// family readiness, decide the invalidations and advance the map.
///
/// The publication generation covers transport generation, ifindex and
/// freeze/withdraw cycles. Family readiness can change without republishing
/// the interface, so it independently invalidates the zone's cached routes.
/// A role with a zone invalidates just that zone; a change that cannot be
/// attributed to a zone marks global authority unknown. `Full` is reserved
/// for local kernel snapshots and is never emitted by the managed backend.
fn snapshot_invalidations(
    generations: &mut HashMap<String, ObservedRoleGeneration>,
    snapshot: &CoreSnapshot,
) -> Vec<RouteInvalidation> {
    let mut out = Vec::new();
    for role in &snapshot.roles {
        let Some(publication) = &role.publication else {
            continue;
        };
        let previous = generations.get(&role.id).cloned().unwrap_or_default();
        let generation_changed = publication
            .generation
            .is_some_and(|generation| previous.publication != Some(generation));
        let current_families = role
            .validation
            .as_ref()
            .and_then(|validation| validation.families.clone());
        let family_readiness_changed = matches!(
            (&previous.families, &current_families),
            (Some(previous), Some(current)) if previous != current
        );
        let observed = generations.entry(role.id.clone()).or_default();
        if let Some(generation) = publication.generation {
            observed.publication = Some(generation);
        }
        if let Some(families) = current_families {
            observed.families = Some(families);
        }
        if !generation_changed && !family_readiness_changed {
            continue;
        }
        match &publication.zone {
            Some(zone) if !zone.is_empty() => out.push(RouteInvalidation::Zone(zone.clone())),
            _ => out.push(RouteInvalidation::AuthorityLost),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Tests: scripted transport + protocol fixtures
// ---------------------------------------------------------------------------

#[cfg(test)]
pub(crate) mod fake {
    use super::*;
    use std::sync::Mutex;

    /// Scripted controller for tests. Records every request so the trust
    /// boundary (only zone/prefix/source) can be asserted on the wire.
    pub(crate) struct FakeTransport {
        requests: Mutex<Vec<ControlRequest>>,
        response: Mutex<Option<ControlResponse>>,
        /// Per-family overrides: a real controller denies one family while
        /// applying the other.
        by_family: Mutex<std::collections::HashMap<u8, ControlResponse>>,
        /// Credential the fake records into every request, mirroring what a
        /// real SocketTransport loads from the auth file.
        credential: Mutex<Option<String>>,
    }

    impl FakeTransport {
        /// All capabilities a fully deployed v2-only controller advertises.
        /// Tests that need a narrower controller can override the response.
        pub(crate) fn all_capabilities() -> Vec<String> {
            vec![
                MANAGED_CAPABILITY_V2.to_string(),
                PRIVILEGED_AUTH_CAPABILITY.to_string(),
            ]
        }

        pub(crate) fn new() -> Self {
            Self {
                requests: Mutex::new(Vec::new()),
                response: Mutex::new(None),
                by_family: Mutex::new(std::collections::HashMap::new()),
                credential: Mutex::new(None),
            }
        }

        /// Point the fake at a credential so request recording exercises the
        /// privileged_auth field.
        pub(crate) fn set_credential(&self, credential: Option<String>) {
            *self.credential.lock().unwrap() = credential;
        }

        /// Script the verdict for one address family only.
        pub(crate) fn set_result_for_family(&self, family: u8, result: LeshyRouteResultWire) {
            let response = ControlResponse {
                ok: true,
                error: String::new(),
                capabilities: Self::all_capabilities(),
                leshy_route: Some(result),
                snapshot: None,
            };
            self.by_family.lock().unwrap().insert(family, response);
        }

        pub(crate) fn set_result(&self, result: LeshyRouteResultWire) {
            *self.response.lock().unwrap() = Some(ControlResponse {
                ok: true,
                error: String::new(),
                capabilities: Self::all_capabilities(),
                leshy_route: Some(result),
                snapshot: None,
            });
        }

        pub(crate) fn set_error(&self, error: &str) {
            *self.response.lock().unwrap() = Some(ControlResponse {
                ok: false,
                error: error.to_string(),
                capabilities: vec![],
                leshy_route: None,
                snapshot: None,
            });
        }

        pub(crate) fn requests(&self) -> Vec<ControlRequest> {
            self.requests.lock().unwrap().clone()
        }

        /// Snapshot of the recorded requests for wire-shape assertions.
        pub(crate) fn recorded_requests(&self) -> Vec<ControlRequest> {
            self.requests.lock().unwrap().clone()
        }

        pub(crate) fn call_count(&self) -> usize {
            self.requests.lock().unwrap().len()
        }
    }

    impl Default for FakeTransport {
        fn default() -> Self {
            Self::new()
        }
    }

    #[async_trait]
    impl ControlTransport for FakeTransport {
        async fn call(
            &self,
            method: &str,
            intent: Option<&LeshyRouteIntentWire>,
        ) -> Result<(Vec<String>, Option<LeshyRouteResultWire>)> {
            self.requests.lock().unwrap().push(ControlRequest {
                version: API_VERSION,
                id: "test".to_string(),
                method: method.to_string(),
                leshy_route: intent.cloned(),
                privileged_auth: self.credential.lock().unwrap().clone(),
            });
            // Family-scoped scripts win: a real controller answers per family.
            if let Some(intent) = intent {
                let family = if intent.prefix.contains(':') { 6 } else { 4 };
                if let Some(response) = self.by_family.lock().unwrap().get(&family) {
                    if response.ok {
                        return Ok((response.capabilities.clone(), response.leshy_route.clone()));
                    }
                    return Err(anyhow::anyhow!(
                        "kikimora {method} failed: {}",
                        response.error
                    ));
                }
            }
            match self.response.lock().unwrap().clone() {
                Some(response) if response.ok => Ok((response.capabilities, response.leshy_route)),
                Some(response) => bail!("kikimora {method} failed: {}", response.error),
                None => bail!("kikimora transport offline"),
            }
        }
    }

    /// Shared-handle adapter so a test keeps its assertions while the backend
    /// owns the trait object.
    #[async_trait]
    impl ControlTransport for std::sync::Arc<FakeTransport> {
        async fn call(
            &self,
            method: &str,
            intent: Option<&LeshyRouteIntentWire>,
        ) -> Result<(Vec<String>, Option<LeshyRouteResultWire>)> {
            self.as_ref().call(method, intent).await
        }
    }

    /// The canonical schema-2 test identity. Every fixture verdict echoes
    /// this exact fence, so a backend built with it accepts the fixtures.
    pub(crate) fn test_identity() -> ManagedIdentity {
        ManagedIdentity::from_config(Some("0123456789abcdef0123456789abcdef"), Some(7)).unwrap()
    }

    /// Protocol fixture: the exact verdict shape API v4 returns. The verdict
    /// carries the canonical test fence — under the v2-only protocol every
    /// verdict is fenced.
    pub(crate) fn applied_result(prefix: &str, family: u8) -> LeshyRouteResultWire {
        let identity = test_identity();
        LeshyRouteResultWire {
            role: "primary".to_string(),
            zone: "corp".to_string(),
            prefix: prefix.to_string(),
            family,
            generation: 7,
            activation_id: Some(identity.activation_id),
            mode_generation: Some(identity.mode_generation),
            state: "applied".to_string(),
            reason: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::{applied_result, test_identity, FakeTransport};
    use super::*;
    use crate::config::{DnsProtocol, RouteType, ZoneMode};
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    fn via_zone() -> ZoneConfig {
        ZoneConfig {
            name: "corp".to_string(),
            mode: ZoneMode::Inclusive,
            dns_servers: vec![],
            route_type: RouteType::Via,
            route_target: "192.168.1.1".to_string(),
            route_target_ipv6: None,
            domains: vec!["corp.example.com".to_string()],
            patterns: vec![],
            static_routes: vec![],
            dns_protocol: DnsProtocol::Udp,
            cache_min_ttl: None,
            cache_max_ttl: None,
            cache_negative_ttl: None,
            ipv6: false,
        }
    }

    fn host_intent(ip: IpAddr, zone: &str) -> RouteIntent {
        RouteIntent {
            key: crate::routing::RouteKey {
                prefix: crate::routing::RoutePrefix::host(ip),
                table: 254,
            },
            zone: zone.to_string(),
            target: RouteTarget::Device {
                name: format!("kikimora:{zone}"),
                ifindex: None,
            },
            source: RouteSource::Dns,
        }
    }

    #[tokio::test]
    async fn applied_state_maps_to_added() {
        let transport = Arc::new(FakeTransport::new());
        transport.set_result(applied_result("10.0.0.1/32", 4));
        let backend = KikimoraRouteBackend::with_test_transport_identity(
            Box::new(Arc::clone(&transport)),
            test_identity(),
        );

        let intent = host_intent(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), "corp");
        let result = backend.ensure_route(&intent, None).await.unwrap();
        assert_eq!(result.outcome, EnsureOutcome::Added);
        // §18.2: managed ownership is always controller-held.
        assert!(!result.ownership.owned);
        assert!(result.ownership.observed.is_none());
    }

    #[tokio::test]
    async fn already_applied_state_maps_to_already_matching() {
        let transport = Arc::new(FakeTransport::new());
        let mut result = applied_result("10.0.0.1/32", 4);
        result.state = "already-applied".to_string();
        transport.set_result(result);
        let backend = KikimoraRouteBackend::with_test_transport_identity(
            Box::new(Arc::clone(&transport)),
            test_identity(),
        );

        let intent = host_intent(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), "corp");
        let result = backend.ensure_route(&intent, None).await.unwrap();
        assert_eq!(result.outcome, EnsureOutcome::AlreadyMatching);
        assert!(!result.ownership.owned);
    }

    #[tokio::test]
    async fn denied_state_classifies_as_authority_denied() {
        let transport = Arc::new(FakeTransport::new());
        let mut result = applied_result("10.0.0.1/32", 4);
        result.state = "denied".to_string();
        transport.set_result(result);
        let backend = KikimoraRouteBackend::with_test_transport_identity(
            Box::new(Arc::clone(&transport)),
            test_identity(),
        );

        let intent = host_intent(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), "corp");
        let err = backend.ensure_route(&intent, None).await.unwrap_err();
        assert!(err.downcast_ref::<ControllerDenied>().is_some());
    }

    #[tokio::test]
    async fn conflict_state_classifies_as_route_conflict() {
        let transport = Arc::new(FakeTransport::new());
        let mut result = applied_result("10.0.0.1/32", 4);
        result.state = "conflict".to_string();
        transport.set_result(result);
        let backend = KikimoraRouteBackend::with_test_transport_identity(
            Box::new(Arc::clone(&transport)),
            test_identity(),
        );

        let intent = host_intent(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), "corp");
        let err = backend.ensure_route(&intent, None).await.unwrap_err();
        assert!(err.downcast_ref::<RouteConflict>().is_some());
    }

    #[tokio::test]
    async fn transport_error_is_an_ordinary_apply_error() {
        let transport = Arc::new(FakeTransport::new());
        transport.set_error("socket unavailable");
        let backend = KikimoraRouteBackend::with_test_transport_identity(
            Box::new(Arc::clone(&transport)),
            test_identity(),
        );

        let intent = host_intent(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), "corp");
        let err = backend.ensure_route(&intent, None).await.unwrap_err();
        // Not a safety denial: the configured route_failure_mode may apply.
        assert!(err.downcast_ref::<ControllerDenied>().is_none());
        assert!(err.downcast_ref::<RouteConflict>().is_none());
    }

    #[tokio::test]
    async fn verdict_with_matching_fence_is_accepted() {
        let transport = Arc::new(FakeTransport::new());
        let mut result = applied_result("10.0.0.1/32", 4);
        result.activation_id = Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string());
        result.mode_generation = Some(7);
        transport.set_result(result);
        let backend = KikimoraRouteBackend::with_test_transport_identity(
            Box::new(Arc::clone(&transport)),
            ManagedIdentity {
                activation_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                mode_generation: 7,
            },
        );

        let intent = host_intent(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), "corp");
        let outcome = backend.ensure_route(&intent, None).await.unwrap();
        assert_eq!(outcome.outcome, EnsureOutcome::Added);
    }

    #[tokio::test]
    async fn verdict_with_a_foreign_activation_fails_closed() {
        let transport = Arc::new(FakeTransport::new());
        let mut result = applied_result("10.0.0.1/32", 4);
        result.activation_id = Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string());
        result.mode_generation = Some(7);
        transport.set_result(result);
        let backend = KikimoraRouteBackend::with_test_transport_identity(
            Box::new(Arc::clone(&transport)),
            ManagedIdentity {
                activation_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                mode_generation: 7,
            },
        );

        let intent = host_intent(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), "corp");
        let err = backend.ensure_route(&intent, None).await.unwrap_err();
        // A mismatched fence is a protocol/authority failure, not a safety
        // denial: it must never classify as ControllerDenied/RouteConflict.
        assert!(err.to_string().contains("fence mismatch"), "err: {err}");
        assert!(err.downcast_ref::<ControllerDenied>().is_none());
        assert!(err.downcast_ref::<RouteConflict>().is_none());
    }

    #[tokio::test]
    async fn verdict_with_a_stale_generation_fails_closed() {
        let transport = Arc::new(FakeTransport::new());
        let mut result = applied_result("10.0.0.1/32", 4);
        result.activation_id = Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string());
        result.mode_generation = Some(6);
        transport.set_result(result);
        let backend = KikimoraRouteBackend::with_test_transport_identity(
            Box::new(Arc::clone(&transport)),
            ManagedIdentity {
                activation_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                mode_generation: 7,
            },
        );

        let intent = host_intent(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), "corp");
        let err = backend.ensure_route(&intent, None).await.unwrap_err();
        assert!(err.to_string().contains("fence mismatch"), "err: {err}");
    }

    #[tokio::test]
    async fn unfenced_verdict_is_a_fence_mismatch_error() {
        // The v1 compatibility arm is gone: a controller verdict without the
        // activation fence is a protocol/authority failure, never an
        // accepted verdict.
        let transport = Arc::new(FakeTransport::new());
        let mut verdict = applied_result("10.0.0.1/32", 4);
        verdict.activation_id = None;
        verdict.mode_generation = None;
        transport.set_result(verdict);
        let backend = KikimoraRouteBackend::with_test_transport_identity(
            Box::new(Arc::clone(&transport)),
            test_identity(),
        );

        let intent = host_intent(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), "corp");
        let err = backend.ensure_route(&intent, None).await.unwrap_err();
        assert!(err.to_string().contains("fence mismatch"), "err: {err}");
    }

    #[tokio::test]
    async fn requests_carry_only_zone_prefix_source_and_the_activation_fence() {
        let transport = Arc::new(FakeTransport::new());
        transport.set_result(applied_result("10.0.0.1/32", 4));
        let backend = KikimoraRouteBackend::with_test_transport_identity(
            Box::new(Arc::clone(&transport)),
            test_identity(),
        );

        let intent = host_intent(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), "corp");
        backend.ensure_route(&intent, None).await.unwrap();

        let requests = transport.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method, "EnsureLeshyRoute");
        assert_eq!(requests[0].version, API_VERSION);
        let wire = requests[0].leshy_route.as_ref().unwrap();
        let encoded = serde_json::to_value(wire).unwrap();
        let mut keys: Vec<&str> = encoded
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        // The v2 wire carries exactly the policy data (zone/prefix/source)
        // plus the schema-2 activation fence. Nothing else.
        assert_eq!(
            keys,
            vec![
                "activation_id",
                "mode_generation",
                "prefix",
                "source",
                "zone"
            ]
        );
        assert_eq!(encoded["source"], "dns");
        assert_eq!(encoded["activation_id"], "0123456789abcdef0123456789abcdef");
        assert_eq!(encoded["mode_generation"], 7);
        // No gateway, interface, ifindex, table, metric, protocol anywhere.
        let raw = serde_json::to_string(wire).unwrap();
        for forbidden in [
            "gateway",
            "interface",
            "ifindex",
            "table",
            "metric",
            "protocol",
        ] {
            assert!(!raw.contains(forbidden), "{forbidden} must not be sent");
        }
    }

    #[tokio::test]
    async fn schema2_requests_carry_the_exact_activation_fence() {
        let transport = Arc::new(FakeTransport::new());
        // The scripted verdict echoes the exact activation fence (D8 §8.2):
        // an unfenced verdict fails closed under an identity.
        let mut verdict = applied_result("10.0.0.1/32", 4);
        verdict.activation_id = Some("0123456789abcdef0123456789abcdef".to_string());
        verdict.mode_generation = Some(7);
        transport.set_result(verdict);
        let backend = KikimoraRouteBackend::with_test_transport_identity(
            Box::new(Arc::clone(&transport)),
            test_identity(),
        );

        let intent = host_intent(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), "corp");
        backend.ensure_route(&intent, None).await.unwrap();

        let requests = transport.requests();
        let wire = requests[0].leshy_route.as_ref().unwrap();
        assert_eq!(
            wire.activation_id.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert_eq!(wire.mode_generation, Some(7));

        let encoded = serde_json::to_value(wire).unwrap();
        assert_eq!(encoded["activation_id"], "0123456789abcdef0123456789abcdef");
        assert_eq!(encoded["mode_generation"], 7);
    }

    #[test]
    fn activation_identity_requires_the_complete_schema2_pair() {
        // (None, None) was the legacy v1 shape: it is now a configuration
        // failure, not an accepted anonymous identity.
        let missing = ManagedIdentity::from_config(None, None).unwrap_err();
        assert!(
            missing.to_string().contains("schema-2 activation identity"),
            "missing identity must fail: {missing}"
        );
        assert!(
            ManagedIdentity::from_config(Some("0123456789abcdef0123456789abcdef"), Some(1)).is_ok()
        );

        for (id, generation) in [
            (Some("0123456789abcdef0123456789abcdef"), None),
            (None, Some(1)),
            (Some("too-short"), Some(1)),
            (Some("0123456789ABCDEF0123456789ABCDEF"), Some(1)),
            (Some("0123456789abcdef0123456789abcdef"), Some(0)),
        ] {
            assert!(
                ManagedIdentity::from_config(id, generation).is_err(),
                "invalid identity must fail closed: {id:?}/{generation:?}"
            );
        }
    }

    #[tokio::test]
    async fn managed_backend_construction_requires_the_activation_identity() {
        // The constructor fails before any socket connect or pump spawn: a
        // managed backend without the complete schema-2 fence is a
        // configuration failure.
        let err = match KikimoraRouteBackend::new("/run/kikimora/core.sock", None, None, None) {
            Ok(_) => panic!("a managed backend without the activation identity must not build"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("schema-2 activation identity"),
            "missing identity must fail backend construction: {err}"
        );
    }

    #[test]
    fn required_capabilities_are_always_v2_with_privileged_auth() {
        // The managed wire is v2-only: there is no identity-independent (v1)
        // capability set.
        assert_eq!(
            required_capabilities(),
            &[MANAGED_CAPABILITY_V2, PRIVILEGED_AUTH_CAPABILITY]
        );
    }

    #[tokio::test]
    async fn static_source_is_labelled_on_the_wire() {
        let transport = Arc::new(FakeTransport::new());
        transport.set_result(applied_result("10.0.0.0/8", 4));
        let backend = KikimoraRouteBackend::with_test_transport_identity(
            Box::new(Arc::clone(&transport)),
            test_identity(),
        );

        let mut intent = host_intent(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), "corp");
        intent.key.prefix =
            crate::routing::RoutePrefix::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8).unwrap();
        intent.source = RouteSource::Static;
        backend.ensure_route(&intent, None).await.unwrap();

        let requests = transport.requests();
        let encoded = serde_json::to_value(requests[0].leshy_route.as_ref().unwrap()).unwrap();
        assert_eq!(encoded["source"], "static");
        assert_eq!(encoded["prefix"], "10.0.0.0/8");
    }

    #[tokio::test]
    async fn disabled_family_never_reaches_the_controller() {
        let transport = Arc::new(FakeTransport::new());
        let backend = KikimoraRouteBackend::with_test_transport_identity(
            Box::new(Arc::clone(&transport)),
            test_identity(),
        );

        // The zone is IPv4-only; an IPv6 intent is refused locally.
        let err = backend
            .resolve_target(&via_zone(), AddressFamily::V6)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("disabled"));
        assert_eq!(transport.call_count(), 0);
    }

    #[tokio::test]
    async fn forget_forwards_to_the_controller() {
        let transport = Arc::new(FakeTransport::new());
        transport.set_result(applied_result("10.0.0.1/32", 4));
        let backend = KikimoraRouteBackend::with_test_transport_identity(
            Box::new(Arc::clone(&transport)),
            test_identity(),
        );

        let intent = host_intent(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), "corp");
        backend.remove_route(&intent, None).await.unwrap();
        let requests = transport.requests();
        assert_eq!(requests[0].method, "ForgetLeshyRoute");
    }

    #[tokio::test]
    async fn registry_classifies_controller_denial_as_authority_denied() {
        let transport = Arc::new(FakeTransport::new());
        let mut result = applied_result("10.0.0.1/32", 4);
        result.state = "denied".to_string();
        transport.set_result(result);
        let backend = KikimoraRouteBackend::with_test_transport_identity(
            Box::new(Arc::clone(&transport)),
            test_identity(),
        );

        let mgr = crate::routing::RouteManager::with_backend(
            Arc::new(backend),
            None,
            crate::routing::DEFAULT_MAX_DYNAMIC_ROUTES,
        );
        let zone = via_zone();
        let err = mgr
            .add_route(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), &zone)
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "route authority denied by the controller: role 'primary' generation 7 refused 10.0.0.1/32"
        );
    }

    #[test]
    fn wire_types_round_trip_like_the_go_api() {
        let result = LeshyRouteResultWire {
            role: "primary".to_string(),
            zone: "corp".to_string(),
            prefix: "2001:db8::1/128".to_string(),
            family: 6,
            generation: 7,
            activation_id: None,
            mode_generation: None,
            state: "applied".to_string(),
            reason: None,
        };
        let json = serde_json::to_string(&result).unwrap();
        assert!(json.contains("\"role\":\"primary\""));
        assert!(json.contains("\"family\":6"));
        assert!(json.contains("\"generation\":7"));
        assert!(json.contains("\"state\":\"applied\""));
        let decoded: LeshyRouteResultWire = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, result);
    }

    #[test]
    fn snapshot_frames_decode_leniently() {
        // Generation changes drive zone invalidation; unknown fields are
        // ignored and absent publication entries are skipped.
        let frame = r#"{"roles":[
            {"id":"primary","state":"active","publication":{"published":true,"zone":"corp","generation":9}},
            {"id":"secondary","state":"idle"}
        ]}"#;
        let snapshot: CoreSnapshot = serde_json::from_str(frame).unwrap();
        assert_eq!(snapshot.roles.len(), 2);
        let publication = snapshot.roles[0].publication.as_ref().unwrap();
        assert_eq!(publication.zone.as_deref(), Some("corp"));
        assert_eq!(publication.generation, Some(9));
        assert!(snapshot.roles[1].publication.is_none());
    }

    #[tokio::test]
    async fn frame_round_trip_matches_the_go_framing() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let value = applied_result("10.0.0.1/32", 4);
        let expected = value.clone();

        let writer = tokio::spawn(async move {
            write_frame(&mut client, &value).await.unwrap();
        });

        // The controller side reads with the same framing rules.
        let mut header = [0u8; 4];
        server.read_exact(&mut header).await.unwrap();
        let size = u32::from_be_bytes(header) as usize;
        let mut payload = vec![0u8; size];
        server.read_exact(&mut payload).await.unwrap();
        let decoded: LeshyRouteResultWire = serde_json::from_slice(&payload).unwrap();

        writer.await.unwrap();
        assert_eq!(decoded, expected);
    }

    /// The synthetic controller target must never collide with a real
    /// interface name used by a dev zone.
    #[test]
    fn synthetic_target_names_the_controller() {
        let target = RouteTarget::Device {
            name: "kikimora:corp".to_string(),
            ifindex: None,
        };
        let rendered = format!("{target:?}");
        assert!(rendered.contains("kikimora"));
    }

    #[test]
    fn generation_change_invalidates_the_zone() {
        let mut generations = HashMap::new();
        generations.insert(
            "primary".to_string(),
            ObservedRoleGeneration {
                publication: Some(9),
                families: None,
            },
        );
        let snapshot: CoreSnapshot = serde_json::from_str(
            r#"{"roles":[{"id":"primary","publication":{"zone":"primary","generation":10}}]}"#,
        )
        .unwrap();
        let out = snapshot_invalidations(&mut generations, &snapshot);
        assert_eq!(out, vec![RouteInvalidation::Zone("primary".to_string())]);
        // The map advanced: the same generation again is a no-op.
        let out = snapshot_invalidations(&mut generations, &snapshot);
        assert!(out.is_empty());
    }

    #[test]
    fn generation_change_without_a_zone_loses_authority() {
        let mut generations = HashMap::new();
        let snapshot: CoreSnapshot = serde_json::from_str(
            r#"{"roles":[{"id":"secondary","publication":{"published":true,"generation":3}}]}"#,
        )
        .unwrap();
        let out = snapshot_invalidations(&mut generations, &snapshot);
        assert_eq!(out, vec![RouteInvalidation::AuthorityLost]);
    }

    #[test]
    fn unchanged_generations_after_reconnect_do_not_dirty() {
        // The generation map survives reconnects: the same controller state
        // seen again must not invalidate anything merely because the socket
        // was re-established.
        let mut generations = HashMap::new();
        let snapshot: CoreSnapshot = serde_json::from_str(
            r#"{"roles":[{"id":"primary","publication":{"zone":"primary","generation":5}}]}"#,
        )
        .unwrap();
        assert_eq!(
            snapshot_invalidations(&mut generations, &snapshot),
            vec![RouteInvalidation::Zone("primary".to_string())]
        );
        assert!(snapshot_invalidations(&mut generations, &snapshot).is_empty());
        assert!(snapshot_invalidations(&mut generations, &snapshot).is_empty());
    }

    #[test]
    fn first_snapshot_invalidates_once_then_settles() {
        // A fresh pump has no generation memory: the first snapshot marks the
        // role stale once (a restarted Leshy must not trust stale Verified
        // entries), and every following identical snapshot is a no-op.
        let mut generations = HashMap::new();
        let snapshot: CoreSnapshot = serde_json::from_str(
            r#"{"roles":[{"id":"primary","publication":{"zone":"primary","generation":5}}]}"#,
        )
        .unwrap();
        let out = snapshot_invalidations(&mut generations, &snapshot);
        assert_eq!(out, vec![RouteInvalidation::Zone("primary".to_string())]);
        assert!(snapshot_invalidations(&mut generations, &snapshot).is_empty());
    }

    #[test]
    fn family_readiness_change_invalidates_cached_zone_routes() {
        let mut generations = HashMap::new();
        let ready: CoreSnapshot = serde_json::from_str(
            r#"{"roles":[{"id":"primary","publication":{"zone":"primary","generation":5},"validation":{"families":{"ipv4":{"ready":true},"ipv6":{"ready":true}}}}]}"#,
        )
        .unwrap();
        assert_eq!(
            snapshot_invalidations(&mut generations, &ready),
            vec![RouteInvalidation::Zone("primary".to_string())]
        );

        let ipv6_lost: CoreSnapshot = serde_json::from_str(
            r#"{"roles":[{"id":"primary","publication":{"zone":"primary","generation":5},"validation":{"families":{"ipv4":{"ready":true},"ipv6":{"ready":false}}}}]}"#,
        )
        .unwrap();
        assert_eq!(
            snapshot_invalidations(&mut generations, &ipv6_lost),
            vec![RouteInvalidation::Zone("primary".to_string())]
        );
        assert!(snapshot_invalidations(&mut generations, &ipv6_lost).is_empty());

        let ipv6_restored: CoreSnapshot = serde_json::from_str(
            r#"{"roles":[{"id":"primary","publication":{"zone":"primary","generation":5},"validation":{"families":{"ipv4":{"ready":true},"ipv6":{"ready":true}}}}]}"#,
        )
        .unwrap();
        assert_eq!(
            snapshot_invalidations(&mut generations, &ipv6_restored),
            vec![RouteInvalidation::Zone("primary".to_string())]
        );
    }

    #[test]
    fn roles_without_publication_are_skipped() {
        let mut generations = HashMap::new();
        let snapshot: CoreSnapshot =
            serde_json::from_str(r#"{"roles":[{"id":"idle"},{"id":"empty","publication":{}}]}"#)
                .unwrap();
        assert!(snapshot_invalidations(&mut generations, &snapshot).is_empty());
    }

    #[test]
    fn frame_rejects_a_zero_size_header() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let (mut client, mut server) = tokio::io::duplex(64);
            client.write_all(&[0, 0, 0, 0]).await.unwrap();
            drop(client);
            let err = read_frame::<_, LeshyRouteResultWire>(&mut server)
                .await
                .unwrap_err();
            assert!(err.to_string().contains("invalid control frame size 0"));
        });
    }
}

#[cfg(test)]
mod auth_tests {
    use super::*;

    #[test]
    fn loads_valid_credential_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control-route-auth.key");
        std::fs::write(&path, format!("{}\n", "a".repeat(64))).unwrap();
        let credential = load_auth_credential(Some(path.to_str().unwrap())).unwrap();
        assert_eq!(credential.as_deref(), Some("a".repeat(64).as_str()));
    }

    #[test]
    fn absent_configuration_carries_no_credential() {
        assert_eq!(load_auth_credential(None).unwrap(), None);
    }

    #[test]
    fn missing_file_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("absent.key");
        assert!(load_auth_credential(Some(path.to_str().unwrap())).is_err());
    }

    #[test]
    fn malformed_files_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        for bad in [
            "short\n".to_string(),
            format!("{}\n", "A".repeat(64)), // uppercase is not the on-disk form
            "a".repeat(64),                  // missing trailing newline
            format!("{}x\n", "a".repeat(63)), // not hex
        ] {
            let path = dir.path().join("bad.key");
            std::fs::write(&path, bad).unwrap();
            assert!(
                load_auth_credential(Some(path.to_str().unwrap())).is_err(),
                "malformed credential must fail managed startup closed"
            );
        }
    }

    #[test]
    fn wire_carries_the_token_only_when_present() {
        let with = serde_json::to_string(&ControlRequest {
            version: API_VERSION,
            id: "t1".into(),
            method: "EnsureLeshyRoute".into(),
            leshy_route: None,
            privileged_auth: Some("a".repeat(64)),
        })
        .unwrap();
        assert!(
            with.contains("privileged_auth"),
            "token must travel: {with}"
        );

        let without = serde_json::to_string(&ControlRequest {
            version: API_VERSION,
            id: "t2".into(),
            method: "Handshake".into(),
            leshy_route: None,
            privileged_auth: None,
        })
        .unwrap();
        assert!(
            !without.contains("privileged_auth"),
            "the field must be omitted entirely when no credential is set \
             (the subscription handshake/subscribe frames carry no token): {without}"
        );
    }
}

#[cfg(all(test, windows))]
mod af_unix_tests {
    use super::fake::{applied_result, FakeTransport};
    use super::*;
    use crate::routing::backend::{fake::host_intent_v4, RouteBackend};

    /// The request shape the controller side parses in this test.
    #[derive(Debug, Deserialize)]
    struct ObservedRequest {
        version: i32,
        method: String,
        #[serde(default)]
        privileged_auth: Option<String>,
        #[serde(default)]
        leshy_route: Option<LeshyRouteIntentWire>,
    }

    /// The response shape a real controller would write.
    #[derive(Serialize)]
    struct ScriptedResponse {
        ok: bool,
        error: String,
        capabilities: Vec<String>,
        leshy_route: Option<LeshyRouteResultWire>,
    }

    /// End-to-end proof of the real Windows AF_UNIX transport (08D1 §41.4):
    /// a `uds_windows` listener accepts the `uds-compat` stream a
    /// `SocketTransport` dials, and the schema-2 fence survives the framed
    /// JSON round trip. No TCP, pipe or local-writer path is involved.
    #[tokio::test]
    async fn windows_af_unix_round_trips_the_schema2_wire() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kikimora.sock");
        let listener = uds_compat::UnixListener::bind(&path).unwrap();

        let server = tokio::spawn(async move {
            let (mut conn, _addr) = listener.accept().await.unwrap();
            let request: ObservedRequest = read_frame(&mut conn).await.unwrap();
            assert_eq!(request.version, API_VERSION);
            assert_eq!(request.method, "EnsureLeshyRoute");
            assert_eq!(
                request.privileged_auth.as_deref(),
                Some("a".repeat(64).as_str())
            );
            let wire = request.leshy_route.expect("route intent");
            assert_eq!(
                wire.activation_id.as_deref(),
                Some("0123456789abcdef0123456789abcdef")
            );
            assert_eq!(wire.mode_generation, Some(7));
            let mut verdict = applied_result("10.0.0.1/32", 4);
            verdict.activation_id = Some("0123456789abcdef0123456789abcdef".to_string());
            verdict.mode_generation = Some(7);
            write_frame(
                &mut conn,
                &ScriptedResponse {
                    ok: true,
                    error: String::new(),
                    capabilities: FakeTransport::all_capabilities(),
                    leshy_route: Some(verdict),
                },
            )
            .await
            .unwrap();
        });

        let identity =
            ManagedIdentity::from_config(Some("0123456789abcdef0123456789abcdef"), Some(7))
                .unwrap();
        let transport = SocketTransport::new(path.to_str().unwrap(), Some("a".repeat(64)));
        let backend =
            KikimoraRouteBackend::with_test_transport_identity(Box::new(transport), identity);

        let intent = host_intent_v4(10, 0, 0, 1, "corp");
        let result = backend.ensure_route(&intent, None).await.unwrap();
        assert_eq!(result.outcome, EnsureOutcome::Added);
        assert!(!result.ownership.owned);
        server.await.unwrap();
    }
}

#[cfg(test)]
mod auth_wire_tests {
    use super::fake::{applied_result, test_identity, FakeTransport};
    use super::KikimoraRouteBackend;
    use crate::routing::backend::{fake::host_intent_v4, RouteBackend};
    use std::sync::Arc;

    #[tokio::test]
    async fn ensure_request_records_the_bearer_credential() {
        let transport = Arc::new(FakeTransport::new());
        transport.set_result(applied_result("10.0.0.1/32", 4));
        transport.set_credential(Some("a".repeat(64)));
        let backend = KikimoraRouteBackend::with_test_transport_identity(
            Box::new(Arc::clone(&transport)),
            test_identity(),
        );

        let intent = host_intent_v4(10, 0, 0, 1, "corp");
        backend.ensure_route(&intent, None).await.unwrap();

        let requests = transport.recorded_requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].privileged_auth.as_deref(),
            Some("a".repeat(64).as_str()),
            "privileged requests must carry the service credential"
        );
    }
}
