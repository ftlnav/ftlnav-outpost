use crate::{
    app::{App, Command, Job},
    config::Config,
    federation::{self, Exchange, Reply, TelemetryPushOutcome},
    operations, store, telemetry_collector,
};
use anyhow::{Context, Result, bail, ensure};
use ftlnav_ops::{
    command::CertificateAction,
    instance::Layout,
    local_admin::{self as api, Frame},
    local_admin_v2 as v2,
    telemetry::{
        DEFAULT_MAX_STORAGE_BYTES, Direction, FederationTelemetryBatch, MAX_FED_BATCH_BUCKETS,
        SAMPLE_INTERVAL_SECS, SeriesKey, TELEMETRY_FEDERATION_VERSION, TELEMETRY_SCHEMA_VERSION,
        TelemetryEvent, TelemetrySeriesQuery, TelemetryStore,
    },
};
use ftlnav_spec::MAX_BODY_BYTES;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    signal::unix::{SignalKind, signal},
    sync::{Mutex, Semaphore},
    task::JoinSet,
    time::{self, MissedTickBehavior},
};
use uuid::Uuid;

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Response {
    Error { error: String },
    Success { result: Value },
}

pub async fn call(root: &Path, command: Command) -> Result<Value> {
    store::check_directory(root)?;
    let mut stream = UnixStream::connect(root.join("admin.sock"))
        .await
        .context("Outpost service is unavailable")?;
    send(&mut stream, &command).await?;
    match time::timeout(Duration::from_secs(30), receive(&mut stream)).await?? {
        Response::Success { result } => Ok(result),
        Response::Error { error } => bail!(error),
    }
}

#[derive(Clone, Debug, Default, Serialize)]
struct PairTelemetryPushState {
    pair_id: String,
    status: String,
    last_pushed_seq: u64,
    last_ack_at: Option<String>,
    accepted_total: u64,
    duplicate_total: u64,
    rejected_total: u64,
    last_error: Option<String>,
    #[serde(skip)]
    backoff_until: Option<Instant>,
    #[serde(skip)]
    batch_seq: u64,
    #[serde(skip)]
    last_geo_fingerprint: String,
}

struct Shared {
    layout: Layout,
    app: Mutex<App>,
    coordinator: Mutex<v2::OperationCoordinator>,
    commit_lock: Mutex<()>,
    telemetry: Mutex<TelemetryStore>,
    telemetry_push: Mutex<BTreeMap<Uuid, PairTelemetryPushState>>,
    live_flows: Arc<crate::live_flows::LiveFlowHub>,
    outpost_geo: Mutex<Option<crate::geoip::ResolvedGeoInfo>>,
}

fn telemetry_max_storage_bytes() -> u64 {
    std::env::var("FTLNAV_TELEMETRY_MAX_BYTES")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_MAX_STORAGE_BYTES)
}

fn telemetry_push_interval_secs() -> u64 {
    std::env::var("FTLNAV_TELEMETRY_PUSH_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(15)
        .clamp(2, 300)
}

fn open_telemetry_store(root: &Path) -> Result<TelemetryStore> {
    TelemetryStore::open(root, telemetry_max_storage_bytes())
}

pub async fn run(layout: &ftlnav_ops::instance::Layout) -> Result<()> {
    let root = layout.state.as_path();
    let _lock = store::service_lock(root)?;
    operations::recover_transaction(root)?;
    crate::activation::recover_before_start(layout).await?;
    let config: Config = store::load_private(root, "instance.json")?;
    let socket = root.join("admin.sock");
    let listener = local_listener(&socket)?;
    let _socket = SocketCleanup(socket);
    let geoip = crate::geoip::GeoIpResolver::open(root, config.geoip_mmdb_path.as_deref());
    let live_flows = crate::live_flows::LiveFlowHub::with_geoip(
        config.live_flow_mode,
        config.live_flow_grace_secs,
        config.live_flow_clear_on_idle,
        geoip,
    );
    let app = App::start(root, config, Arc::clone(&live_flows)).await?;
    let sync_secs = app.sync_secs();
    let telemetry_store = open_telemetry_store(root)?;
    let shared = Arc::new(Shared {
        layout: layout.clone(),
        app: Mutex::new(app),
        coordinator: Mutex::new(v2::OperationCoordinator::open(root)),
        commit_lock: Mutex::new(()),
        telemetry: Mutex::new(telemetry_store),
        telemetry_push: Mutex::new(BTreeMap::new()),
        live_flows,
        outpost_geo: Mutex::new(None),
    });
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let telemetry_task = tokio::spawn(telemetry_loop(shared.clone(), stop_rx));
    let local_clients = Arc::new(Semaphore::new(16));
    let mut sync_jobs = JoinSet::new();
    let mut pending = BTreeSet::new();
    let mut next_due = BTreeMap::<Uuid, (Instant, u32)>::new();
    let mut ticker = time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut terminate = signal(SignalKind::terminate())?;
    let interrupt = tokio::signal::ctrl_c();
    tokio::pin!(interrupt);
    loop {
        tokio::select! {
            _ = &mut interrupt => break,
            _ = terminate.recv() => break,
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                if let Ok(permit) = local_clients.clone().try_acquire_owned() {
                    let shared = shared.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = local_request(stream, shared).await;
                    });
                }
            }
            _ = ticker.tick() => {
                shared.live_flows.expire_if_needed();
                let mut instance = shared.app.lock().await;
                instance.reconcile().await;
                for id in instance.pair_ids() {
                    if pending.len() >= 4 { break; }
                    if pending.contains(&id) || next_due.get(&id).is_some_and(|(due, _)| *due > Instant::now()) {
                        continue;
                    }
                    match instance.job(id) {
                        Ok(Some(job)) => { pending.insert(id); sync_jobs.spawn(exchange(job)); }
                        Ok(None) => {},
                        Err(_) => { next_due.insert(id, (Instant::now() + Duration::from_secs(sync_secs), 0)); }
                    }
                }
            }
            Some(joined) = sync_jobs.join_next(), if !sync_jobs.is_empty() => {
                let (id, reply, terminal_sent) = joined.context("Hub sync task failed")?;
                pending.remove(&id);
                let failure = if reply.is_err() {
                    next_due.get(&id).map_or(1, |(_, previous)| previous.saturating_add(1))
                } else { 0 };
                let delay = if failure == 0 { sync_secs } else {
                    let jitter = u64::from(id.as_bytes()[0] % 4);
                    (sync_secs.saturating_mul(1u64 << failure.min(3)) + jitter).min(60)
                };
                next_due.insert(id, (Instant::now() + Duration::from_secs(delay), failure));
                shared.app.lock().await.complete(id, reply, terminal_sent).await?;
            }
        }
    }
    let _ = stop_tx.send(true);
    let _ = telemetry_task.await;
    sync_jobs.shutdown().await;
    shared.app.lock().await.stop().await;
    Ok(())
}

async fn telemetry_loop(shared: Arc<Shared>, mut stop_rx: tokio::sync::watch::Receiver<bool>) {
    let Ok(http_client) = telemetry_collector::build_local_http_client() else {
        return;
    };
    let start_mono = Instant::now();
    let mut sample_tick = time::interval(Duration::from_secs(SAMPLE_INTERVAL_SECS as u64));
    sample_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let push_secs = telemetry_push_interval_secs();
    let mut last_push = Instant::now()
        .checked_sub(Duration::from_secs(push_secs))
        .unwrap_or_else(Instant::now);
    let mut last_retention = Instant::now();
    let mut seen_epochs: BTreeMap<Uuid, u64> = BTreeMap::new();
    let mut last_error_event: BTreeMap<Uuid, i64> = BTreeMap::new();
    let mut watermark_warned = false;

    loop {
        tokio::select! {
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
            }
            _ = sample_tick.tick() => {
                let now_ts = federation::now();
                let mono_ms = start_mono.elapsed().as_millis() as u64;
                let (outpost_id, targets, active_authz, bind_ports, adv_host, cfg_geo) = {
                    let mut app = shared.app.lock().await;
                    let (oid, tgts, authz) = app.telemetry_collection_context();
                    let (ports, adv, cgeo) = app.endpoint_geo_context();
                    (oid, tgts, authz, ports, adv, cgeo)
                };

                shared
                    .live_flows
                    .scan_proc_net_established_peers(&bind_ports, now_ts);

                if shared.outpost_geo.lock().await.is_none() {
                    let resolved = if let Some(gp) = cfg_geo {
                        let cc = gp.country_code.clone().unwrap_or_else(|| "US".into());
                        let tz = crate::geoip::infer_iana_timezone(&cc, gp.lon);
                        Some(crate::geoip::ResolvedGeoInfo {
                            country_code: cc.clone(),
                            country_name: cc,
                            city: Some(gp.label),
                            lat: gp.lat,
                            lon: gp.lon,
                            time_zone: tz,
                            source: "config".into(),
                        })
                    } else if let (Some(geo), Some((host, port))) = (shared.live_flows.geoip(), adv_host) {
                        geo.resolve_host_info(&host, port).await
                    } else {
                        None
                    };
                    if let Some(info) = resolved {
                        *shared.outpost_geo.lock().await = Some(info);
                    }
                }

                // Poll all cores outside any App/Telemetry mutex.
                let mut results = Vec::with_capacity(targets.len());
                for target in targets {
                    let res = telemetry_collector::poll_target(&http_client, &target).await;
                    if target.alive
                        && let crate::engine::TelemetrySource::Hysteria2 { url, secret } = &target.source
                        && let Ok(online) =
                            telemetry_collector::query_hysteria2_online(&http_client, url, secret).await
                    {
                        shared
                            .live_flows
                            .update_online(&target.endpoint_id.to_string(), target.protocol, online);
                    }
                    results.push((target, res));
                }

                {
                    let mut store = shared.telemetry.lock().await;
                    for (target, res) in results {
                        if let Some(prev_epoch) = seen_epochs.insert(target.endpoint_id, target.counter_epoch)
                            && prev_epoch != target.counter_epoch
                        {
                            let _ = store.record_event(TelemetryEvent {
                                id: format!("core-restart-{}-{}", target.endpoint_id, target.counter_epoch),
                                ts: now_ts,
                                severity: "info".into(),
                                category: "core".into(),
                                source: "outpost.collector".into(),
                                title: format!("Core restarted ({})", target.protocol),
                                detail: Some(format!("counter_epoch advanced {} -> {}", prev_epoch, target.counter_epoch)),
                                endpoint_id: Some(target.endpoint_id.to_string()),
                                pair_id: None,
                            });
                        }
                        match res {
                            Ok(mut counters) => {
                                // Both Hysteria2 and Xray omit zero-traffic users until their first
                                // packet arrives. Seeding active authorizations at (0, 0) on healthy
                                // polls anchors DeltaEngine's baseline cleanly so short first bursts
                                // are never dropped while preserving reset/epoch safety.
                                if let Some(ids) = active_authz.get(&target.endpoint_id) {
                                    for authz_id in ids {
                                        counters.entry(authz_id.clone()).or_insert((0, 0));
                                    }
                                }
                                for (authz_id, (up_bytes, down_bytes)) in counters {
                                    for (dir, bytes) in [
                                        (Direction::Upload, up_bytes),
                                        (Direction::Download, down_bytes),
                                    ] {
                                        let key = SeriesKey {
                                            outpost_instance_id: outpost_id.clone(),
                                            endpoint_id: target.endpoint_id.to_string(),
                                            protocol: target.protocol.to_owned(),
                                            authorization_id: authz_id.clone(),
                                            direction: dir,
                                            counter_epoch: target.counter_epoch,
                                        };
                                        let _ = store.ingest_local_sample(&key, bytes, now_ts, mono_ms);
                                    }
                                }
                            }
                            Err(err) => {
                                if let Some(ids) = active_authz.get(&target.endpoint_id) {
                                    for authz_id in ids {
                                        for dir in [Direction::Upload, Direction::Download] {
                                            let key = SeriesKey {
                                                outpost_instance_id: outpost_id.clone(),
                                                endpoint_id: target.endpoint_id.to_string(),
                                                protocol: target.protocol.to_owned(),
                                                authorization_id: authz_id.clone(),
                                                direction: dir,
                                                counter_epoch: target.counter_epoch,
                                            };
                                            store.record_gap(&key, now_ts);
                                        }
                                    }
                                }
                                let should_log = last_error_event
                                    .get(&target.endpoint_id)
                                    .is_none_or(|prev| now_ts.saturating_sub(*prev) >= 60);
                                if should_log {
                                    last_error_event.insert(target.endpoint_id, now_ts);
                                    let _ = store.record_event(TelemetryEvent {
                                        id: format!("collector-gap-{}-{now_ts}", target.endpoint_id),
                                        ts: now_ts,
                                        severity: "warning".into(),
                                        category: "telemetry".into(),
                                        source: "outpost.collector".into(),
                                        title: format!("Telemetry sample gap ({})", target.protocol),
                                        detail: Some(v2::sanitize_message(&err.to_string())),
                                        endpoint_id: Some(target.endpoint_id.to_string()),
                                        pair_id: None,
                                    });
                                }
                            }
                        }
                    }

                    if last_retention.elapsed() >= Duration::from_secs(60) {
                        last_retention = Instant::now();
                        if let Ok(rep) = store.enforce_retention_and_budget(now_ts) {
                            if rep.watermark_exceeded && !watermark_warned {
                                watermark_warned = true;
                                let _ = store.record_event(TelemetryEvent {
                                    id: format!("telemetry-watermark-{now_ts}"),
                                    ts: now_ts,
                                    severity: "warning".into(),
                                    category: "storage".into(),
                                    source: "outpost.telemetry".into(),
                                    title: "Telemetry storage watermark reached".into(),
                                    detail: Some(format!("db_bytes={}", rep.total_bytes)),
                                    endpoint_id: None,
                                    pair_id: None,
                                });
                            } else if !rep.watermark_exceeded {
                                watermark_warned = false;
                            }
                        }
                    }
                }

                if last_push.elapsed() >= Duration::from_secs(push_secs) {
                    last_push = Instant::now();
                    push_federation_telemetry(&shared, now_ts).await;
                }
            }
        }
    }
}

async fn push_federation_telemetry(shared: &Shared, now_ts: i64) {
    let jobs = {
        let app = shared.app.lock().await;
        app.telemetry_push_jobs(now_ts)
    };
    for job in jobs {
        let (since_seq, next_batch_seq, skip) = {
            let mut map = shared.telemetry_push.lock().await;
            let st = map
                .entry(job.local_id)
                .or_insert_with(|| PairTelemetryPushState {
                    pair_id: job.pair_id.to_string(),
                    status: "idle".into(),
                    ..Default::default()
                });
            st.pair_id = job.pair_id.to_string();
            let skip = st.backoff_until.is_some_and(|until| until > Instant::now());
            (st.last_pushed_seq, st.batch_seq.saturating_add(1), skip)
        };
        if skip {
            continue;
        }
        let buckets = {
            let store = shared.telemetry.lock().await;
            match store.export_for_grant(
                &job.allowed_endpoints,
                &job.allowed_authz,
                since_seq,
                MAX_FED_BATCH_BUCKETS,
            ) {
                Ok(b) => b,
                Err(_) => continue,
            }
        };
        let max_seq = buckets
            .iter()
            .map(|b| b.last_seq)
            .max()
            .unwrap_or(since_seq);
        let outpost_geo = shared.outpost_geo.lock().await.clone();
        let grant_client_origins: Vec<_> = shared
            .live_flows
            .active_client_origins(now_ts)
            .into_iter()
            .filter(|o| {
                job.allowed_endpoints.contains(&o.endpoint_id)
                    && o.authorization_id
                        .as_ref()
                        .is_none_or(|aid| job.allowed_authz.contains(aid))
            })
            .collect();
        let geo_payload = serde_json::json!({
            "outpost_geo": outpost_geo,
            "client_origins": grant_client_origins,
            "observed_ts": now_ts,
        });
        let geo_fingerprint = format!(
            "{}:{}",
            outpost_geo
                .as_ref()
                .map(|g| format!("{:.2},{:.2}", g.lat, g.lon))
                .unwrap_or_default(),
            grant_client_origins
                .iter()
                .map(|c| format!(
                    "{}:{}",
                    c.region_key,
                    c.authorization_id.as_deref().unwrap_or("")
                ))
                .collect::<Vec<_>>()
                .join("|")
        );
        let prev_fp = {
            let map = shared.telemetry_push.lock().await;
            map.get(&job.local_id)
                .map(|s| s.last_geo_fingerprint.clone())
                .unwrap_or_default()
        };
        let geo_changed = !geo_fingerprint.is_empty() && geo_fingerprint != prev_fp;
        if buckets.is_empty() && !geo_changed {
            continue;
        }
        let mut events = Vec::new();
        if outpost_geo.is_some() || !grant_client_origins.is_empty() {
            events.push(TelemetryEvent {
                id: format!("geo-presence-{}", job.outpost_instance_id),
                ts: now_ts,
                severity: "info".into(),
                category: "geo_presence".into(),
                source: "outpost.geo".into(),
                title: "Outpost GeoIP presence".into(),
                detail: serde_json::to_string(&geo_payload).ok(),
                endpoint_id: None,
                pair_id: Some(job.pair_id.to_string()),
            });
        }
        let batch = FederationTelemetryBatch {
            version: TELEMETRY_FEDERATION_VERSION,
            outpost_instance_id: job.outpost_instance_id.clone(),
            pair_id: job.pair_id.to_string(),
            grant_id: job.grant_id.to_string(),
            sent_at: now_ts,
            seq: next_batch_seq,
            buckets,
            events,
        };
        let outcome =
            federation::push_telemetry(job.origin, job.ca, job.secret, job.pair_id, &batch).await;
        let mut map = shared.telemetry_push.lock().await;
        let st = map.entry(job.local_id).or_default();
        match outcome {
            Ok(TelemetryPushOutcome::Ack(ack)) => {
                st.status = "ok".into();
                st.last_pushed_seq = max_seq;
                st.batch_seq = next_batch_seq;
                st.last_geo_fingerprint = geo_fingerprint;
                st.last_ack_at = Some(v2::now_utc());
                st.accepted_total += ack.accepted_buckets as u64;
                st.duplicate_total += ack.duplicate_buckets as u64;
                st.rejected_total += ack.rejected_buckets as u64;
                st.last_error = None;
                st.backoff_until = None;
            }
            Ok(TelemetryPushOutcome::NotSupported) => {
                st.status = "not_supported".into();
                st.last_error = Some("Hub does not support telemetry.v1".into());
                st.backoff_until = Some(Instant::now() + Duration::from_secs(300));
            }
            Ok(TelemetryPushOutcome::Rejected(code)) => {
                st.status = "rejected".into();
                st.last_error = Some(format!("Hub rejected telemetry batch (HTTP {code})"));
                st.backoff_until = Some(Instant::now() + Duration::from_secs(30));
            }
            Err(err) => {
                st.status = "error".into();
                st.last_error = Some(v2::sanitize_message(&err.to_string()));
                st.backoff_until = Some(Instant::now() + Duration::from_secs(15));
            }
        }
    }
}

async fn exchange(job: Job) -> (Uuid, Result<Reply>, bool) {
    let terminal_sent = matches!(&job.exchange, Exchange::Sync(_, body) if body.terminated);
    let response = federation::send(job.origin, job.ca, job.secret, job.exchange).await;
    (job.id, response, terminal_sent)
}

async fn local_request(mut stream: UnixStream, shared: Arc<Shared>) -> Result<()> {
    match api::receive(&mut stream).await {
        Ok(Frame::V2(request)) => {
            let envelope = handle_v2(&shared, request).await;
            let bytes = match envelope.encode() {
                Ok(bytes) => bytes,
                Err(err) => {
                    let fallback = v2::ResponseEnvelope::err(
                        envelope.request_id,
                        envelope.instance_id,
                        envelope.revision,
                        envelope.observed_at,
                        err,
                    );
                    serde_json::to_vec(&fallback)?
                }
            };
            time::timeout(Duration::from_secs(5), async {
                stream.write_all(&bytes).await?;
                stream.shutdown().await?;
                Ok::<(), anyhow::Error>(())
            })
            .await?
        }
        other => {
            let outcome = match other {
                Ok(Frame::Read(request)) => {
                    let observation = shared.app.lock().await.snapshot(&request);
                    match observation {
                        Ok(view) => view.encode().await.map_err(anyhow::Error::msg),
                        Err(code) => Err(anyhow::Error::msg(code)),
                    }
                }
                Ok(Frame::Legacy(command)) => shared.app.lock().await.admin(command).await,
                Ok(Frame::V2(_)) => unreachable!(),
                Err(code) => Err(anyhow::Error::msg(code)),
            };
            let response = match outcome {
                Ok(result) => Response::Success { result },
                Err(error) => Response::Error {
                    error: error.to_string(),
                },
            };
            time::timeout(Duration::from_secs(3), send(&mut stream, &response)).await?
        }
    }
}

async fn handle_v2(shared: &Shared, request: v2::Request) -> v2::ResponseEnvelope {
    let (instance_id, revision) = {
        let app = shared.app.lock().await;
        (app.instance_id_string(), app.state_revision())
    };
    let observed_at = v2::now_utc();
    if let Err(err) = request.check_instance(v2::Product::Outpost, &instance_id) {
        return v2::ResponseEnvelope::err(
            request.request_id,
            instance_id,
            revision,
            observed_at,
            err,
        );
    }
    let result = dispatch_v2(shared, &request).await;
    let final_rev = shared.app.lock().await.state_revision();
    let final_obs = v2::now_utc();
    match result {
        Ok(value) => {
            v2::ResponseEnvelope::ok(request.request_id, instance_id, final_rev, final_obs, value)
        }
        Err(err) => {
            v2::ResponseEnvelope::err(request.request_id, instance_id, final_rev, final_obs, err)
        }
    }
}

async fn dispatch_v2(shared: &Shared, request: &v2::Request) -> Result<Value, v2::ErrorBody> {
    use crate::app::admin_v2::{
        CoreActionPayload, EndpointEditPayload, build_backup, domain_err, parse_params,
        parse_protocol, require_resource_uuid,
    };
    use v2::{
        Action, CommitOutcome, CommitParams, CommitReady, DeliveryParams, ErrorBody, ErrorCode,
        IdParams, ListParams, Method, OperationState, PlanParams,
    };

    match request.method {
        Method::Snapshot => {
            let list: ListParams = parse_params(&request.params)?;
            let offset = list.validate()? as u32;
            let v1_req = api::Request {
                operation: api::Operation::LocalSnapshot,
                version: api::VERSION,
                product: "outpost".into(),
                instance_id: request.instance_id.clone(),
                offset,
                limit: list.limit,
            };
            let obs = shared
                .app
                .lock()
                .await
                .snapshot(&v1_req)
                .map_err(|code| ErrorBody::new(ErrorCode::Unavailable, code))?;
            obs.encode()
                .await
                .map_err(|code| ErrorBody::new(ErrorCode::Unavailable, code))
        }
        Method::CoresCatalog => {
            operations::core(&shared.layout, operations::CoreAction::List, false)
                .await
                .map_err(domain_err)
        }
        Method::CertificatesStatus => {
            let leaves = shared.app.lock().await.certificate_leaves();
            let mut certificates = Vec::with_capacity(leaves.len());
            for (role, path) in leaves {
                certificates.push(api::certificate(role, &path).await);
            }
            let renewable = ftlnav_ops::certificate::Certificates::new(&shared.layout)
                .renewable()
                .unwrap_or(false);
            let beacon_layout = operations::beacon_layout(&shared.layout);
            let beacon_renewable = ftlnav_ops::certificate::Certificates::new(&beacon_layout)
                .renewable()
                .unwrap_or(false);
            let timer_next = match ftlnav_ops::lifecycle::Services::new(&shared.layout) {
                Ok(s) => s.renewal_status().await.ok().flatten(),
                Err(_) => None,
            };
            Ok(serde_json::json!({
                "certificates": certificates,
                "managed_renewable": renewable,
                "beacon_renewable": beacon_renewable,
                "next_scheduled_renewal": timer_next,
            }))
        }
        Method::LifecycleStatus => {
            let unit_status = match ftlnav_ops::lifecycle::Services::new(&shared.layout) {
                Ok(services) => services.status().await.ok(),
                Err(_) => None,
            };
            Ok(serde_json::json!({
                "service": "running",
                "pid": std::process::id(),
                "systemd": unit_status,
            }))
        }
        Method::OperationsGet => {
            let p: IdParams = parse_params(&request.params)?;
            let coord = shared.coordinator.lock().await;
            let op = coord
                .get_operation(&p.id)
                .ok_or_else(|| ErrorBody::new(ErrorCode::NotFound, "unknown operation"))?;
            serde_json::to_value(op)
                .map_err(|_| ErrorBody::new(ErrorCode::Unavailable, "encode operation failed"))
        }
        Method::OperationsList => {
            let query: ListParams = parse_params(&request.params)?;
            let items = shared.coordinator.lock().await.list_operations();
            let (page, next_cursor, total) = query.page(items)?;
            Ok(serde_json::json!({"items": page, "total": total, "next_cursor": next_cursor}))
        }
        Method::OperationsPlan => {
            let p: PlanParams = parse_params(&request.params)?;
            let (rev, digest, impact) = {
                let app = shared.app.lock().await;
                let rev = app.state_revision();
                let digest = app.config_digest();
                let impact = app.v2_plan(p.action, p.resource_id.as_deref(), &p.payload)?;
                (rev, digest, impact)
            };
            let mut coord = shared.coordinator.lock().await;
            let plan = coord.create_plan(&p, &rev, Some(&digest), impact, v2::now_unix())?;
            serde_json::to_value(plan)
                .map_err(|_| ErrorBody::new(ErrorCode::Unavailable, "encode plan failed"))
        }
        Method::OperationsCommit => {
            // Serialize concurrent v2 commits across both in-app and callback actions.
            let _commit_guard = shared.commit_lock.lock().await;
            let p: CommitParams = parse_params(&request.params)?;
            // Strict lock order: commit_lock -> app -> coordinator.
            let mut app = shared.app.lock().await;
            let (current_rev, current_digest) = (app.state_revision(), app.config_digest());
            let ticket = {
                let mut coord = shared.coordinator.lock().await;
                match coord.prepare_commit(
                    &p,
                    &current_rev,
                    Some(&current_digest),
                    v2::now_unix(),
                )? {
                    CommitReady::Replay(record) => {
                        return serde_json::to_value(record).map_err(|_| {
                            ErrorBody::new(ErrorCode::Unavailable, "encode operation failed")
                        });
                    }
                    CommitReady::Execute(ticket) => ticket,
                }
            };
            let is_in_app = matches!(
                ticket.action,
                Action::FederationJoin
                    | Action::FederationGrantUpsert
                    | Action::FederationRevokePair
                    | Action::BeaconReload
            );
            if is_in_app {
                // Hold `app` across prepare_commit + SQLite/in-app write + record_outcome
                // so no concurrent CLI command or second commit can interleave.
                let exec = app
                    .v2_execute_in_app(
                        ticket.action,
                        ticket.resource_id.as_deref(),
                        &ticket.payload,
                    )
                    .await;
                #[cfg(feature = "test-crash-barrier")]
                if let Ok(barrier_path) = std::env::var("FTLNAV_TEST_CRASH_BARRIER_FILE")
                    && !barrier_path.is_empty()
                {
                    let _ = std::fs::write(&barrier_path, ticket.operation_id.as_bytes());
                    time::sleep(Duration::from_secs(300)).await;
                }
                let rev_after = app.state_revision();
                let outcome = match exec {
                    Ok(summary) => CommitOutcome {
                        state: OperationState::Succeeded,
                        revision_after: rev_after,
                        summary: Some(summary),
                        error: None,
                        delivery: None,
                    },
                    Err(err) => CommitOutcome {
                        state: OperationState::Failed,
                        revision_after: rev_after,
                        summary: None,
                        error: Some(err),
                        delivery: None,
                    },
                };
                let mut coord = shared.coordinator.lock().await;
                let record = coord.record_outcome(&ticket, outcome, v2::now_unix())?;
                return serde_json::to_value(record).map_err(|_| {
                    ErrorBody::new(ErrorCode::Unavailable, "encode operation failed")
                });
            }
            // Capture host hints before releasing `app` so operations::* / activation::*
            // can call back over admin.sock with Command::Reconfigure / Reload*.
            // `_commit_guard` remains held and write-ahead `running` intent is durable on disk.
            let managed_tls_host = app.managed_tls_host();
            let beacon_hostname = app.beacon_hostname();
            drop(app);
            let exec: Result<Value, ErrorBody> = async {
                match ticket.action {
                    Action::EndpointEdit => {
                        let id = require_resource_uuid(ticket.resource_id.as_deref())?;
                        let ep: EndpointEditPayload = parse_params(&ticket.payload)?;
                        let bind = ep
                            .bind
                            .as_deref()
                            .map(|s| {
                                s.parse::<std::net::SocketAddr>().map_err(|_| {
                                    ErrorBody::new(
                                        ErrorCode::ValidationFailed,
                                        "invalid bind address",
                                    )
                                })
                            })
                            .transpose()?;
                        operations::edit_endpoint(
                            &shared.layout,
                            id,
                            bind,
                            ep.label,
                            ep.advertise_host,
                            ep.advertise_port,
                            operations::Apply::edit(false, Some(current_digest.clone())),
                        )
                        .await
                        .map_err(domain_err)
                    }
                    Action::CoreUse => {
                        let cp: CoreActionPayload = parse_params(&ticket.payload)?;
                        let protocol = parse_protocol(&cp.protocol)?;
                        operations::core(
                            &shared.layout,
                            operations::CoreAction::Use {
                                protocol,
                                archive: cp.archive.map(PathBuf::from),
                                plan: false,
                                if_digest: Some(current_digest.clone()),
                            },
                            false,
                        )
                        .await
                        .map_err(domain_err)
                    }
                    Action::CoreRollback => {
                        let cp: CoreActionPayload = parse_params(&ticket.payload)?;
                        let protocol = parse_protocol(&cp.protocol)?;
                        operations::core(
                            &shared.layout,
                            operations::CoreAction::Rollback {
                                protocol,
                                plan: false,
                                if_digest: Some(current_digest.clone()),
                            },
                            false,
                        )
                        .await
                        .map_err(domain_err)
                    }
                    Action::CertificateRenew => crate::activation::certificate(
                        &shared.layout,
                        None,
                        CertificateAction::Renew,
                        None,
                        managed_tls_host.as_deref(),
                    )
                    .await
                    .map_err(domain_err),
                    Action::CertificateSchedule => {
                        let services = ftlnav_ops::lifecycle::Services::new(&shared.layout)
                            .map_err(domain_err)?;
                        let timer = services.install_renewal().await.map_err(domain_err)?;
                        Ok(serde_json::json!({"timer": timer}))
                    }
                    Action::BeaconRenew => {
                        let host = beacon_hostname.ok_or_else(|| {
                            ErrorBody::new(ErrorCode::NotSupported, "managed Beacon not configured")
                        })?;
                        crate::activation::change(
                            &shared.layout,
                            None,
                            CertificateAction::Renew,
                            None,
                            &host,
                            true,
                        )
                        .await
                        .map_err(domain_err)
                    }
                    Action::BeaconSchedule => {
                        let beacon_layout = operations::beacon_layout(&shared.layout);
                        let renewable = ftlnav_ops::certificate::Certificates::new(&beacon_layout)
                            .renewable()
                            .map_err(domain_err)?;
                        if !renewable {
                            return Err(ErrorBody::new(
                                ErrorCode::NotSupported,
                                "Beacon certificate is externally managed",
                            ));
                        }
                        let services = ftlnav_ops::lifecycle::Services::new(&shared.layout)
                            .map_err(domain_err)?;
                        let timer = services
                            .install_beacon_renewal()
                            .await
                            .map_err(domain_err)?;
                        Ok(serde_json::json!({"timer": timer}))
                    }
                    Action::BackupCreate => build_backup(&shared.layout),
                    _ => Err(ErrorBody::new(
                        ErrorCode::NotSupported,
                        "unexpected callback action",
                    )),
                }
            }
            .await;
            let rev_after = shared.app.lock().await.state_revision();
            let outcome = match exec {
                Ok(summary) => CommitOutcome {
                    state: OperationState::Succeeded,
                    revision_after: rev_after,
                    summary: Some(summary),
                    error: None,
                    delivery: None,
                },
                Err(err) if err.code == ErrorCode::Timeout => CommitOutcome {
                    state: OperationState::OutcomeUnknown,
                    revision_after: rev_after,
                    summary: None,
                    error: Some(ErrorBody::new(
                        ErrorCode::OutcomeUnknown,
                        "operation timed out after start; inspect live state before retrying",
                    )),
                    delivery: None,
                },
                Err(err) => CommitOutcome {
                    state: OperationState::Failed,
                    revision_after: rev_after,
                    summary: None,
                    error: Some(err),
                    delivery: None,
                },
            };
            let mut coord = shared.coordinator.lock().await;
            let record = coord.record_outcome(&ticket, outcome, v2::now_unix())?;
            serde_json::to_value(record)
                .map_err(|_| ErrorBody::new(ErrorCode::Unavailable, "encode operation failed"))
        }
        Method::OperationsDelivery => {
            let p: DeliveryParams = parse_params(&request.params)?;
            let mut coord = shared.coordinator.lock().await;
            let delivered = coord.consume_delivery(&p, v2::now_unix())?;
            serde_json::to_value(delivered)
                .map_err(|_| ErrorBody::new(ErrorCode::Unavailable, "encode delivery failed"))
        }
        Method::TelemetryCapabilities => {
            let storage = shared.telemetry.lock().await.storage_stats();
            Ok(serde_json::json!({
                "schema_version": TELEMETRY_SCHEMA_VERSION,
                "supported": true,
                "role": "outpost",
                "authority": "outpost_local_proxy_plane",
                "sample_interval_secs": SAMPLE_INTERVAL_SECS,
                "resolutions": ["raw_5s", "minute", "hour", "day"],
                "retention": {
                    "raw_5s_secs": ftlnav_ops::telemetry::RAW_RETENTION_SECS,
                    "minute_secs": ftlnav_ops::telemetry::MINUTE_RETENTION_SECS,
                    "hour_secs": ftlnav_ops::telemetry::HOUR_RETENTION_SECS,
                    "day_secs": ftlnav_ops::telemetry::DAY_RETENTION_SECS,
                },
                "protocols": ["hysteria2", "vless_reality"],
                "federation_push_enabled": true,
                "direct_traffic_observable": false,
                "storage": storage,
            }))
        }
        Method::TelemetrySnapshot => {
            let now_ts = federation::now();
            let mut snap = shared
                .telemetry
                .lock()
                .await
                .snapshot(now_ts, None)
                .map_err(|_| ErrorBody::new(ErrorCode::Unavailable, "telemetry snapshot failed"))?;
            let push_states: Vec<PairTelemetryPushState> = shared
                .telemetry_push
                .lock()
                .await
                .values()
                .cloned()
                .collect();
            let outpost_geo = shared.outpost_geo.lock().await.clone();
            let client_origins = shared.live_flows.active_client_origins(now_ts);
            let online_by_auth = shared.live_flows.online_by_auth();
            if let Some(obj) = snap.as_object_mut() {
                obj.insert("role".into(), serde_json::json!("outpost"));
                obj.insert(
                    "authority".into(),
                    serde_json::json!("outpost_local_proxy_plane"),
                );
                obj.insert("direct_traffic_observable".into(), serde_json::json!(false));
                obj.insert(
                    "federation_push".into(),
                    serde_json::to_value(push_states).unwrap_or_default(),
                );
                if let Some(og) = outpost_geo {
                    obj.insert(
                        "outpost_geo".into(),
                        serde_json::to_value(og).unwrap_or_default(),
                    );
                }
                obj.insert(
                    "client_origins".into(),
                    serde_json::to_value(client_origins).unwrap_or_default(),
                );
                obj.insert(
                    "online_by_auth".into(),
                    serde_json::to_value(online_by_auth).unwrap_or_default(),
                );
            }
            Ok(snap)
        }
        Method::TelemetrySeries => {
            let query: TelemetrySeriesQuery = parse_params(&request.params)?;
            let now_ts = federation::now();
            shared
                .telemetry
                .lock()
                .await
                .query_series(&query, now_ts, None)
                .map_err(|_| {
                    ErrorBody::new(ErrorCode::Unavailable, "telemetry series query failed")
                })
        }
        Method::TelemetryEvents => {
            #[derive(Deserialize, Default)]
            #[serde(deny_unknown_fields)]
            struct EventsParams {
                #[serde(default)]
                limit: Option<usize>,
            }
            let params: EventsParams = parse_params(&request.params)?;
            let limit = params.limit.unwrap_or(50).clamp(1, 200);
            let items = shared
                .telemetry
                .lock()
                .await
                .list_events(limit)
                .map_err(|_| {
                    ErrorBody::new(ErrorCode::Unavailable, "telemetry events query failed")
                })?;
            Ok(serde_json::json!({
                "items": items,
                "total": items.len(),
            }))
        }
        Method::TelemetryLiveFlows => {
            let query: v2::LiveFlowQueryParams = parse_params(&request.params)?;
            let snap = shared.live_flows.snapshot(&query);
            serde_json::to_value(snap)
                .map_err(|_| ErrorBody::new(ErrorCode::Unavailable, "encode live flows failed"))
        }
        Method::TelemetryLiveFlowsTouchLease => {
            let params: v2::LiveFlowTouchLeaseParams = parse_params(&request.params)?;
            let snap = shared.live_flows.touch_lease(params.ttl_secs);
            serde_json::to_value(snap)
                .map_err(|_| ErrorBody::new(ErrorCode::Unavailable, "encode live flows failed"))
        }
        Method::TelemetryLiveFlowsStopLease => {
            let params: v2::LiveFlowStopLeaseParams = parse_params(&request.params)?;
            let snap = shared.live_flows.stop_lease(params.clear.unwrap_or(false));
            serde_json::to_value(snap)
                .map_err(|_| ErrorBody::new(ErrorCode::Unavailable, "encode live flows failed"))
        }
        Method::TelemetryLiveFlowsClear => {
            let snap = shared.live_flows.clear();
            serde_json::to_value(snap)
                .map_err(|_| ErrorBody::new(ErrorCode::Unavailable, "encode live flows failed"))
        }
        Method::TelemetryLiveFlowsConfigure => {
            let params: v2::LiveFlowConfigureParams = parse_params(&request.params)?;
            shared
                .app
                .lock()
                .await
                .update_live_flow_config(
                    shared.layout.state.as_path(),
                    params.mode,
                    params.grace_secs,
                    params.clear_on_idle,
                )
                .map_err(|e| {
                    ErrorBody::new(ErrorCode::Unavailable, v2::sanitize_message(&e.to_string()))
                })?;
            let snap =
                shared
                    .live_flows
                    .configure(params.mode, params.grace_secs, params.clear_on_idle);
            serde_json::to_value(snap)
                .map_err(|_| ErrorBody::new(ErrorCode::Unavailable, "encode live flows failed"))
        }
        Method::Status | Method::Health | Method::DiagnosticsSummary => {
            let mut value = shared
                .app
                .lock()
                .await
                .v2_read_sync(request.method, &request.params)?;
            let journal = shared.coordinator.lock().await.journal_status();
            let telem_storage = shared.telemetry.lock().await.storage_stats();
            let push_states: Vec<PairTelemetryPushState> = shared
                .telemetry_push
                .lock()
                .await
                .values()
                .cloned()
                .collect();
            if let Some(obj) = value.as_object_mut() {
                if journal.locked && obj.contains_key("health") {
                    obj.insert("health".into(), serde_json::json!("degraded"));
                }
                if let Ok(jv) = serde_json::to_value(journal) {
                    obj.insert("operation_journal".into(), jv);
                }
                if request.method == Method::DiagnosticsSummary {
                    obj.insert(
                        "telemetry".into(),
                        serde_json::json!({
                            "storage": telem_storage,
                            "federation_push": push_states,
                        }),
                    );
                }
            }
            Ok(value)
        }
        other => shared.app.lock().await.v2_read_sync(other, &request.params),
    }
}

async fn send(stream: &mut UnixStream, value: &impl Serialize) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    ensure!(
        bytes.len() <= MAX_BODY_BYTES,
        "local message exceeds size limit"
    );
    stream.write_all(&bytes).await?;
    stream.shutdown().await?;
    Ok(())
}

async fn receive<T: DeserializeOwned>(stream: &mut UnixStream) -> Result<T> {
    let mut bytes = Vec::new();
    stream
        .take((MAX_BODY_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .await?;
    ensure!(
        bytes.len() <= MAX_BODY_BYTES,
        "local message exceeds size limit"
    );
    serde_json::from_slice(&bytes).context("invalid local message")
}

fn local_listener(path: &Path) -> Result<UnixListener> {
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        ensure!(
            metadata.file_type().is_socket(),
            "existing admin path is not a socket"
        );
        std::fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path).context("bind protected local admin socket")?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

struct SocketCleanup(PathBuf);

impl Drop for SocketCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[cfg(test)]
mod v2_commit_tests {
    use super::*;
    use crate::config::{Config, EndpointConfig, EngineConfig};
    use std::os::unix::fs::DirBuilderExt;

    fn make_outpost_fixture() -> (PathBuf, Uuid, Config, Layout) {
        let dir = std::env::temp_dir().join(format!("ftlnav-outpost-svc-{}", Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .unwrap();
        let ep_id = Uuid::new_v4();
        let config = Config {
            instance_id: Uuid::new_v4(),
            name: "test-outpost-svc".into(),
            endpoints: vec![EndpointConfig {
                id: ep_id,
                label: "hy2-svc".into(),
                bind: "127.0.0.1:29443".parse().unwrap(),
                advertise_host: "outpost.example.test".into(),
                advertise_port: 29443,
                core: EngineConfig::Hysteria2 {
                    executable: PathBuf::from("/usr/bin/true"),
                    certificate: dir.join("cert.pem"),
                    key: dir.join("key.pem"),
                    trust_ca: None,
                    server_name: "outpost.example.test".into(),
                },
            }],
            sync_secs: 5,
            lease_max_secs: 600,
            beacon: None,
            live_flow_mode: v2::LiveFlowMode::OnDemand,
            live_flow_grace_secs: 300,
            live_flow_clear_on_idle: true,
            geo_location: None,
            geoip_mmdb_path: None,
        };
        let layout = Layout::resolve(
            ftlnav_ops::instance::Product::Outpost,
            None,
            Some(dir.clone()),
        )
        .unwrap();
        (dir, ep_id, config, layout)
    }

    fn make_shared(dir: &Path, config: Config, layout: Layout) -> Arc<Shared> {
        let live_flows = crate::live_flows::LiveFlowHub::new(
            config.live_flow_mode,
            config.live_flow_grace_secs,
            config.live_flow_clear_on_idle,
        );
        let app = App::open_for_v2_test(dir, config);
        Arc::new(Shared {
            layout,
            app: Mutex::new(app),
            coordinator: Mutex::new(v2::OperationCoordinator::open(dir)),
            commit_lock: Mutex::new(()),
            telemetry: Mutex::new(open_telemetry_store(dir).unwrap()),
            telemetry_push: Mutex::new(BTreeMap::new()),
            live_flows,
            outpost_geo: Mutex::new(None),
        })
    }

    fn v2_req(instance_id: &str, method: v2::Method, params: Value) -> v2::Request {
        v2::Request {
            request_id: format!("req-{}", Uuid::new_v4()),
            version: v2::VERSION,
            product: v2::Product::Outpost,
            instance_id: instance_id.to_owned(),
            method,
            params,
        }
    }

    #[tokio::test]
    async fn outpost_v2_concurrent_commits_serialize_and_reject_stale_revision() {
        let (dir, ep_id, cfg, layout) = make_outpost_fixture();
        let inst_id = cfg.instance_id.to_string();
        let shared = make_shared(&dir, cfg, layout);

        // Create a federation pair via v2 FederationJoin so we can test concurrent grants.
        let rev0 = shared.app.lock().await.state_revision();
        let join_plan = handle_v2(
            &shared,
            v2_req(
                &inst_id,
                v2::Method::OperationsPlan,
                serde_json::json!({
                    "actor_id": "op-outpost",
                    "session_id": "sess-outpost",
                    "action": "federation.join",
                    "if_revision": rev0,
                    "idempotency_key": "idem-join-1",
                    "payload": {
                        "origin": "https://hub.example.test:8443",
                        "hub_id": Uuid::new_v4().to_string(),
                        "invitation": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    }
                }),
            ),
        )
        .await
        .result
        .unwrap()["plan_id"]
            .as_str()
            .unwrap()
            .to_owned();

        // Concurrent duplicate commits of the exact same FederationJoin plan ->
        // must produce identical operation_id and EXACTLY 1 pair!
        let join_commit = serde_json::json!({
            "actor_id": "op-outpost",
            "session_id": "sess-outpost",
            "plan_id": join_plan,
            "idempotency_key": "idem-join-1",
            "expected_revision": rev0,
            "confirm": true
        });
        let (j1, j2) = tokio::join!(
            handle_v2(
                &shared,
                v2_req(&inst_id, v2::Method::OperationsCommit, join_commit.clone())
            ),
            handle_v2(
                &shared,
                v2_req(&inst_id, v2::Method::OperationsCommit, join_commit)
            )
        );
        let jop1 = j1.result.expect("first join commit ok");
        let jop2 = j2.result.expect("second join commit replays ok");
        assert_eq!(jop1["operation_id"], jop2["operation_id"]);
        let pairs = shared
            .app
            .lock()
            .await
            .v2_read_sync(v2::Method::FederationPairs, &serde_json::json!({}))
            .unwrap();
        assert_eq!(pairs["total"], 1);
        let pair_id = pairs["items"][0]["local_id"].as_str().unwrap().to_owned();
        let pair_uuid = Uuid::parse_str(&pair_id).unwrap();
        shared
            .app
            .lock()
            .await
            .mark_pair_approved_for_test(pair_uuid);

        // Two competing grant plans at the SAME revision commit concurrently:
        // exactly one succeeds, the other MUST fail with `revision_conflict`.
        let rev1 = shared.app.lock().await.state_revision();
        let gp1 = handle_v2(
            &shared,
            v2_req(
                &inst_id,
                v2::Method::OperationsPlan,
                serde_json::json!({
                    "actor_id": "op-outpost",
                    "session_id": "sess-outpost",
                    "action": "federation.grant_upsert",
                    "resource_id": pair_id,
                    "if_revision": rev1,
                    "idempotency_key": "idem-grant-a",
                    "payload": {
                        "endpoints": [ep_id.to_string()],
                        "quota": 8,
                        "ttl_secs": 3600
                    }
                }),
            ),
        )
        .await
        .result
        .unwrap()["plan_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let gp2 = handle_v2(
            &shared,
            v2_req(
                &inst_id,
                v2::Method::OperationsPlan,
                serde_json::json!({
                    "actor_id": "op-outpost",
                    "session_id": "sess-outpost",
                    "action": "federation.grant_upsert",
                    "resource_id": pair_id,
                    "if_revision": rev1,
                    "idempotency_key": "idem-grant-b",
                    "payload": {
                        "endpoints": [ep_id.to_string()],
                        "quota": 16,
                        "ttl_secs": 3600
                    }
                }),
            ),
        )
        .await
        .result
        .unwrap()["plan_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let (gr1, gr2) = tokio::join!(
            handle_v2(
                &shared,
                v2_req(
                    &inst_id,
                    v2::Method::OperationsCommit,
                    serde_json::json!({
                        "actor_id": "op-outpost",
                        "session_id": "sess-outpost",
                        "plan_id": gp1,
                        "idempotency_key": "idem-grant-a",
                        "expected_revision": rev1,
                        "confirm": true
                    })
                )
            ),
            handle_v2(
                &shared,
                v2_req(
                    &inst_id,
                    v2::Method::OperationsCommit,
                    serde_json::json!({
                        "actor_id": "op-outpost",
                        "session_id": "sess-outpost",
                        "plan_id": gp2,
                        "idempotency_key": "idem-grant-b",
                        "expected_revision": rev1,
                        "confirm": true
                    })
                )
            )
        );
        let (ok_count, conflict_count) = [&gr1, &gr2].iter().fold((0, 0), |(ok, conf), resp| {
            if resp.result.is_some() {
                (ok + 1, conf)
            } else if resp
                .error
                .as_ref()
                .is_some_and(|e| e.code == v2::ErrorCode::RevisionConflict)
            {
                (ok, conf + 1)
            } else {
                (ok, conf)
            }
        });
        assert_eq!(ok_count, 1);
        assert_eq!(conflict_count, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn outpost_v2_mid_commit_crash_recovers_outcome_unknown_without_duplicate_pair() {
        let (dir, _ep_id, cfg, layout) = make_outpost_fixture();
        let inst_id = cfg.instance_id.to_string();

        // Phase 1: Write-ahead `running` intent persisted, SQLite pair write succeeds,
        // then process drops WITHOUT calling `record_outcome` (simulated crash).
        let (plan_id, op_id, rev0, dig0) = {
            let mut app = App::open_for_v2_test(&dir, cfg.clone());
            let mut coord = v2::OperationCoordinator::open(&dir);
            let rev0 = app.state_revision();
            let dig0 = app.config_digest();
            let now = v2::now_unix();
            let p = v2::PlanParams {
                actor_id: "op-crash".into(),
                session_id: "sess-crash".into(),
                action: v2::Action::FederationJoin,
                resource_id: None,
                if_revision: Some(rev0.clone()),
                if_digest: Some(dig0.clone()),
                idempotency_key: "idem-outpost-crash-1".into(),
                payload: serde_json::json!({
                    "origin": "https://hub.example.test:8443",
                    "hub_id": Uuid::new_v4().to_string(),
                    "invitation": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
                }),
            };
            let impact = app.v2_plan(p.action, None, &p.payload).unwrap();
            let plan = coord
                .create_plan(&p, &rev0, Some(&dig0), impact, now)
                .unwrap();
            let commit = v2::CommitParams {
                actor_id: "op-crash".into(),
                session_id: "sess-crash".into(),
                plan_id: plan.plan_id.clone(),
                idempotency_key: "idem-outpost-crash-1".into(),
                expected_revision: Some(rev0.clone()),
                expected_digest: Some(dig0.clone()),
                confirm: true,
            };
            let v2::CommitReady::Execute(ticket) = coord
                .prepare_commit(&commit, &rev0, Some(&dig0), now)
                .unwrap()
            else {
                panic!("expected execute");
            };
            // Domain write persists pair to SQLite; process dies before `record_outcome`!
            app.v2_execute_in_app(ticket.action, None, &ticket.payload)
                .await
                .unwrap();
            (plan.plan_id, ticket.operation_id.clone(), rev0, dig0)
        };

        // Phase 2: Service restarts -> `running` recovers to `outcome_unknown`,
        // retry replays `outcome_unknown` and NEVER creates a second pair.
        let shared = make_shared(&dir, cfg, layout);
        let get_resp = handle_v2(
            &shared,
            v2_req(
                &inst_id,
                v2::Method::OperationsGet,
                serde_json::json!({"id": op_id}),
            ),
        )
        .await;
        assert_eq!(get_resp.result.unwrap()["state"], "outcome_unknown");

        let retry_resp = handle_v2(
            &shared,
            v2_req(
                &inst_id,
                v2::Method::OperationsCommit,
                serde_json::json!({
                    "actor_id": "op-crash",
                    "session_id": "sess-crash",
                    "plan_id": plan_id,
                    "idempotency_key": "idem-outpost-crash-1",
                    "expected_revision": rev0,
                    "expected_digest": dig0,
                    "confirm": true
                }),
            ),
        )
        .await;
        let replayed = retry_resp.result.expect("idempotent replay");
        assert_eq!(replayed["operation_id"], op_id);
        assert_eq!(replayed["state"], "outcome_unknown");

        let pairs = shared
            .app
            .lock()
            .await
            .v2_read_sync(v2::Method::FederationPairs, &serde_json::json!({}))
            .unwrap();
        assert_eq!(pairs["total"], 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn outpost_v2_telemetry_reads_decoupled_from_business_revision() {
        let (dir, ep_id, cfg, layout) = make_outpost_fixture();
        let inst_id = cfg.instance_id.to_string();
        let shared = make_shared(&dir, cfg, layout);

        let rev_before = shared.app.lock().await.state_revision();
        let authz_a = Uuid::new_v4().to_string();
        let authz_b = Uuid::new_v4().to_string();
        let now_ts = (federation::now() / 60) * 60 - 30;
        {
            let mut store = shared.telemetry.lock().await;
            let key_a_up = SeriesKey {
                outpost_instance_id: inst_id.clone(),
                endpoint_id: ep_id.to_string(),
                protocol: "hysteria2".into(),
                authorization_id: authz_a.clone(),
                direction: Direction::Upload,
                counter_epoch: 1,
            };
            let key_b_up = SeriesKey {
                outpost_instance_id: inst_id.clone(),
                endpoint_id: ep_id.to_string(),
                protocol: "hysteria2".into(),
                authorization_id: authz_b.clone(),
                direction: Direction::Upload,
                counter_epoch: 1,
            };
            // Baseline + delta sample.
            store
                .ingest_local_sample(&key_a_up, 1_000, now_ts - 5, 0)
                .unwrap();
            store
                .ingest_local_sample(&key_a_up, 11_000, now_ts, 5_000)
                .unwrap();
            store
                .ingest_local_sample(&key_b_up, 500, now_ts - 5, 0)
                .unwrap();
            store
                .ingest_local_sample(&key_b_up, 5_500, now_ts, 5_000)
                .unwrap();
            store
                .record_event(TelemetryEvent {
                    id: "ev-test-1".into(),
                    ts: now_ts,
                    severity: "info".into(),
                    category: "telemetry".into(),
                    source: "test".into(),
                    title: "Test event".into(),
                    detail: None,
                    endpoint_id: Some(ep_id.to_string()),
                    pair_id: None,
                })
                .unwrap();

            // Grant-scoped export for authz_a strictly excludes authz_b.
            let mut allowed_ep = BTreeSet::new();
            allowed_ep.insert(ep_id.to_string());
            let mut allowed_a = BTreeSet::new();
            allowed_a.insert(authz_a.clone());
            let exported = store
                .export_for_grant(&allowed_ep, &allowed_a, 0, 100)
                .unwrap();
            assert_eq!(exported.len(), 1);
            assert_eq!(exported[0].authorization_id, authz_a);
            assert_eq!(exported[0].delta_bytes, 10_000);
        }

        // Business revision is untouched by telemetry writes.
        let rev_after = shared.app.lock().await.state_revision();
        assert_eq!(rev_before, rev_after);

        let caps = handle_v2(
            &shared,
            v2_req(
                &inst_id,
                v2::Method::TelemetryCapabilities,
                serde_json::json!({}),
            ),
        )
        .await
        .result
        .expect("telemetry.capabilities");
        assert_eq!(caps["supported"], true);
        assert_eq!(caps["role"], "outpost");
        assert_eq!(caps["direct_traffic_observable"], false);

        let snap = handle_v2(
            &shared,
            v2_req(
                &inst_id,
                v2::Method::TelemetrySnapshot,
                serde_json::json!({}),
            ),
        )
        .await
        .result
        .expect("telemetry.snapshot");
        assert_eq!(snap["totals_bytes"]["1h"]["upload"], 15_000);

        let series = handle_v2(
            &shared,
            v2_req(
                &inst_id,
                v2::Method::TelemetrySeries,
                serde_json::json!({ "resolution": "raw_5s", "authorization_id": authz_a }),
            ),
        )
        .await
        .result
        .expect("telemetry.series");
        assert!(!series["points"].as_array().unwrap().is_empty());

        let events = handle_v2(
            &shared,
            v2_req(
                &inst_id,
                v2::Method::TelemetryEvents,
                serde_json::json!({ "limit": 10 }),
            ),
        )
        .await
        .result
        .expect("telemetry.events");
        assert_eq!(events["total"], 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
