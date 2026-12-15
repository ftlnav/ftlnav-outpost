use super::*;

fn state() -> (Pair, SyncResponse, BTreeMap<Uuid, Protocol>) {
    let [hub_id, outpost_id, pair_id, endpoint_id, grant_id, authz_id] =
        std::array::from_fn(|_| Uuid::new_v4());
    let instant = now();
    let mut pair = Pair::new(
        "https://hub.example.test".into(),
        hub_id,
        token().unwrap(),
        None,
    )
    .unwrap();
    pair.accept_status(
        outpost_id,
        PairStatus {
            version: VERSION,
            hub_id,
            outpost_id,
            pair_id,
            status: PairState::Accepted,
            comparison_code: "123456".into(),
            pending_until: instant + 30,
            hub_approved: true,
            grant_confirmed: true,
        },
    )
    .unwrap();
    pair.grant = Some(Grant {
        grant_id,
        pair_id,
        revision: 1,
        allowed_endpoint_ids: vec![endpoint_id],
        max_authorizations: 1,
        expires_at: instant + 180,
        enabled: true,
    });
    let response = SyncResponse {
        version: VERSION,
        hub_id,
        outpost_id,
        pair_id,
        relationship: PairState::Active,
        desired_revision: 1,
        server_time: instant,
        valid_until: instant + 30,
        desired: vec![DesiredAuthorization {
            authz_id,
            grant_id,
            endpoint_id,
            state: DesiredState::Active,
            generation: 1,
            expires_at: instant + 120,
        }],
    };
    (
        pair,
        response,
        BTreeMap::from([(endpoint_id, Protocol::Hysteria2)]),
    )
}

#[test]
fn transport_freshness_never_renews_a_lease() {
    let (mut pair, mut response, catalog) = state();
    let id = response.desired[0].authz_id;
    pair.accept_sync(response.outpost_id, response.clone(), &catalog, 10)
        .unwrap();
    let expiry = pair.entries[&id].expiry;
    let credential = pair.entries[&id].credential.clone();
    response.server_time += 1;
    response.valid_until += 1;
    pair.accept_sync(response.outpost_id, response, &catalog, 10)
        .unwrap();
    assert_eq!(pair.entries[&id].expiry, expiry);
    assert_eq!(pair.entries[&id].credential, credential);
}

#[test]
fn reject_rollback_and_preserve_tombstones_across_restore() {
    let (mut pair, mut response, catalog) = state();
    let active = response.clone();
    let id = response.desired[0].authz_id;
    pair.accept_sync(response.outpost_id, active.clone(), &catalog, 60)
        .unwrap();
    response.desired_revision += 1;
    response.desired[0].state = DesiredState::Revoked;
    pair.accept_sync(response.outpost_id, response, &catalog, 60)
        .unwrap();
    assert!(pair.entries[&id].terminal && pair.entries[&id].credential.is_none());
    assert!(
        pair.accept_sync(active.outpost_id, active.clone(), &catalog, 60)
            .is_err()
    );
    pair.clear_unverified_state();
    assert!(
        pair.accept_sync(active.outpost_id, active, &catalog, 60)
            .is_err()
    );
}
