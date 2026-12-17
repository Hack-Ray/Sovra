use sovra_calls_sframe_experiment::relay::{cloudflare_tracks, local_routes};

#[test]
fn bounds_and_topology() {
    for size in [0, 1, 21] {
        assert!(local_routes(size, 0, 1, 0, 500).is_err());
    }
    assert!(local_routes(2, 0, 1, 0, 500).unwrap().is_empty());
    assert!(local_routes(3, 0, 3, 0, 500).is_err());
    assert!(local_routes(3, 3, 0, 0, 500).is_err());
}

#[test]
fn each_receiver_has_an_aggregate_budget_and_never_subscribes_to_itself() {
    // Speaker 0 and visible 1, 2. Receiver 2 is excluded.
    for (kbps, layer) in [(3000, 3), (1200, 2), (500, 1), (100, 0)] {
        let routes = local_routes(20, 2, 0, 0b110, kbps).unwrap();
        let mut expected = vec![0; 20];
        expected[..2].fill(1 | (1 << layer));
        assert_eq!(routes, expected);
    }
}

#[test]
fn managed_subscription_selects_the_same_remote_tracks() {
    let tracks = cloudflare_tracks(5, 2, 0, 0b110, 500).unwrap();
    assert_eq!(tracks.len(), 2);
    assert_eq!(tracks[0].publisher, 0);
    assert_eq!(tracks[1].publisher, 1);
    assert!(tracks.iter().all(|s| s.preferred_rid == Some("q")));
    assert_eq!(
        cloudflare_tracks(3, 1, 0, 1, 600).unwrap()[0].preferred_rid,
        Some("h")
    );
    assert_eq!(
        cloudflare_tracks(3, 1, 0, 1, 1000).unwrap()[0].preferred_rid,
        Some("f")
    );
}
