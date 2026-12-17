//! Experimental subscriptions. No media, secrets or vendor credentials.
use sovra_ports::server::{MediaRelay, VideoLayer};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;

fn plan<R: MediaRelay>(
    relay: R,
    participants: u8,
    receiver: u8,
    speaker: u8,
    visible: u32,
    kbps: u32,
) -> Result<Vec<R::Subscription>, String> {
    if !(2..=20).contains(&participants) || receiver >= participants || speaker >= participants {
        return Err("Invalid meeting roster".into());
    }
    if participants == 2 {
        return Ok(Vec::new());
    }
    let selected = (visible | (1 << speaker)) & ((1 << participants) - 1) & !(1 << receiver);
    // Per publisher: reserve 32 kbps for Opus, then 160 / 460 / 960 for VP8.
    let video = match kbps / selected.count_ones().max(1) {
        992.. => Some(VideoLayer::High),
        492.. => Some(VideoLayer::Medium),
        192.. => Some(VideoLayer::Low),
        _ => None,
    };
    Ok((0..participants)
        .filter(|id| selected & (1 << id) != 0)
        .map(|id| relay.subscribe(id, video))
        .collect())
}

struct Local;

impl MediaRelay for Local {
    type Subscription = (u8, u8);
    fn subscribe(&self, publisher: u8, video: Option<VideoLayer>) -> Self::Subscription {
        let mask = match video {
            None => 0,
            Some(VideoLayer::Low) => 2,
            Some(VideoLayer::Medium) => 4,
            Some(VideoLayer::High) => 8,
        };
        (publisher, mask | 1)
    }
}

/// One bit per publisher track (Opus, low, medium, high). Empty for P2P.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn local_routes(
    participants: u8,
    receiver: u8,
    speaker: u8,
    visible: u32,
    kbps: u32,
) -> Result<Vec<u8>, String> {
    let subscriptions = plan(Local, participants, receiver, speaker, visible, kbps)?;
    if participants == 2 {
        return Ok(Vec::new());
    }
    let mut routes = vec![0; participants.into()];
    for (id, tracks) in subscriptions {
        routes[id as usize] = tracks;
    }
    Ok(routes)
}

/// Offline plan for Cloudflare Realtime. Map the publisher to a remote session.
/// Always subscribe to audio. Omit the camera when preferred_rid is None.
pub struct RemoteTracks {
    pub publisher: u8,
    pub preferred_rid: Option<&'static str>,
}

struct Cloudflare;

impl MediaRelay for Cloudflare {
    type Subscription = RemoteTracks;
    fn subscribe(&self, publisher: u8, video: Option<VideoLayer>) -> Self::Subscription {
        RemoteTracks {
            publisher,
            preferred_rid: video.map(|layer| match layer {
                VideoLayer::Low => "q",
                VideoLayer::Medium => "h",
                VideoLayer::High => "f",
            }),
        }
    }
}

pub fn cloudflare_tracks(
    participants: u8,
    receiver: u8,
    speaker: u8,
    visible: u32,
    kbps: u32,
) -> Result<Vec<RemoteTracks>, String> {
    plan(Cloudflare, participants, receiver, speaker, visible, kbps)
}
