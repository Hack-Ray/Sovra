use sframe::header::SframeHeader;
use sovra_calls_sframe_experiment::{SFrameReceiver, SFrameSender};

#[test]
fn frame_round_trip_requires_authentication() {
    let key = [0x42; 16];
    let input = b"synthetic encoded frame";
    let mut sender = SFrameSender::new(1, &key).unwrap();
    let receiver = SFrameReceiver::new(1, &key).unwrap();
    let ciphertext = sender.encrypt(input).unwrap();
    assert_ne!(ciphertext, input);
    let mut corrupted = ciphertext.clone();
    *corrupted.last_mut().unwrap() ^= 1;
    assert!(receiver.decrypt(&corrupted).is_err());
    assert_eq!(receiver.decrypt(&ciphertext).unwrap(), input);
}

#[test]
fn a_receiver_without_the_new_fixture_key_cannot_open_a_new_epoch_frame() {
    let old = [0x42; 16];
    let next = [0x24; 16];
    let departed = SFrameReceiver::new(1, &old).unwrap();
    let mut sender = SFrameSender::new(2, &next).unwrap();
    let remaining = SFrameReceiver::new(2, &next).unwrap();
    let input = b"synthetic frame after an out-of-band key change";
    let ciphertext = sender.encrypt(input).unwrap();
    assert!(departed.decrypt(&ciphertext).is_err());
    assert_eq!(remaining.decrypt(&ciphertext).unwrap(), input);
}

#[test]
fn individual_send_contexts_advance_counters_and_isolate_tracks() {
    let audio_key = [0x86; 32];
    let video_key = [0xf1; 32];
    let input = b"identical synthetic input to both tracks";
    let mut audio = SFrameSender::new(1, &audio_key).unwrap();
    let mut video = SFrameSender::new(2, &video_key).unwrap();
    let audio_receiver = SFrameReceiver::new(1, &audio_key).unwrap();
    let video_receiver = SFrameReceiver::new(2, &video_key).unwrap();
    let different_key_same_id = SFrameReceiver::new(1, &video_key).unwrap();

    for counter in 0..3 {
        let encrypted_audio = audio.encrypt(input).unwrap();
        let encrypted_video = video.encrypt(input).unwrap();
        let audio_header = SframeHeader::deserialize(&encrypted_audio).unwrap();
        let video_header = SframeHeader::deserialize(&encrypted_video).unwrap();

        assert_eq!(
            (audio_header.key_id(), audio_header.counter()),
            (1, counter)
        );
        assert_eq!(
            (video_header.key_id(), video_header.counter()),
            (2, counter)
        );
        assert_eq!(audio_receiver.decrypt(&encrypted_audio).unwrap(), input);
        assert_eq!(video_receiver.decrypt(&encrypted_video).unwrap(), input);
        assert!(video_receiver.decrypt(&encrypted_audio).is_err());
        assert!(different_key_same_id.decrypt(&encrypted_audio).is_err());
    }
}
