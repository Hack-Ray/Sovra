use sframe::{
    error::SframeError, frame::EncryptedFrame, header::SframeHeader, key::DecryptionKey,
    CipherSuite,
};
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
fn old_key_fails_authentication_with_an_unchanged_or_rotated_kid() {
    let old_kid = 1;
    let old_key = [0x42; 16];
    let new_key = [0x24; 16];
    let input = b"synthetic frame with the new fixture key";
    let mut before_rotation = SFrameSender::new(old_kid, &old_key).unwrap();
    let before_rotation = before_rotation.encrypt(input).unwrap();
    assert_eq!(
        SFrameReceiver::new(old_kid, &old_key)
            .unwrap()
            .decrypt(&before_rotation)
            .unwrap(),
        input
    );

    for frame_kid in [old_kid, 2] {
        let mut sender = SFrameSender::new(frame_kid, &new_key).unwrap();
        let ciphertext = sender.encrypt(input).unwrap();
        let parsed = EncryptedFrame::try_new(&ciphertext).unwrap();
        assert_eq!(parsed.header().key_id(), u64::from(frame_kid));
        let old_key_at_frame_kid = DecryptionKey::derive_from(
            CipherSuite::AesGcm128Sha256,
            u64::from(frame_kid),
            &old_key,
        )
        .unwrap();

        assert!(matches!(
            parsed.decrypt(&old_key_at_frame_kid),
            Err(SframeError::DecryptionFailure)
        ));
        assert_eq!(
            SFrameReceiver::new(frame_kid, &old_key)
                .unwrap()
                .decrypt(&ciphertext),
            Err("SFrame authentication failed".to_owned())
        );
        assert_eq!(
            SFrameReceiver::new(frame_kid, &new_key)
                .unwrap()
                .decrypt(&ciphertext)
                .unwrap(),
            input
        );
    }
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
