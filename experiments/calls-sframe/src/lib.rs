pub mod relay;

use sframe::{
    frame::{EncryptedFrame, MediaFrame, MonotonicCounter},
    key::{DecryptionKey, EncryptionKey},
    CipherSuite,
};

#[cfg(target_arch = "wasm32")]
use {getrandom as _, wasm_bindgen::prelude::*};

const SUITE: CipherSuite = CipherSuite::AesGcm128Sha256;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub struct SFrameSender {
    counter: MonotonicCounter,
    key: EncryptionKey,
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
impl SFrameSender {
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen(constructor))]
    pub fn new(key_id: u32, base_key: &[u8]) -> Result<SFrameSender, String> {
        let key = EncryptionKey::derive_from(SUITE, u64::from(key_id), base_key)
            .map_err(|_| "SFrame send key rejected".to_owned())?;
        Ok(Self {
            counter: MonotonicCounter::default(),
            key,
        })
    }

    pub fn encrypt(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        let frame = MediaFrame::try_new(&mut self.counter, data)
            .and_then(|frame| frame.encrypt(&self.key))
            .map_err(|_| "SFrame encryption failed".to_owned())?;
        Ok(frame.as_ref().to_vec())
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub struct SFrameReceiver {
    key: DecryptionKey,
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
impl SFrameReceiver {
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen(constructor))]
    pub fn new(key_id: u32, base_key: &[u8]) -> Result<SFrameReceiver, String> {
        let key = DecryptionKey::derive_from(SUITE, u64::from(key_id), base_key)
            .map_err(|_| "SFrame receive key rejected".to_owned())?;
        Ok(Self { key })
    }

    pub fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>, String> {
        let frame = EncryptedFrame::try_new(data)
            .and_then(|frame| frame.decrypt(&self.key))
            .map_err(|_| "SFrame authentication failed".to_owned())?;
        Ok(frame.payload().to_vec())
    }
}
