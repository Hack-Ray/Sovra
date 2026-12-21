//! Empty RFC 8030 POST with RFC 8292 authentication. No subscription
//! encryption keys are required. curl reads sensitive options only on stdin.
use base64ct::{Base64UrlUnpadded as B64, Encoding};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use std::{
    env,
    io::Write,
    process::{Command, Stdio},
};

pub struct Vapid {
    signer: SigningKey,
    contact: String,
}

// Exact HTTPS origins only. Neither userinfo, custom ports, curl config
// syntax, arbitrary hosts nor redirects may receive a signed request.
pub(super) fn origin(endpoint: &str) -> Option<&str> {
    let (host, path) = endpoint.strip_prefix("https://")?.split_once('/')?;
    if !matches!(
        host,
        "fcm.googleapis.com" | "updates.push.services.mozilla.com" | "web.push.apple.com"
    ) || path.is_empty()
        || endpoint.len() > 4096
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~:/?=+%&".contains(&b))
    {
        return None;
    }
    Some(&endpoint[..8 + host.len()])
}

impl Vapid {
    pub fn from_env() -> Result<Option<Self>, &'static str> {
        let names = [
            "SOVRA_VAPID_PRIVATE_KEY",
            "SOVRA_VAPID_PUBLIC_KEY",
            "SOVRA_VAPID_SUBJECT",
        ];
        let vars = names.map(env::var_os);
        if vars.iter().all(Option::is_none) {
            return Ok(None);
        }
        let error = "invalid VAPID configuration";
        let [Some(private), Some(public), Some(subject)] = vars.map(|v| v?.into_string().ok())
        else {
            return Err(error);
        };
        let bytes = B64::decode_vec(&private).map_err(|_| error)?;
        let signer = SigningKey::from_slice(&bytes).map_err(|_| error)?;
        if bytes.len() != 32
            || public != public_key(&signer)
            || !subject.starts_with("mailto:")
            || !subject.contains('@')
        {
            return Err(error);
        }
        Ok(Some(Self {
            signer,
            contact: subject,
        }))
    }

    fn request(&self, endpoint: &str, now: u64) -> Option<String> {
        let audience = origin(endpoint)?;
        let claims =
            serde_json::json!({"aud":audience, "exp":now.checked_add(3600)?, "sub":self.contact});
        let input = format!(
            "{}.{}",
            B64::encode_string(br#"{"typ":"JWT","alg":"ES256"}"#),
            B64::encode_string(claims.to_string().as_bytes())
        );
        let signature: Signature = self.signer.try_sign(input.as_bytes()).ok()?;
        let token = format!("{}.{}", input, B64::encode_string(&signature.to_bytes()));
        let key = public_key(&self.signer);
        Some(format!("url = \"{endpoint}\"\nheader = \"Authorization: vapid t={token}, k={key}\"\nheader = \"TTL: 86400\"\nheader = \"Content-Length: 0\"\n"))
    }

    pub(super) fn send(&self, endpoint: &str, now: u64) -> Option<(u16, u64)> {
        let request = self.request(endpoint, now)?;
        let mut child = Command::new("curl")
            .env_clear()
            .env("PATH", env::var_os("PATH")?)
            .args([
                "--disable",
                "--silent",
                "--globoff",
                "--proto",
                "=https",
                "--max-time",
                "8",
                "--request",
                "POST",
                "--output",
                "/dev/null",
                "--write-out",
                "%{http_code}\n%header{retry-after}",
                "--config",
                "-",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let written = child.stdin.take()?.write_all(request.as_bytes());
        let output = child.wait_with_output().ok()?;
        written.ok()?;
        if !output.status.success() {
            return None;
        }
        parse_response(&output.stdout, now)
    }
}

fn parse_response(output: &[u8], now: u64) -> Option<(u16, u64)> {
    let (status, retry_after) = std::str::from_utf8(output).ok()?.split_once('\n')?;
    let retry_after = retry_after.trim();
    let delay = retry_after
        .parse()
        .ok()
        .or_else(|| {
            httpdate::parse_http_date(retry_after)
                .ok()?
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|time| time.as_secs().saturating_sub(now))
        })
        .unwrap_or(0);
    Some((status.parse().ok()?, delay))
}

fn public_key(signer: &SigningKey) -> String {
    B64::encode_string(signer.verifying_key().to_encoded_point(false).as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Verifier;

    #[test]
    fn parses_retry_after_delta_and_http_date() {
        assert_eq!(parse_response(b"429\n90", 0), Some((429, 90)));
        assert_eq!(
            parse_response(b"503\nThu, 01 Jan 1970 00:01:30 GMT", 10),
            Some((503, 80))
        );
    }

    #[test]
    fn signed_request_has_no_payload_or_device_claims() {
        let vapid = Vapid {
            signer: SigningKey::from_slice(&[1; 32]).unwrap(),
            contact: "mailto:test@example.org".into(),
        };
        let request = vapid
            .request("https://fcm.googleapis.com/send/test", 100)
            .unwrap();
        assert!(request.contains("TTL: 86400"));
        assert!(request.lines().count() == 4 && request.contains("Content-Length: 0"));
        let token = request
            .split_once("vapid t=")
            .unwrap()
            .1
            .split_once(',')
            .unwrap()
            .0;
        let (input, signature) = token.rsplit_once('.').unwrap();
        let signature = Signature::from_slice(&B64::decode_vec(signature).unwrap()).unwrap();
        assert!(vapid
            .signer
            .verifying_key()
            .verify(input.as_bytes(), &signature)
            .is_ok());
        let claims = B64::decode_vec(input.split_once('.').unwrap().1).unwrap();
        let claims: serde_json::Value = serde_json::from_slice(&claims).unwrap();
        assert!(
            claims
                == serde_json::json!({"aud":"https://fcm.googleapis.com","exp":3700,"sub":"mailto:test@example.org"})
        );
        assert!(origin("https://fcm.googleapis.com@localhost/test").is_none());
        assert!(origin("https://fcm.googleapis.com/test\n").is_none());
    }
}
