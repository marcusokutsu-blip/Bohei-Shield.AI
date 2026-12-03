//! Shakujo verifies a BS.AI capability and applies an effect.
//! It does not implement the pipeline, and it never sees `bsai_master.key`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeSet;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claims {
    pub agent_id: String,
    pub lane: u16,
    pub generation: u64,
    pub expiry: u64,
    pub caps: String,
}

#[derive(Debug)]
pub enum EffectError {
    Malformed,
    Mac,
    Generation,
    Actor,
    Persist,
    Refused,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Action {
    pub op: String,
    pub resource: String,
    pub actor_id: String,
}

#[derive(Debug, Default)]
pub struct Effector {
    pub expected_generation: u64,
    pub cap_key: Vec<u8>,
    pub effects: Vec<String>,
    pub locks: BTreeSet<String>,
    pub isolated: BTreeSet<String>,
}

impl Effector {
    pub fn verify(&self, token: &str) -> Result<Claims, EffectError> {
        let (body, mac) = token.split_once('.').ok_or(EffectError::Malformed)?;
        let raw = URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| EffectError::Malformed)?;
        let got = URL_SAFE_NO_PAD
            .decode(mac)
            .map_err(|_| EffectError::Malformed)?;
        let mut hasher = HmacSha256::new_from_slice(&self.cap_key).map_err(|_| EffectError::Mac)?;
        hasher.update(&raw);
        hasher
            .verify_slice(&got)
            .map_err(|_| EffectError::Mac)?;
        parse_claims(&raw, self.expected_generation)
    }

    pub fn perform(&mut self, action: &Action, token: &str) -> Result<&'static str, EffectError> {
        let claims = self.verify(token)?;
        if claims.agent_id != action.actor_id {
            return Err(EffectError::Actor);
        }
        if action.op == "persist" && !claims.caps.split(',').any(|p| p == "persist_spillway=1") {
            return Err(EffectError::Persist);
        }
        self.effects.push(format!("{}:{}", action.op, action.resource));
        let kind = match action.op.as_str() {
            "sibling" => "send",
            "persist" => "open",
            _ => "call",
        };
        Ok(kind)
    }

    pub fn lock_path(&mut self, resource: &str) -> Result<(), EffectError> {
        if resource.is_empty() || resource == "*" {
            return Err(EffectError::Refused);
        }
        self.locks.insert(resource.to_string());
        Ok(())
    }

    pub fn isolate(&mut self, node_id: &str) -> Result<(), EffectError> {
        if node_id.is_empty() {
            return Err(EffectError::Refused);
        }
        self.isolated.insert(node_id.to_string());
        Ok(())
    }
}

fn parse_claims(raw: &[u8], expected_generation: u64) -> Result<Claims, EffectError> {
    let text = std::str::from_utf8(raw).map_err(|_| EffectError::Malformed)?;
    let mut parts = text.split('|');
    let prefix = parts.next().ok_or(EffectError::Malformed)?;
    let agent_id = parts.next().ok_or(EffectError::Malformed)?.to_string();
    let lane: u16 = parts
        .next()
        .ok_or(EffectError::Malformed)?
        .parse()
        .map_err(|_| EffectError::Malformed)?;
    let generation: u64 = parts
        .next()
        .ok_or(EffectError::Malformed)?
        .parse()
        .map_err(|_| EffectError::Malformed)?;
    let expiry: u64 = parts
        .next()
        .ok_or(EffectError::Malformed)?
        .parse()
        .map_err(|_| EffectError::Malformed)?;
    let caps = parts.next().ok_or(EffectError::Malformed)?.to_string();
    if parts.next().is_some() || prefix != "bsai-cap-v1" {
        return Err(EffectError::Malformed);
    }
    if generation != expected_generation {
        return Err(EffectError::Generation);
    }
    Ok(Claims {
        agent_id,
        lane,
        generation,
        expiry,
        caps,
    })
}

#[derive(Debug, Deserialize)]
struct Request {
    cmd: String,
    token: Option<String>,
    resource: Option<String>,
    node_id: Option<String>,
    action: Option<Action>,
}

#[derive(Debug, Serialize)]
struct Response {
    ok: bool,
    kind: Option<String>,
    error: Option<String>,
}

pub fn handle_line(effector: &mut Effector, line: &str) -> String {
    let req: Request = match serde_json::from_str(line) {
        Ok(req) => req,
        Err(_) => {
            return serde_json::to_string(&Response {
                ok: false,
                kind: None,
                error: Some("malformed".into()),
            })
            .unwrap()
        }
    };
    let result = match req.cmd.as_str() {
        "lock" => effector
            .lock_path(req.resource.unwrap_or_default().as_str())
            .map(|_| "lock"),
        "isolate" => effector
            .isolate(req.node_id.unwrap_or_default().as_str())
            .map(|_| "isolate"),
        "call" | "send" | "open" => {
            let action = req.action.ok_or(EffectError::Malformed);
            let token = req.token.ok_or(EffectError::Malformed);
            match (action, token) {
                (Ok(action), Ok(token)) => effector.perform(&action, &token),
                _ => Err(EffectError::Malformed),
            }
        }
        _ => Err(EffectError::Refused),
    };
    let response = match result {
        Ok(kind) => Response {
            ok: true,
            kind: Some(kind.into()),
            error: None,
        },
        Err(err) => Response {
            ok: false,
            kind: None,
            error: Some(format!("{err:?}").to_lowercase()),
        },
    };
    serde_json::to_string(&response).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "YnNhaS1jYXAtdjF8c2NyaWJlfDJ8MXwwfHBlcnNpc3Rfc3BpbGx3YXk9MSxyZWFkX3ZhdWx0cz0x.WECFtcc1yCENtvlEMRTkkwSk60FJFsMjhUJvKSwYIng";

    fn effector() -> Effector {
        Effector {
            expected_generation: 1,
            cap_key: vec![b'k'; 32],
            ..Effector::default()
        }
    }

    #[test]
    fn accepts_python_token_and_rejects_a_forged_mac() {
        let mut fx = effector();
        let action = Action {
            op: "query".into(),
            resource: "".into(),
            actor_id: "scribe".into(),
        };
        assert_eq!(fx.perform(&action, TOKEN).unwrap(), "call");
        let forged = TOKEN.replace('W', "V");
        assert!(fx.perform(&action, &forged).is_err());
    }

    #[test]
    fn persist_requires_the_cap_bit() {
        let mut fx = effector();
        let action = Action {
            op: "persist".into(),
            resource: "notes.txt".into(),
            actor_id: "scribe".into(),
        };
        assert_eq!(fx.perform(&action, TOKEN).unwrap(), "open");
        fx.expected_generation = 2;
        assert!(matches!(
            fx.perform(&action, TOKEN),
            Err(EffectError::Generation)
        ));
    }

    #[test]
    fn refuses_wildcard_lock() {
        let mut fx = effector();
        assert!(fx.lock_path("*").is_err());
        assert!(fx.lock_path("state/weights.bin").is_ok());
    }
}
