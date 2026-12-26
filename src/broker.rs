//! Tokens, permissions and the request/reply protocol.
use crate::{ads::{Region, CLIENT, SERVER}, Env, Error, Store};
use chacha20poly1305::aead::{rand_core::RngCore, OsRng};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

// Lives in the encrypted store, so permissions cannot be edited without the key.
const TOKENS: &str = "_tokens";
const MAX_REQUEST: usize = 4096;
const TIMEOUT: Duration = Duration::from_secs(3);

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn random_hex<const N: usize>() -> String {
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    hex(&b)
}

fn tokens(store: &Store) -> Result<Env, Error> {
    match store.get(TOKENS) {
        Err(Error::NotFound) => Ok(Env::new()),
        other => other,
    }
}

/// Returns the token. Only its hash is stored.
pub fn create_token(store: &Store, groups: &[&str]) -> Result<String, Error> {
    let token = random_hex::<32>();
    let mut all = tokens(store)?;
    all.insert(hex(&Sha256::digest(&token)), groups.join(","));
    store.put(TOKENS, &all)?;
    Ok(token)
}

pub fn revoke_token(store: &Store, token: &str) -> Result<bool, Error> {
    let mut all = tokens(store)?;
    let found = all.remove(&hex(&Sha256::digest(token))).is_some();
    store.put(TOKENS, &all)?;
    Ok(found)
}

fn error(code: &str) -> Value {
    json!({ "version": 1, "status": "ERROR", "code": code })
}

/// Answers one request. Reads the store every time, so revocation is immediate.
pub fn handle(store: &Store, request: &[u8]) -> Value {
    if request.len() > MAX_REQUEST {
        return error("INVALID_REQUEST");
    }
    let Ok(req) = serde_json::from_slice::<Value>(request) else { return error("INVALID_REQUEST") };
    let (Some(1), Some(token), Some(groups)) =
        (req["version"].as_u64(), req["token"].as_str(), req["groups"].as_array())
    else {
        return error("INVALID_REQUEST");
    };
    let Ok(all) = tokens(store) else { return error("STORAGE_ERROR") };
    let Some(allowed) = all.get(&hex(&Sha256::digest(token))) else { return error("ACCESS_DENIED") };

    let mut granted = serde_json::Map::new();
    let mut denied = Vec::new();
    for group in groups {
        let Some(group) = group.as_str() else { return error("INVALID_REQUEST") };
        if !allowed.split(',').any(|a| a == group) {
            denied.push(group);
            continue;
        }
        match store.get(group) {
            Ok(env) => { granted.insert(group.into(), json!(env)); }
            Err(Error::NotFound) => denied.push(group),
            Err(_) => return error("STORAGE_ERROR"),
        }
    }
    json!({ "version": 1, "status": "OK", "granted": granted, "denied": denied })
}

/// Serves until `running` returns false.
pub fn serve(store: &Store, region: &Region, running: impl Fn() -> bool) {
    let mut unclaimed: Vec<(String, Instant)> = Vec::new();
    while running() {
        // Remove replies nobody collected, so secrets do not sit in the mailbox.
        unclaimed.retain(|(id, sent)| {
            let expired = sent.elapsed() > TIMEOUT;
            if expired { region.receive_key(id, "reply"); }
            !expired
        });
        let Some(msg) = region.receive_for(SERVER) else {
            std::thread::sleep(Duration::from_millis(2));
            continue;
        };
        let reply = handle(store, &msg.value).to_string();
        match region.send(CLIENT, SERVER, "reply", &msg.key, reply.as_bytes()) {
            Ok(()) => unclaimed.push((msg.key, Instant::now())),
            Err(e) => eprintln!("could not send reply: ADS error {e}"),
        }
    }
    for (id, _) in unclaimed {
        region.receive_key(&id, "reply");
    }
}

/// Client side: send one request and wait for the matching reply.
pub fn request(region: &Region, token: &str, groups: &[&str]) -> Result<String, String> {
    let id = random_hex::<16>();
    let body = json!({ "version": 1, "token": token, "groups": groups }).to_string();
    region.send(SERVER, CLIENT, "call", &id, body.as_bytes()).map_err(|e| format!("ADS error {e}"))?;
    let start = Instant::now();
    while start.elapsed() < TIMEOUT {
        if let Some(reply) = region.receive_key(&id, "reply") {
            return String::from_utf8(reply.value).map_err(|e| e.to_string());
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    region.receive_key(&id, "call"); // do not leave the token behind
    Err("timed out waiting for SINEV".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grants_only_permitted_groups_until_revoked() {
        let dir = std::env::temp_dir().join(format!("sinev-broker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(dir, &[1; 32]).unwrap();
        let env = Env::from([("K".into(), "v".into())]);
        store.put("database", &env).unwrap();
        store.put("production", &env).unwrap();
        let token = create_token(&store, &["database"]).unwrap();
        let req = json!({"version":1,"token":token,"groups":["database","production","nope"]}).to_string();

        let reply = handle(&store, req.as_bytes());
        assert_eq!(reply["granted"], json!({"database":{"K":"v"}}));
        assert_eq!(reply["denied"], json!(["production", "nope"]));

        assert!(revoke_token(&store, &token).unwrap());
        assert_eq!(handle(&store, req.as_bytes())["code"], "ACCESS_DENIED");
    }
}
