//! A project's own signing keys: tokens its backend signs for users who live in its own system
//! (feedback 16.1), accepted beside the tokens our project secret signs.
//!
//! What a token signed with one of them must be:
//!  - **asymmetric**: RS256, ES256 (P-256) or EdDSA (Ed25519). An HS* token is only ever checked
//!    against the project's own secret (`jwt.rs`), never against these keys, so the shared
//!    secret stays ours;
//!  - **signed by a key the project registered**: a static JWKS, the keys at a JWKS URL, or both.
//!    A `kid` in the header picks the key; without one, every key of the right type is tried;
//!  - **dated**: `exp` is required and in the future; an `nbf` in the future is refused;
//!  - **for this project**: `iss` and `aud` are checked when the project configured them;
//!  - **a client role**: `role` is `snout_member` / `authenticated` or `snout_app` / `anon`.
//!    Never the server role or any other: these keys reach policies as a user, nothing more.
//!
//! The claims come back exactly as `jwt::verify` returns ours (`exp`, `iat` and `nbf` rounded),
//! so `snout_identity.claims()` and the role read them the same way.
//!
//! **The JWKS URL** is fetched over HTTPS with a 3 second timeout and cached for 10 minutes. A
//! token naming a `kid` the cache does not hold fetches again, at most once every 30 seconds,
//! so a stream of made-up `kid`s costs one fetch per half minute. A failed fetch keeps the keys
//! already held. A connection waits for at most one fetch, never longer than the timeout.
//! The address is checked before the fetch: a name that resolves to a private, loopback,
//! link-local or otherwise non-public address is refused, and the connection is made to the
//! checked address, so a name cannot be pointed somewhere else between the check and the fetch.
//! No redirects are followed and an answer over 64 KiB is refused.

use std::net::{IpAddr, SocketAddr};
use std::sync::RwLock;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::jwt::TokenError;

/// The algorithms these keys sign with. Anything else is our secret's business (`jwt.rs`).
pub const ALGORITHMS: [&str; 3] = ["RS256", "ES256", "EdDSA"];

/// The roles a token signed with the project's own key may carry: a signed-in user or the app.
pub const CLIENT_ROLES: [&str; 4] = ["snout_member", "authenticated", "snout_app", "anon"];

/// How long fetched keys are used before they are fetched again.
pub const REFRESH_AFTER: Duration = Duration::from_secs(600);
/// The least time between two fetches, whatever the tokens say.
pub const MIN_FETCH_GAP: Duration = Duration::from_secs(30);
/// The longest a fetch may take, connection included.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(3);
/// The largest JWKS answer read.
pub const MAX_JWKS_BYTES: usize = 64 * 1024;
/// The most keys taken from one JWKS.
pub const MAX_KEYS: usize = 20;

/// What a project registered, as the agent sends it and the metadata database keeps it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeysConfig {
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub jwks_url: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub jwks: Option<Value>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub issuer: Option<String>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub audience: Option<String>,
}

/// One public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
	pub kid: Option<String>,
	pub kind: KeyKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyKind {
	/// Modulus and exponent, big-endian.
	Rsa {
		n: Vec<u8>,
		e: Vec<u8>,
	},
	/// The uncompressed point, `04 || x || y`.
	P256(Vec<u8>),
	Ed25519(Vec<u8>),
}

impl KeyKind {
	fn signs(&self, alg: &str) -> bool {
		matches!(
			(self, alg),
			(KeyKind::Rsa { .. }, "RS256")
				| (KeyKind::P256(_), "ES256")
				| (KeyKind::Ed25519(_), "EdDSA")
		)
	}

	fn verify(&self, message: &[u8], sig: &[u8]) -> bool {
		match self {
			KeyKind::Rsa { n, e } => signature::RsaPublicKeyComponents { n, e }
				.verify(&signature::RSA_PKCS1_2048_8192_SHA256, message, sig)
				.is_ok(),
			KeyKind::P256(point) => {
				signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
					.verify(message, sig)
					.is_ok()
			}
			KeyKind::Ed25519(x) => signature::UnparsedPublicKey::new(&signature::ED25519, x)
				.verify(message, sig)
				.is_ok(),
		}
	}
}

/// The public signing keys of a JWKS. A private key (`d` and friends), a symmetric one, an
/// encryption key or one whose `alg` names something else is left out, never an error: a JWKS
/// endpoint may publish keys for other uses beside the ones that sign.
pub fn parse_jwks(jwks: &Value) -> Vec<Key> {
	let mut out = Vec::new();
	for k in jwks
		.get("keys")
		.and_then(Value::as_array)
		.into_iter()
		.flatten()
	{
		if out.len() >= MAX_KEYS {
			break;
		}
		let s = |f: &str| k.get(f).and_then(Value::as_str);
		let b = |f: &str| s(f).and_then(|v| URL_SAFE_NO_PAD.decode(v.trim_end_matches('=')).ok());
		if ["d", "p", "q", "dp", "dq", "qi", "k"]
			.iter()
			.any(|f| k.get(*f).is_some())
		{
			continue;
		}
		if s("use").is_some_and(|u| u != "sig") {
			continue;
		}
		let kind = match (s("kty"), s("crv")) {
			(Some("RSA"), _) => match (b("n"), b("e")) {
				// RS256 with fewer than 2048 bits is refused by ring anyway; refuse it here so
				// the key is not listed as usable.
				(Some(n), Some(e)) if n.len() >= 256 => KeyKind::Rsa { n, e },
				_ => continue,
			},
			(Some("EC"), Some("P-256")) => match (b("x"), b("y")) {
				(Some(x), Some(y)) if x.len() == 32 && y.len() == 32 => {
					let mut p = vec![0x04];
					p.extend(x);
					p.extend(y);
					KeyKind::P256(p)
				}
				_ => continue,
			},
			(Some("OKP"), Some("Ed25519")) => match b("x") {
				Some(x) if x.len() == 32 => KeyKind::Ed25519(x),
				_ => continue,
			},
			_ => continue,
		};
		if let Some(alg) = s("alg")
			&& !kind.signs(alg)
		{
			continue;
		}
		out.push(Key {
			kid: s("kid").map(str::to_string),
			kind,
		});
	}
	out
}

/// Is a registration usable: an https URL or a JWKS with at least one signing key, and short
/// strings. The reason when it is not.
pub fn check_config(config: &KeysConfig) -> Result<(), String> {
	if config.jwks_url.is_none() && config.jwks.is_none() {
		return Err("external_keys needs a jwks_url or a jwks".into());
	}
	if let Some(url) = &config.jwks_url
		&& (!url.starts_with("https://") || url.len() > 500 || url_host(url).is_none())
	{
		return Err("external_keys.jwks_url must be an https URL".into());
	}
	if let Some(jwks) = &config.jwks
		&& parse_jwks(jwks).is_empty()
	{
		return Err("external_keys.jwks holds no RS256, ES256 or EdDSA public key".into());
	}
	for (name, v) in [("issuer", &config.issuer), ("audience", &config.audience)] {
		if v.as_ref().is_some_and(|s| s.is_empty() || s.len() > 300) {
			return Err(format!("external_keys.{name} must be 1 to 300 characters"));
		}
	}
	Ok(())
}

/// The host and port of an https URL, without parsing more than that.
fn url_host(url: &str) -> Option<(String, u16)> {
	let rest = url.strip_prefix("https://")?;
	let authority = rest.split(['/', '?', '#']).next()?;
	if authority.is_empty() || authority.contains('@') {
		return None;
	}
	if let Some(v6) = authority.strip_prefix('[') {
		let (host, after) = v6.split_once(']')?;
		let port = match after.strip_prefix(':') {
			Some(p) => p.parse().ok()?,
			None if after.is_empty() => 443,
			None => return None,
		};
		return Some((host.to_string(), port));
	}
	match authority.rsplit_once(':') {
		Some((host, port)) => Some((host.to_string(), port.parse().ok()?)),
		None => Some((authority.to_string(), 443)),
	}
}

/// An address on the public internet: not private, loopback, link-local, shared, documentation,
/// multicast, unspecified or reserved.
pub fn is_public(ip: IpAddr) -> bool {
	match ip {
		IpAddr::V4(a) => {
			let o = a.octets();
			!(a.is_private()
				|| a.is_loopback()
				|| a.is_link_local()
				|| a.is_unspecified()
				|| a.is_broadcast()
				|| a.is_multicast()
				|| a.is_documentation()
				|| o[0] == 0 || (o[0] == 100 && (o[1] & 0xc0) == 64)
				|| (o[0] == 192 && o[1] == 0 && o[2] == 0)
				|| (o[0] == 198 && (o[1] & 0xfe) == 18)
				|| o[0] >= 240)
		}
		IpAddr::V6(a) => {
			if let Some(v4) = a.to_ipv4_mapped() {
				return is_public(IpAddr::V4(v4));
			}
			let s = a.segments();
			!(a.is_loopback()
				|| a.is_unspecified()
				|| a.is_multicast()
				|| (s[0] & 0xfe00) == 0xfc00
				|| (s[0] & 0xffc0) == 0xfe80
				|| (s[0] == 0x2001 && s[1] == 0x0db8)
				|| (s[0] == 0x0064 && s[1] == 0xff9b)
				|| s[0] == 0)
		}
	}
}

/// What the cache holds from the URL.
#[derive(Debug, Default)]
struct Fetched {
	keys: Vec<Key>,
	/// When keys were last fetched successfully.
	at: Option<Instant>,
	/// When a fetch was last tried, successful or not.
	tried: Option<Instant>,
}

/// Should a token wait for a fetch: never when the URL was tried in the last 30 seconds; else
/// when nothing was ever fetched, the keys are older than ten minutes, or the token names a key
/// the cache does not hold.
fn should_fetch(
	at: Option<Instant>,
	tried: Option<Instant>,
	now: Instant,
	kid_missing: bool,
) -> bool {
	if tried.is_some_and(|t| now.duration_since(t) < MIN_FETCH_GAP) {
		return false;
	}
	match at {
		None => true,
		Some(at) => kid_missing || now.duration_since(at) >= REFRESH_AFTER,
	}
}

/// A project's own keys, and the cache of the ones at its URL.
#[derive(Debug)]
pub struct ExternalKeys {
	pub config: KeysConfig,
	statics: Vec<Key>,
	fetched: RwLock<Fetched>,
	fetching: tokio::sync::Mutex<()>,
}

impl ExternalKeys {
	pub fn new(config: KeysConfig) -> ExternalKeys {
		let statics = config.jwks.as_ref().map(parse_jwks).unwrap_or_default();
		ExternalKeys {
			config,
			statics,
			fetched: RwLock::new(Fetched::default()),
			fetching: tokio::sync::Mutex::new(()),
		}
	}

	/// Is this a token for these keys rather than for the project's secret: one of the three
	/// algorithms in its header.
	pub fn handles(token: &str) -> bool {
		let token = crate::jwt::clean(token);
		let Some(head) = token.split('.').next() else {
			return false;
		};
		let Some(Value::Object(header)) = URL_SAFE_NO_PAD
			.decode(head.trim_end_matches('='))
			.ok()
			.and_then(|b| serde_json::from_slice(&b).ok())
		else {
			return false;
		};
		header
			.get("alg")
			.and_then(Value::as_str)
			.is_some_and(|a| ALGORITHMS.contains(&a))
	}

	fn held(&self) -> Vec<Key> {
		let fetched = self.fetched.read().unwrap_or_else(|e| e.into_inner());
		let mut keys = self.statics.clone();
		keys.extend(fetched.keys.iter().cloned());
		keys
	}

	/// The keys a token may be checked with, fetching first when the cache says to.
	async fn keys_for(&self, kid: Option<&str>) -> Vec<Key> {
		let Some(url) = self.config.jwks_url.as_deref() else {
			return self.statics.clone();
		};
		let missing =
			|keys: &[Key]| kid.is_some_and(|k| !keys.iter().any(|x| x.kid.as_deref() == Some(k)));
		let wants = |s: &Self| {
			let held = s.held();
			let f = s.fetched.read().unwrap_or_else(|e| e.into_inner());
			should_fetch(f.at, f.tried, Instant::now(), missing(&held))
		};
		if wants(self) {
			// One fetch at a time; whoever waited reads what it brought.
			let _guard = self.fetching.lock().await;
			if wants(self) {
				self.fetched
					.write()
					.unwrap_or_else(|e| e.into_inner())
					.tried = Some(Instant::now());
				match fetch_jwks(url).await {
					Ok(jwks) => {
						let mut f = self.fetched.write().unwrap_or_else(|e| e.into_inner());
						f.keys = parse_jwks(&jwks);
						f.at = Some(Instant::now());
					}
					Err(e) => {
						tracing::warn!(url, error = %e, "a project's JWKS could not be fetched; the keys already held stay");
					}
				}
			}
		}
		self.held()
	}

	/// Verify a token signed with one of these keys, and the claims a connection needs.
	pub async fn authorize(&self, token: &str, now: i64) -> Result<Map<String, Value>, TokenError> {
		let token = crate::jwt::clean(token);
		let mut parts = token.split('.');
		let (Some(head), Some(body), Some(sig), None) =
			(parts.next(), parts.next(), parts.next(), parts.next())
		else {
			return Err(TokenError::Malformed);
		};
		let decode = |p: &str| URL_SAFE_NO_PAD.decode(p.trim_end_matches('=')).ok();
		let Some(Value::Object(mut claims)) =
			decode(body).and_then(|b| serde_json::from_slice(&b).ok())
		else {
			return Err(TokenError::Malformed);
		};
		let Some(Value::Object(header)) =
			decode(head).and_then(|b| serde_json::from_slice(&b).ok())
		else {
			return Err(TokenError::Signer);
		};
		let alg = header
			.get("alg")
			.and_then(Value::as_str)
			.unwrap_or_default();
		if !ALGORITHMS.contains(&alg) {
			return Err(TokenError::Signer);
		}
		let kid = header.get("kid").and_then(Value::as_str);
		let sig = decode(sig).ok_or(TokenError::Signature)?;
		let message = format!("{head}.{body}");
		let keys = self.keys_for(kid).await;
		let verified = keys
			.iter()
			.filter(|k| kid.is_none() || k.kid.as_deref() == kid)
			.filter(|k| k.kind.signs(alg))
			.any(|k| k.kind.verify(message.as_bytes(), &sig));
		if !verified {
			return Err(TokenError::Signature);
		}

		// The dates. `exp` is required of these tokens, not only when present.
		let Some(exp) = claims.get("exp").and_then(Value::as_f64) else {
			return Err(TokenError::MissingClaims);
		};
		if exp <= now as f64 {
			return Err(TokenError::Expired(now - exp.round() as i64));
		}
		if let Some(nbf) = claims.get("nbf").and_then(Value::as_f64)
			&& nbf > now as f64
		{
			return Err(TokenError::Claim("Token is not valid yet (nbf)".into()));
		}
		for key in ["exp", "iat", "nbf"] {
			if let Some(n) = claims.get(key).and_then(Value::as_f64)
				&& claims.get(key).and_then(Value::as_i64).is_none()
			{
				claims.insert(key.into(), Value::from(n.round() as i64));
			}
		}

		if let Some(want) = &self.config.issuer
			&& claims.get("iss").and_then(Value::as_str) != Some(want.as_str())
		{
			return Err(TokenError::Claim(
				"The token's issuer (iss) is not the one this project accepts".into(),
			));
		}
		if let Some(want) = &self.config.audience {
			let ok = match claims.get("aud") {
				Some(Value::String(a)) => a == want,
				Some(Value::Array(all)) => all.iter().any(|a| a.as_str() == Some(want.as_str())),
				_ => false,
			};
			if !ok {
				return Err(TokenError::Claim(
					"The token's audience (aud) is not the one this project accepts".into(),
				));
			}
		}
		match claims.get("role").and_then(Value::as_str) {
			None => Err(TokenError::MissingClaims),
			Some(role) if CLIENT_ROLES.contains(&role) => Ok(claims),
			Some(_) => Err(TokenError::Claim(
				"A token signed with the project's own key may only carry the role snout_member or snout_app".into(),
			)),
		}
	}
}

/// The JWKS at a URL, fetched as the module header says.
async fn fetch_jwks(url: &str) -> Result<Value, String> {
	let (host, port) = url_host(url).ok_or("not an https URL")?;
	let addresses: Vec<SocketAddr> = match host.parse::<IpAddr>() {
		Ok(ip) => vec![SocketAddr::new(ip, port)],
		Err(_) => tokio::time::timeout(
			FETCH_TIMEOUT,
			tokio::net::lookup_host((host.as_str(), port)),
		)
		.await
		.map_err(|_| "the name did not resolve in time".to_string())?
		.map_err(|e| format!("the name did not resolve: {e}"))?
		.collect(),
	};
	let Some(address) = addresses.iter().copied().find(|a| is_public(a.ip())) else {
		return Err("the name resolves to no public address".into());
	};
	if addresses.iter().any(|a| !is_public(a.ip())) {
		return Err("the name resolves to a non-public address".into());
	}
	let client = reqwest::Client::builder()
		.timeout(FETCH_TIMEOUT)
		.connect_timeout(FETCH_TIMEOUT)
		.redirect(reqwest::redirect::Policy::none())
		.resolve(&host, address)
		.user_agent("snout-realtime")
		.build()
		.map_err(|e| e.to_string())?;
	let mut response = client
		.get(url)
		.header("accept", "application/json")
		.send()
		.await
		.map_err(|e| e.to_string())?;
	if !response.status().is_success() {
		return Err(format!("the URL answered {}", response.status()));
	}
	let mut body = Vec::new();
	while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
		body.extend_from_slice(&chunk);
		if body.len() > MAX_JWKS_BYTES {
			return Err("the answer is larger than 64 KiB".into());
		}
	}
	serde_json::from_slice(&body).map_err(|_| "the answer is not JSON".to_string())
}

#[cfg(test)]
mod tests {
	use super::*;
	use ring::rand::SystemRandom;
	use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair};
	use serde_json::json;

	fn b64(bytes: &[u8]) -> String {
		URL_SAFE_NO_PAD.encode(bytes)
	}

	fn token(header: &Value, claims: &Value, sign: impl Fn(&[u8]) -> Vec<u8>) -> String {
		let head = b64(header.to_string().as_bytes());
		let body = b64(claims.to_string().as_bytes());
		let sig = sign(format!("{head}.{body}").as_bytes());
		format!("{head}.{body}.{}", b64(&sig))
	}

	struct Ed {
		pair: Ed25519KeyPair,
	}

	impl Ed {
		fn new() -> Ed {
			let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
			Ed {
				pair: Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap(),
			}
		}
		fn jwk(&self, kid: &str) -> Value {
			json!({"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": b64(self.pair.public_key().as_ref())})
		}
		fn sign(&self, kid: Option<&str>, claims: &Value) -> String {
			let mut header = json!({"alg": "EdDSA", "typ": "JWT"});
			if let Some(k) = kid {
				header["kid"] = json!(k);
			}
			token(&header, claims, |m| self.pair.sign(m).as_ref().to_vec())
		}
	}

	fn keys(jwks: Value, issuer: Option<&str>, audience: Option<&str>) -> ExternalKeys {
		ExternalKeys::new(KeysConfig {
			jwks_url: None,
			jwks: Some(jwks),
			issuer: issuer.map(str::to_string),
			audience: audience.map(str::to_string),
		})
	}

	#[tokio::test]
	async fn an_ed25519_token_with_custom_claims_verifies_and_keeps_them() {
		let ed = Ed::new();
		let k = keys(json!({"keys": [ed.jwk("a")]}), None, None);
		let t = ed.sign(
			Some("a"),
			&json!({"sub": "staff-7", "role": "snout_member", "exp": 2000.4, "country": "BR"}),
		);
		assert!(ExternalKeys::handles(&t));
		let claims = k.authorize(&t, 1000).await.unwrap();
		assert_eq!(claims["country"], "BR");
		assert_eq!(claims["sub"], "staff-7");
		assert_eq!(claims["exp"], json!(2000));
	}

	#[tokio::test]
	async fn an_es256_token_verifies_and_a_kid_picks_the_key() {
		let rng = SystemRandom::new();
		let alg = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;
		let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
		let pair = EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &rng).unwrap();
		let point = pair.public_key().as_ref();
		let jwk = json!({"kty": "EC", "crv": "P-256", "kid": "ec1", "alg": "ES256", "use": "sig",
			"x": b64(&point[1..33]), "y": b64(&point[33..65])});
		let other = Ed::new();
		let k = keys(json!({"keys": [other.jwk("ed1"), jwk]}), None, None);
		let claims = json!({"role": "authenticated", "exp": 2000});
		let t = token(&json!({"alg": "ES256", "kid": "ec1"}), &claims, |m| {
			pair.sign(&rng, m).unwrap().as_ref().to_vec()
		});
		assert!(k.authorize(&t, 1000).await.is_ok());
		// The right signature under a kid naming another key is refused.
		let wrong_kid = token(&json!({"alg": "ES256", "kid": "ed1"}), &claims, |m| {
			pair.sign(&rng, m).unwrap().as_ref().to_vec()
		});
		assert_eq!(
			k.authorize(&wrong_kid, 1000).await.unwrap_err(),
			TokenError::Signature
		);
	}

	#[tokio::test]
	async fn an_rs256_token_verifies_against_its_public_key() {
		// Made once with openssl (a 2048-bit key thrown away after): the public half and one
		// token it signed, {"sub":"u1","role":"snout_member","exp":2000}. No private key here.
		let jwk = json!({"kty": "RSA", "kid": "r1", "e": "AQAB", "n": RSA_N});
		let k = keys(json!({"keys": [jwk]}), None, None);
		assert_eq!(k.authorize(RSA_TOKEN, 1000).await.unwrap()["sub"], "u1");
		let tampered = RSA_TOKEN.replacen('.', ".e", 1);
		assert!(k.authorize(&tampered, 1000).await.is_err());
	}

	#[tokio::test]
	async fn the_server_role_and_other_roles_are_refused() {
		let ed = Ed::new();
		let k = keys(json!({"keys": [ed.jwk("a")]}), None, None);
		for role in ["service_role", "snout_server", "postgres", "snout_admin"] {
			let t = ed.sign(Some("a"), &json!({"role": role, "exp": 2000}));
			assert!(
				matches!(k.authorize(&t, 1000).await, Err(TokenError::Claim(_))),
				"{role}"
			);
		}
		for role in CLIENT_ROLES {
			let t = ed.sign(Some("a"), &json!({"role": role, "exp": 2000}));
			assert!(k.authorize(&t, 1000).await.is_ok(), "{role}");
		}
		let no_role = ed.sign(Some("a"), &json!({"exp": 2000}));
		assert_eq!(
			k.authorize(&no_role, 1000).await.unwrap_err(),
			TokenError::MissingClaims
		);
	}

	#[tokio::test]
	async fn exp_is_required_and_nbf_honoured() {
		let ed = Ed::new();
		let k = keys(json!({"keys": [ed.jwk("a")]}), None, None);
		let no_exp = ed.sign(Some("a"), &json!({"role": "anon"}));
		assert_eq!(
			k.authorize(&no_exp, 1000).await.unwrap_err(),
			TokenError::MissingClaims
		);
		let old = ed.sign(Some("a"), &json!({"role": "anon", "exp": 900}));
		assert_eq!(
			k.authorize(&old, 1000).await.unwrap_err(),
			TokenError::Expired(100)
		);
		let early = ed.sign(
			Some("a"),
			&json!({"role": "anon", "exp": 2000, "nbf": 1500}),
		);
		assert!(matches!(
			k.authorize(&early, 1000).await,
			Err(TokenError::Claim(_))
		));
	}

	#[tokio::test]
	async fn issuer_and_audience_are_checked_when_configured() {
		let ed = Ed::new();
		let k = keys(
			json!({"keys": [ed.jwk("a")]}),
			Some("https://bamboo.example"),
			Some("staff"),
		);
		let good = ed.sign(Some("a"), &json!({"role": "snout_member", "exp": 2000, "iss": "https://bamboo.example", "aud": ["x", "staff"]}));
		assert!(k.authorize(&good, 1000).await.is_ok());
		let wrong_iss = ed.sign(
			Some("a"),
			&json!({"role": "snout_member", "exp": 2000, "iss": "https://evil.example", "aud": "staff"}),
		);
		assert!(matches!(
			k.authorize(&wrong_iss, 1000).await,
			Err(TokenError::Claim(_))
		));
		let no_aud = ed.sign(
			Some("a"),
			&json!({"role": "snout_member", "exp": 2000, "iss": "https://bamboo.example"}),
		);
		assert!(matches!(
			k.authorize(&no_aud, 1000).await,
			Err(TokenError::Claim(_))
		));
	}

	#[tokio::test]
	async fn a_token_from_another_key_is_refused() {
		let ed = Ed::new();
		let stranger = Ed::new();
		let k = keys(json!({"keys": [ed.jwk("a")]}), None, None);
		let t = stranger.sign(None, &json!({"role": "anon", "exp": 2000}));
		assert_eq!(
			k.authorize(&t, 1000).await.unwrap_err(),
			TokenError::Signature
		);
	}

	#[test]
	fn hs_tokens_are_never_these_keys_business() {
		let t = crate::jwt::sign_hs256(&json!({"role": "anon", "exp": 2000}), "a-secret");
		assert!(!ExternalKeys::handles(&t));
		assert!(!ExternalKeys::handles("not.a.token"));
	}

	#[test]
	fn private_symmetric_and_other_keys_are_left_out() {
		let ed = Ed::new();
		let mut private = ed.jwk("p");
		private["d"] = json!("c2VjcmV0");
		let jwks = json!({"keys": [
			private,
			{"kty": "oct", "k": "c2VjcmV0"},
			{"kty": "EC", "crv": "P-384", "x": "AA", "y": "AA"},
			{"kty": "OKP", "crv": "Ed25519", "use": "enc", "x": b64(&[1; 32])},
			{"kty": "OKP", "crv": "Ed25519", "alg": "RS256", "x": b64(&[1; 32])},
			ed.jwk("ok")
		]});
		let parsed = parse_jwks(&jwks);
		assert_eq!(parsed.len(), 1);
		assert_eq!(parsed[0].kid.as_deref(), Some("ok"));
	}

	#[test]
	fn a_registration_is_checked() {
		let ed = Ed::new();
		assert!(check_config(&KeysConfig::default()).is_err());
		let http = KeysConfig {
			jwks_url: Some("http://x.example/jwks".into()),
			..Default::default()
		};
		assert!(check_config(&http).is_err());
		let url = KeysConfig {
			jwks_url: Some("https://x.example/.well-known/jwks.json".into()),
			..Default::default()
		};
		assert!(check_config(&url).is_ok());
		let empty = KeysConfig {
			jwks: Some(json!({"keys": []})),
			..Default::default()
		};
		assert!(check_config(&empty).is_err());
		let good = KeysConfig {
			jwks: Some(json!({"keys": [ed.jwk("a")]})),
			issuer: Some("https://bamboo.example".into()),
			..Default::default()
		};
		assert!(check_config(&good).is_ok());
	}

	#[test]
	fn only_public_addresses_are_fetched() {
		for private in [
			"127.0.0.1",
			"10.1.2.3",
			"172.16.0.1",
			"192.168.1.1",
			"169.254.169.254",
			"100.64.0.1",
			"0.0.0.0",
			"198.18.54.32",
			"::1",
			"fd00::1",
			"fe80::1",
			"::ffff:10.0.0.1",
		] {
			assert!(!is_public(private.parse().unwrap()), "{private}");
		}
		for public in ["140.82.112.3", "2606:4700::6810:84e5"] {
			assert!(is_public(public.parse().unwrap()), "{public}");
		}
		assert_eq!(
			url_host("https://a.example/jwks"),
			Some(("a.example".into(), 443))
		);
		assert_eq!(
			url_host("https://a.example:8443"),
			Some(("a.example".into(), 8443))
		);
		assert_eq!(
			url_host("https://[2001:db8::1]/k"),
			Some(("2001:db8::1".into(), 443))
		);
		assert_eq!(url_host("https://user@a.example/"), None);
	}

	#[test]
	fn the_cache_fetches_when_it_should_and_no_more_often() {
		let now = Instant::now();
		let ago = |s: u64| Some(now - Duration::from_secs(s));
		assert!(should_fetch(None, None, now, false), "never fetched");
		assert!(
			!should_fetch(None, ago(5), now, true),
			"tried five seconds ago"
		);
		assert!(!should_fetch(ago(60), ago(60), now, false), "fresh keys");
		assert!(should_fetch(ago(60), ago(60), now, true), "an unknown kid");
		assert!(
			should_fetch(ago(700), ago(700), now, false),
			"older than ten minutes"
		);
		assert!(
			!should_fetch(ago(700), ago(10), now, true),
			"a failed fetch ten seconds ago"
		);
	}

	#[tokio::test]
	async fn a_url_on_a_private_address_is_not_fetched() {
		assert!(fetch_jwks("https://127.0.0.1/jwks").await.is_err());
		assert!(fetch_jwks("https://[::1]:8443/jwks").await.is_err());
		assert!(fetch_jwks("https://169.254.169.254/latest").await.is_err());
	}

	const RSA_N: &str = "lA8AD9rxaFGfudOimx8raGT5oAMcOBG8mTj5H92lygGEasZAP2NK4LlV6sXcMCnmCnl8n88y-n-RIUQ1sk5ZHJki1R7ijlTMqvDB3U1fA_5Nlg4qtk93nwgamwvrzPwKQQKsJBO35VYZPHWU-xLuAUINQCAWp7u8jbWrhGMrIyhnlfUgozwhwid_vDSaUqK4-T2AeA_FsSYrzMwseXv9sf4oMp3O78jzaMNNP4OenQRb14dAZ2XH-PfAjpsugZCQpgq3qkay_-erpu-fq1BxrUyNcmMIfrVlHQampWhGiPDmxdKbs0jOhVew-EOcUzd0vmrBGpt6USeYfskGO8rJ4w";
	const RSA_TOKEN: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InIxIn0.eyJzdWIiOiJ1MSIsInJvbGUiOiJzbm91dF9tZW1iZXIiLCJleHAiOjIwMDB9.dHIGn6Hp5Hke689yzeOkqnLw0T9_-uDo0cDvBmIzWaimG4xsWhHwZeHIgC5V_UVNihuZLevcrxlqRElVxpRYxZUEHvXOV3_tRflb-06pjl_wDW6owcouoiZzJamasxRPcg5G_sR51rsz4THdONLEi-2osOPEGROiAHJBuxsRwMBuzGcvhXaW_QuaSvyHgBQL13wNpTm1f6en0A06eJjvAWIkRKqY_ajgnC2WFHcIeu9YBa_3Y23VKk8wPSb-zIWxcki-DE4pPudxWK4TmDHBZf8273JDh6D7CXd0mlJ92sDmAtFdvjkrvDwhMu9vRKDxRa4h921LiXo5p79QU2_IFA"; // gitleaks:allow (a test token, signed by a test key, expired in 1970)
}
