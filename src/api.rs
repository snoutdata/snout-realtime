//! The HTTP side of the one port: the socket's upgrade, the tenant API the host agent calls,
//! broadcast over HTTP, `/metrics`, and the health paths.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::Router;
use axum::body::Bytes;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Map, Value, json};

use crate::App;
use crate::db::{self, AuthContext, Policies};
use crate::hub::{self, TopicKey};
use crate::inspect::{Event, Kind};
use crate::jwt;
use crate::protocol::{Encoding, Vsn};
use crate::socket::{self, Accepted, now_secs};
use crate::tenants::{self, TenantBody};

pub fn router(app: Arc<App>) -> Router {
	Router::new()
		.route("/", get(|| async { "ok" }))
		.route(
			"/api/ping",
			get(|| async { axum::Json(json!({ "message": "Success" })) }),
		)
		.route("/socket/websocket", get(websocket))
		// Socket.IO (`sio.rs`), both transports, at the front door's `/realtime/v1/socket.io/`.
		.route(
			"/socket/socket.io/",
			get(crate::sio::get).post(crate::sio::post),
		)
		.route(
			"/socket/socket.io",
			get(crate::sio::get).post(crate::sio::post),
		)
		// Under `/socket` so the front door's `/realtime/v1` prefix reaches them as it reaches the
		// socket: `/realtime/v1/inspect` and `/realtime/v1/events`. The project's service_role
		// key only (`owner`).
		.route("/socket/inspect", get(inspect))
		.route("/socket/events", get(events))
		.route("/api/tenants", get(list_tenants).post(put_tenant))
		.route("/api/tenants/{id}", get(show_tenant).delete(delete_tenant))
		.route("/api/tenants/{id}/health", get(tenant_health))
		.route("/api/broadcast", post(broadcast))
		// The front doors' alone (`Tenant::exchange`): they hold the exchange key (`door_ok`), and
		// no client path of theirs reaches it.
		.route("/api/token-exchange", post(token_exchange))
		.route("/api/broadcast/{topic}/events/{event}", post(broadcast_one))
		.route("/metrics", get(metrics))
		.layer(axum::middleware::map_response(cache_control))
		.with_state(app)
}

/// Every HTTP answer says it may not be cached, as the pinned server's framework does.
async fn cache_control(mut response: Response) -> Response {
	response
		.headers_mut()
		.entry("cache-control")
		.or_insert(axum::http::HeaderValue::from_static(
			"max-age=0, private, must-revalidate",
		));
	response
}

fn json_response(status: StatusCode, body: Value) -> Response {
	(status, axum::Json(body)).into_response()
}

/// The project a request is for: the first label of its host, as the front door sets it.
pub(crate) fn external_id(headers: &HeaderMap) -> Option<String> {
	let host = headers
		.get("x-forwarded-host")
		.or_else(|| headers.get("host"))?
		.to_str()
		.ok()?;
	let first = host.split(':').next()?.split('.').next()?;
	if first.is_empty() {
		None
	} else {
		Some(first.to_string())
	}
}

/// The admin API's and the metrics page's bearer token, verified against their own secret.
fn admin_ok(headers: &HeaderMap, secret: &str) -> bool {
	let Some(value) = headers.get("authorization").and_then(|v| v.to_str().ok()) else {
		return false;
	};
	let Some(token) = value.strip_prefix("Bearer ") else {
		return false;
	};
	jwt::verify(token, secret, now_secs()).is_ok()
}

// --- the socket ---------------------------------------------------------------------------

async fn websocket(
	State(app): State<Arc<App>>,
	headers: HeaderMap,
	Query(params): Query<HashMap<String, String>>,
	upgrade: WebSocketUpgrade,
) -> Response {
	let accepted = match admit(&app, &headers, &params).await {
		Ok(a) => a,
		Err(r) => return *r,
	};
	// 4 KiB buffers, not the default 128 KiB each way, which let a thousand sockets hold up to
	// 256 MiB between them. A frame is still read or written whole, whatever its size, and every
	// frame is flushed as it is sent. A frame or message over the pinned server's 5 MB is refused
	// and the socket closed, where tungstenite would otherwise read up to 64 MiB of it.
	upgrade
		.read_buffer_size(4096)
		.write_buffer_size(4096)
		.max_frame_size(socket::MAX_FRAME_SIZE)
		.max_message_size(socket::MAX_FRAME_SIZE)
		.on_upgrade(move |ws| socket::serve(app, ws, accepted))
}

/// Whether a new socket (either door) may open: the project from the host, its key verified,
/// and the per-address cap. What it was accepted with, or the answer to refuse it with.
pub(crate) async fn admit(
	app: &Arc<App>,
	headers: &HeaderMap,
	params: &HashMap<String, String>,
) -> Result<Accepted, Box<Response>> {
	let forbidden = || Box::new(StatusCode::FORBIDDEN.into_response());
	let Some(id) = external_id(headers) else {
		return Err(forbidden());
	};
	let tenant = match app.registry.get(&id).await {
		Ok(Some(t)) => t,
		_ => return Err(forbidden()),
	};
	let token = headers
		.get("x-api-key")
		.and_then(|v| v.to_str().ok())
		.map(str::to_string)
		.or_else(|| params.get("apikey").cloned());
	let Some(token) = token else {
		if let Some(rt) = app.hub.get(&id) {
			rt.log
				.push(Event::new(Kind::ConnectRefused).reason("no API key"));
		}
		return Err(forbidden());
	};
	if let Err(e) = tenant.authorize(&token, now_secs()).await {
		app.hub
			.tenant(tenant)
			.log
			.push(Event::new(Kind::ConnectRefused).reason(e.message()));
		return Err(forbidden());
	}
	let rt = app.hub.tenant(tenant);
	// One client address may not hold every socket a project is allowed.
	let address = headers
		.get("x-forwarded-for")
		.and_then(|v| v.to_str().ok())
		.and_then(|v| v.split(',').next())
		.map(|s| s.trim().to_string());
	if let (Some(addr), cap) = (address.as_deref(), app.config.max_sockets_per_address)
		&& cap > 0
		&& rt.sockets_from(addr).1 >= cap
	{
		rt.log.push(
			Event::new(Kind::ConnectRefused).reason("Too many connections from this address"),
		);
		return Err(Box::new(
			(
				StatusCode::TOO_MANY_REQUESTS,
				"Too many connections from this address",
			)
				.into_response(),
		));
	}
	let mut x_headers = Map::new();
	for (name, value) in headers.iter() {
		if name.as_str().starts_with("x-")
			&& name.as_str() != "x-api-key"
			&& let Ok(v) = value.to_str()
		{
			x_headers.insert(name.as_str().to_string(), Value::String(v.to_string()));
		}
	}
	Ok(Accepted {
		rt,
		vsn: Vsn::from_param(params.get("vsn").map(String::as_str)),
		token,
		headers: x_headers,
		address,
	})
}

// --- inspection (inspect.rs) --------------------------------------------------------------

/// The project from the host, and the caller only if it holds the project's `service_role`
/// key: what is inspected here is every player's presence and the log of who left and why,
/// which is the owner's to read and never a stranger's holding the anon key from a web page.
async fn owner(app: &App, headers: &HeaderMap) -> Result<Arc<tenants::Tenant>, Box<Response>> {
	let (tenant, claims) = http_caller(app, headers).await?;
	if !claims
		.get("role")
		.and_then(Value::as_str)
		.is_some_and(crate::layout::is_server)
	{
		return Err(Box::new(json_response(
			StatusCode::FORBIDDEN,
			json!({ "message": "Inspecting Realtime needs the project's service_role key" }),
		)));
	}
	Ok(tenant)
}

/// The channels open now: `?channel=` narrows to one.
async fn inspect(
	State(app): State<Arc<App>>,
	headers: HeaderMap,
	Query(params): Query<HashMap<String, String>>,
) -> Response {
	let tenant = match owner(&app, &headers).await {
		Ok(t) => t,
		Err(r) => return *r,
	};
	let rt = app.hub.tenant(tenant);
	let channel = params
		.get("channel")
		.map(String::as_str)
		.filter(|c| !c.is_empty());
	json_response(StatusCode::OK, rt.inspect(channel))
}

/// The connection log: `?since=` (milliseconds since the epoch) and `?channel=` narrow it.
async fn events(
	State(app): State<Arc<App>>,
	headers: HeaderMap,
	Query(params): Query<HashMap<String, String>>,
) -> Response {
	let tenant = match owner(&app, &headers).await {
		Ok(t) => t,
		Err(r) => return *r,
	};
	let rt = app.hub.tenant(tenant);
	let since = params
		.get("since")
		.and_then(|s| s.parse::<i64>().ok())
		.unwrap_or(0);
	let channel = params
		.get("channel")
		.map(String::as_str)
		.filter(|c| !c.is_empty());
	json_response(
		StatusCode::OK,
		json!({
			"at": crate::inspect::now_ms(),
			"capacity": crate::inspect::LOG_CAPACITY,
			"events": rt.log.since(since, channel),
		}),
	)
}

// --- the tenant API -----------------------------------------------------------------------

async fn put_tenant(State(app): State<Arc<App>>, headers: HeaderMap, body: Bytes) -> Response {
	if !admin_ok(&headers, &app.config.api_jwt_secret) {
		return StatusCode::FORBIDDEN.into_response();
	}
	let parsed: Result<Value, _> = serde_json::from_slice(&body);
	let body: TenantBody = match parsed
		.ok()
		.and_then(|v| v.get("tenant").cloned().or(Some(v)))
		.map(serde_json::from_value)
	{
		Some(Ok(b)) => b,
		_ => {
			return json_response(
				StatusCode::UNPROCESSABLE_ENTITY,
				json!({ "errors": { "tenant": ["is invalid"] } }),
			);
		}
	};
	let tenant = match tenants::from_body(&body) {
		Ok(t) => t,
		Err(e) => {
			return json_response(
				StatusCode::UNPROCESSABLE_ENTITY,
				json!({ "errors": { "tenant": [e.to_string()] } }),
			);
		}
	};
	match app.registry.put(tenant).await {
		Ok(t) => {
			if let Some(rt) = app.hub.get(&t.external_id) {
				// A rotated JWT secret is a new derived database password, so the streams this
				// process holds were opened, or will retry, with one the database no longer
				// takes. Reset them the way a delete does, keeping the tenant: sockets close
				// (their tokens died with the old secret anyway) and the client reconnects.
				let moved = rt.tenant().database != t.database;
				rt.set_tenant(t.clone());
				if moved {
					rt.disconnect_all();
					let mut streams = rt.streams.lock().await;
					if let Some(task) = streams.messages.take() {
						task.abort();
					}
					if let Some(changes) = streams.changes.take() {
						changes.retire();
					}
					drop(streams);
					app.dbs.forget(&t.external_id).await;
				}
			}
			json_response(StatusCode::CREATED, json!({ "data": t.public_json() }))
		}
		Err(e) => json_response(
			StatusCode::INTERNAL_SERVER_ERROR,
			json!({ "message": e.to_string() }),
		),
	}
}

async fn list_tenants(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
	if !admin_ok(&headers, &app.config.api_jwt_secret) {
		return StatusCode::FORBIDDEN.into_response();
	}
	match app.registry.list().await {
		Ok(list) => json_response(StatusCode::OK, json!({ "data": list })),
		Err(e) => json_response(
			StatusCode::INTERNAL_SERVER_ERROR,
			json!({ "message": e.to_string() }),
		),
	}
}

async fn show_tenant(
	State(app): State<Arc<App>>,
	headers: HeaderMap,
	Path(id): Path<String>,
) -> Response {
	if !admin_ok(&headers, &app.config.api_jwt_secret) {
		return StatusCode::FORBIDDEN.into_response();
	}
	match app.registry.get(&id).await {
		Ok(Some(t)) => json_response(StatusCode::OK, json!({ "data": t.public_json() })),
		Ok(None) => json_response(StatusCode::NOT_FOUND, json!({ "error": "not found" })),
		Err(e) => json_response(
			StatusCode::INTERNAL_SERVER_ERROR,
			json!({ "message": e.to_string() }),
		),
	}
}

async fn delete_tenant(
	State(app): State<Arc<App>>,
	headers: HeaderMap,
	Path(id): Path<String>,
) -> Response {
	if !admin_ok(&headers, &app.config.api_jwt_secret) {
		return StatusCode::FORBIDDEN.into_response();
	}
	if let Some(rt) = app.hub.remove(&id) {
		rt.disconnect_all();
		let mut streams = rt.streams.lock().await;
		if let Some(task) = streams.messages.take() {
			task.abort();
		}
		streams.changes = None;
	}
	app.dbs.forget(&id).await;
	match app.registry.delete(&id).await {
		Ok(_) => StatusCode::NO_CONTENT.into_response(),
		Err(e) => json_response(
			StatusCode::INTERNAL_SERVER_ERROR,
			json!({ "message": e.to_string() }),
		),
	}
}

async fn tenant_health(
	State(app): State<Arc<App>>,
	headers: HeaderMap,
	Path(id): Path<String>,
) -> Response {
	if !admin_ok(&headers, &app.config.api_jwt_secret) {
		return StatusCode::FORBIDDEN.into_response();
	}
	let tenant = match app.registry.get(&id).await {
		Ok(Some(t)) => t,
		Ok(None) => return json_response(StatusCode::NOT_FOUND, json!({ "error": "not found" })),
		Err(e) => {
			return json_response(
				StatusCode::INTERNAL_SERVER_ERROR,
				json!({ "message": e.to_string() }),
			);
		}
	};
	let rt = app.hub.tenant(tenant.clone());
	let connected = match &tenant.database {
		None => false,
		Some(database) => match app.dbs.pool(&tenant.external_id, database).await {
			Ok(pool) => {
				let mut prepared = rt.prepared.lock().await;
				if !*prepared {
					*prepared = db::prepare(&pool).await.is_ok();
				}
				*prepared
			}
			Err(_) => false,
		},
	};
	let replication = rt
		.streams
		.lock()
		.await
		.messages
		.as_ref()
		.is_some_and(|t| !t.is_finished());
	json_response(
		StatusCode::OK,
		json!({ "data": { "healthy": connected, "db_connected": connected, "replication_connected": replication, "connected_cluster": rt.connections() } }),
	)
}

// --- broadcast over HTTP ------------------------------------------------------------------

/// The project and the caller of an HTTP broadcast: the tenant from the host, the token from
/// `Authorization: Bearer` or `apikey`, verified with the project's secret.
async fn http_caller(
	app: &App,
	headers: &HeaderMap,
) -> Result<(Arc<tenants::Tenant>, Map<String, Value>), Box<Response>> {
	let not_found = || {
		Box::new(json_response(
			StatusCode::UNAUTHORIZED,
			json!({ "message": "Tenant not found in database" }),
		))
	};
	let unauthorized = || {
		Box::new(json_response(
			StatusCode::UNAUTHORIZED,
			json!({ "message": "Unauthorized" }),
		))
	};
	let id = external_id(headers).ok_or_else(not_found)?;
	let tenant = match app.registry.get(&id).await {
		Ok(Some(t)) => t,
		_ => return Err(not_found()),
	};
	let token = headers
		.get("authorization")
		.and_then(|v| v.to_str().ok())
		.and_then(|v| v.split_once(' '))
		.filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
		.map(|(_, t)| t.to_string())
		.or_else(|| {
			headers
				.get("apikey")
				.and_then(|v| v.to_str().ok())
				.map(str::to_string)
		})
		.ok_or_else(unauthorized)?;
	let claims = tenant
		.authorize(&token, now_secs())
		.await
		.map_err(|_| unauthorized())?;
	Ok((tenant, claims))
}

/// A token signed with the project's own key, for one its secret signs (`Tenant::exchange`). The
/// tenant from the host, the token from `Authorization: Bearer` only. 200 `{token, exp}`, or 401
/// with the sentence a socket would get.
/// The header a front door proves itself with on the token exchange: the same name as the
/// functions runtime's (every door drops it from what a client sends), with the key derived for
/// Realtime by the door's own token exchange.
pub const DOOR_HEADER: &str = "x-snoutdata-door";

/// Whether a request carries the exchange key. Never true when none is configured.
///
/// Without it, anything that reaches this port (another door's host, a container on the host's
/// network) could name any project in `x-forwarded-host` and have a token of its own keys
/// re-signed with that project's secret. A door is the only caller that holds the key.
pub(crate) fn door_ok(headers: &HeaderMap, key: Option<&str>) -> bool {
	let (Some(key), Some(given)) = (key, headers.get(DOOR_HEADER)) else {
		return false;
	};
	let given = given.as_bytes();
	given.len() == key.len()
		&& given
			.iter()
			.zip(key.as_bytes())
			.fold(0u8, |acc, (a, b)| acc | (a ^ b))
			== 0
}

/// `POST /api/token-exchange`. 200 `{token, exp}`; 401 for a token that is refused, the only
/// answer a door remembers as a no; 403 for a caller that is not a door; 503 when the tenant
/// could not be read, which the door does not remember.
async fn token_exchange(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
	if !door_ok(&headers, app.config.exchange_key.as_deref()) {
		return json_response(StatusCode::FORBIDDEN, json!({ "message": "Forbidden" }));
	}
	let refused =
		|message: String| json_response(StatusCode::UNAUTHORIZED, json!({ "message": message }));
	let Some(id) = external_id(&headers) else {
		return refused("Tenant not found in database".into());
	};
	let tenant = match app.registry.get(&id).await {
		Ok(Some(t)) => t,
		Ok(None) => return refused("Tenant not found in database".into()),
		Err(_) => {
			return json_response(
				StatusCode::SERVICE_UNAVAILABLE,
				json!({ "message": "Tenant could not be read" }),
			);
		}
	};
	let Some(token) = headers
		.get("authorization")
		.and_then(|v| v.to_str().ok())
		.and_then(|v| v.split_once(' '))
		.filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
		.map(|(_, t)| t.to_string())
	else {
		return refused("Unauthorized".into());
	};
	match tenant.exchange(&token, now_secs()).await {
		Ok((token, exp)) => json_response(StatusCode::OK, json!({ "token": token, "exp": exp })),
		Err(e) => refused(e.message()),
	}
}

async fn broadcast(State(app): State<Arc<App>>, headers: HeaderMap, body: Bytes) -> Response {
	let (tenant, claims) = match http_caller(&app, &headers).await {
		Ok(c) => c,
		Err(r) => return *r,
	};
	let messages = match serde_json::from_slice::<Value>(&body)
		.ok()
		.and_then(|v| v.get("messages").cloned())
	{
		Some(Value::Array(m)) if !m.is_empty() => m,
		_ => {
			return json_response(
				StatusCode::UNPROCESSABLE_ENTITY,
				json!({ "errors": { "messages": ["can't be blank"] } }),
			);
		}
	};
	let max = tenant.max_payload_size_in_kb * 1000 + 500;
	for m in &messages {
		for field in ["topic", "payload", "event"] {
			if m.get(field).is_none_or(Value::is_null) {
				return json_response(
					StatusCode::UNPROCESSABLE_ENTITY,
					json!({ "errors": { "messages": [{ field: ["can't be blank"] }] } }),
				);
			}
		}
		if m["payload"].to_string().len() as i64 > max {
			return json_response(
				StatusCode::UNPROCESSABLE_ENTITY,
				json!({ "errors": { "messages": [{ "payload": ["Payload size exceeds tenant limit"] }] } }),
			);
		}
	}
	if app
		.hub
		.tenant(tenant.clone())
		.events
		.add(messages.len() as u64, tenant.max_events_per_second)
	{
		return json_response(
			StatusCode::TOO_MANY_REQUESTS,
			json!({ "message": "Too many messages to broadcast, please reduce the batch size" }),
		);
	}
	let rt = app.hub.tenant(tenant.clone());
	let mut allowed: HashMap<String, bool> = HashMap::new();
	for m in messages {
		let topic = m["topic"]
			.as_str()
			.map(str::to_string)
			.unwrap_or_else(|| m["topic"].to_string());
		let private = m.get("private").and_then(Value::as_bool).unwrap_or(false);
		if private {
			let ok = match allowed.get(&topic) {
				Some(ok) => *ok,
				None => {
					let ok = write_allowed(&app, &tenant, &claims, &headers, &topic).await;
					allowed.insert(topic.clone(), ok);
					ok
				}
			};
			if !ok {
				continue;
			}
		}
		let mut payload =
			json!({ "payload": m["payload"], "event": m["event"], "type": "broadcast" });
		if let Some(id) = m.get("id").filter(|v| !v.is_null()) {
			payload["meta"] = json!({ "id": id });
		}
		hub::deliver_json(
			&rt,
			&TopicKey {
				name: topic,
				private,
			},
			None,
			payload,
		);
	}
	StatusCode::ACCEPTED.into_response()
}

/// Maps with up to 32 keys, keys sorted, recursively: how the pinned server encodes a JSON
/// payload it re-encodes, which reaches a V2 client byte for byte.
fn sorted(value: Value) -> Value {
	match value {
		Value::Object(map) if map.len() <= 32 => {
			let mut entries: Vec<(String, Value)> = map.into_iter().collect();
			entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
			Value::Object(entries.into_iter().map(|(k, v)| (k, sorted(v))).collect())
		}
		Value::Object(map) => Value::Object(map.into_iter().map(|(k, v)| (k, sorted(v))).collect()),
		Value::Array(items) => Value::Array(items.into_iter().map(sorted).collect()),
		other => other,
	}
}

/// One broadcast, its topic and event in the path, its payload the body: JSON, or bytes with
/// `application/octet-stream`. `?private=true` asks the caller's write policy first.
async fn broadcast_one(
	State(app): State<Arc<App>>,
	headers: HeaderMap,
	Path((topic, event)): Path<(String, String)>,
	Query(params): Query<HashMap<String, String>>,
	body: Bytes,
) -> Response {
	let content_type = headers
		.get("content-type")
		.and_then(|v| v.to_str().ok())
		.map(|v| {
			v.split(';')
				.next()
				.unwrap_or("")
				.trim()
				.to_ascii_lowercase()
		});
	let binary = match content_type.as_deref() {
		None | Some("application/json") => false,
		Some("application/octet-stream") => true,
		Some(_) => {
			return json_response(
				StatusCode::UNSUPPORTED_MEDIA_TYPE,
				json!({ "error": "Unsupported Media Type. Use application/json or application/octet-stream" }),
			);
		}
	};
	let (tenant, claims) = match http_caller(&app, &headers).await {
		Ok(c) => c,
		Err(r) => return *r,
	};
	let (encoding, payload) = if binary {
		(Encoding::Binary, body.to_vec())
	} else {
		let value: Value = if body.is_empty() {
			json!({})
		} else {
			serde_json::from_slice(&body).unwrap_or(Value::Null)
		};
		if !value.is_object() {
			return json_response(
				StatusCode::UNPROCESSABLE_ENTITY,
				json!({ "errors": { "payload": ["is invalid"] } }),
			);
		}
		(Encoding::Json, sorted(value).to_string().into_bytes())
	};
	if payload.len() as i64 > tenant.max_payload_size_in_kb * 1000 + 500 {
		return json_response(
			StatusCode::UNPROCESSABLE_ENTITY,
			json!({ "errors": { "payload": ["Payload size exceeds tenant limit"] } }),
		);
	}
	let rt = app.hub.tenant(tenant.clone());
	if rt.events.add(1, tenant.max_events_per_second) {
		return json_response(
			StatusCode::TOO_MANY_REQUESTS,
			json!({ "message": "You have exceeded your rate limit" }),
		);
	}
	let private = matches!(params.get("private").map(String::as_str), Some("true"));
	if private && !write_allowed(&app, &tenant, &claims, &headers, &topic).await {
		return json_response(StatusCode::FORBIDDEN, json!({ "message": "Unauthorized" }));
	}
	hub::deliver_user(
		&rt,
		&TopicKey {
			name: topic,
			private,
		},
		None,
		hub::UserMessage {
			event: &event,
			encoding,
			payload: &payload,
			metadata: None,
			id: None,
		},
	);
	StatusCode::ACCEPTED.into_response()
}

async fn write_allowed(
	app: &App,
	tenant: &tenants::Tenant,
	claims: &Map<String, Value>,
	headers: &HeaderMap,
	topic: &str,
) -> bool {
	let Some(database) = &tenant.database else {
		return false;
	};
	let Ok(pool) = app.dbs.pool(&tenant.external_id, database).await else {
		return false;
	};
	let mut h = Map::new();
	for (name, value) in headers.iter() {
		if let Ok(v) = value.to_str() {
			h.insert(name.as_str().to_string(), Value::String(v.to_string()));
		}
	}
	let ctx = AuthContext {
		topic: topic.to_string(),
		role: claims
			.get("role")
			.and_then(Value::as_str)
			.unwrap_or_default()
			.to_string(),
		sub: claims
			.get("sub")
			.and_then(Value::as_str)
			.map(str::to_string),
		claims: claims.clone(),
		headers: h,
	};
	matches!(db::authorize_write(&pool, &ctx, "broadcast", Policies::default()).await, Ok(p) if p.broadcast_write == Some(true))
}

// --- metrics ------------------------------------------------------------------------------

async fn metrics(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
	if !admin_ok(&headers, &app.config.metrics_jwt_secret) {
		return StatusCode::FORBIDDEN.into_response();
	}
	let mut out = String::new();
	let series: [(&str, &str); 6] = [
		("realtime_connections_connected", "gauge"),
		("realtime_channel_events", "counter"),
		("realtime_channel_presence_events", "counter"),
		("realtime_channel_db_events", "counter"),
		("realtime_channel_joins", "counter"),
		("realtime_channel_output_bytes", "counter"),
	];
	let all = app.hub.all();
	for (name, kind) in series {
		out.push_str(&format!("# TYPE {name} {kind}\n"));
		for rt in &all {
			let c = &rt.counters;
			let v = match name {
				"realtime_connections_connected" => rt.connections() as u64,
				"realtime_channel_events" => c.events.load(Ordering::Relaxed),
				"realtime_channel_presence_events" => c.presence_events.load(Ordering::Relaxed),
				"realtime_channel_db_events" => c.db_events.load(Ordering::Relaxed),
				"realtime_channel_joins" => c.joins.load(Ordering::Relaxed),
				_ => c.output_bytes.load(Ordering::Relaxed),
			};
			out.push_str(&format!(
				"{name}{{tenant=\"{}\"}} {v}\n",
				rt.id.replace('"', "")
			));
		}
	}
	([("content-type", "text/plain; version=0.0.4")], out).into_response()
}

#[cfg(test)]
mod tests {
	use super::*;
	use axum::http::HeaderValue;

	#[test]
	fn the_exchange_answers_only_a_door() {
		let key = "a-door-key-of-some-length";
		let mut headers = HeaderMap::new();
		// A token that would verify is not enough: what is checked first is who asks.
		headers.insert(
			"authorization",
			HeaderValue::from_static("Bearer eyJhbGciOiJFZERTQSJ9.e30.c2ln"),
		);
		headers.insert(
			"x-forwarded-host",
			HeaderValue::from_static("abc.api.example"),
		);
		assert!(!door_ok(&headers, Some(key)), "no door header");
		headers.insert(
			DOOR_HEADER,
			HeaderValue::from_static("a-door-key-of-some-lengtX"),
		);
		assert!(!door_ok(&headers, Some(key)), "the wrong key");
		headers.insert(DOOR_HEADER, HeaderValue::from_static("a-door-key"));
		assert!(!door_ok(&headers, Some(key)), "a prefix of it");
		headers.insert(
			DOOR_HEADER,
			HeaderValue::from_static("a-door-key-of-some-length"),
		);
		assert!(door_ok(&headers, Some(key)));
		assert!(
			!door_ok(&headers, None),
			"no key configured: closed to everyone"
		);
	}
}
