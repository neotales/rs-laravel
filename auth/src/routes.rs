//! Native Laravel `Router` endpoints implementing the Vaelspire HTTP auth contract.

use std::fmt;

use laravel::axum::Json;
use laravel::axum::body::to_bytes;
use laravel::axum::http::{HeaderValue, StatusCode, header};
use laravel::axum::response::{IntoResponse as AxumIntoResponse, Response as AxumResponse};
use laravel::container::Inject;
use laravel::http::{Request, Response};
use laravel::routing::Router;
#[cfg(any(feature = "password", feature = "apikeys"))]
use neotales_laravel_auth_core::User;
use neotales_laravel_auth_core::{AuthError, Id, Membership, MembershipStatus, Purpose, Timestamp};
#[cfg(feature = "session")]
use neotales_laravel_auth_engine::SessionInfo;
#[cfg(feature = "password")]
use neotales_laravel_auth_engine::hash_password;
#[cfg(all(feature = "password", feature = "session"))]
use neotales_laravel_auth_engine::{
    FinishedSignIn, IntoFinishedSignIn, SignInOutcome, verify_password,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::json;
#[cfg(feature = "password")]
use zeroize::Zeroizing;

use crate::config::{CsrfPolicy, TokenKind, VaelspireAuthConfig};
use crate::service::{SharedAuthStore, VaelspireAuth};

const MAX_AUTH_BODY_BYTES: usize = 1024 * 1024;

pub(crate) fn mount_auth_routes(route: &mut Router, config: &VaelspireAuthConfig) {
    let trimmed = config.prefix.trim_matches('/');
    let has_proof_hook = config.on_proof.is_some();
    let enable_apikeys = cfg!(feature = "apikeys") && config.api_key_prefix.is_some();
    let enable_roles = config.roles;

    let register = move |route: &mut Router| {
        #[cfg(feature = "password")]
        route.post("/sign-up", sign_up);

        #[cfg(all(feature = "password", feature = "session"))]
        route.post("/sign-in", sign_in);

        #[cfg(feature = "session")]
        {
            route.post("/sign-out", sign_out);
            route.get("/session", session);
            route.get("/sessions", sessions);
            route.delete("/sessions", revoke_others);
            route.delete("/sessions/all", revoke_all);
            route.delete("/sessions/{session_id}", revoke_session);
            #[cfg(feature = "password")]
            route.post("/password/change", change_password);
            route.post("/email/change", change_email);
            route.delete("/user", delete_user);
        }

        if has_proof_hook {
            route.post("/email/verify/request", email_verify_request);
        }
        route.post("/email/verify", email_verify);

        #[cfg(feature = "email-signin")]
        {
            if has_proof_hook {
                route.post("/email/sign-in/request", email_signin_request);
            }
            route.post("/email/sign-in", email_signin);
        }

        #[cfg(feature = "password")]
        {
            if has_proof_hook {
                route.post("/password/reset/request", password_reset_request);
            }
            route.post("/password/reset", password_reset);
        }

        route.post("/memberships", create_membership);
        if has_proof_hook {
            route.post("/invitations", issue_invitation);
        }
        route.post("/invitations/accept", accept_invitation);

        if enable_apikeys {
            #[cfg(feature = "apikeys")]
            {
                route.post("/api-keys", issue_api_key);
                route.get("/api-keys/verify", verify_api_key);
                #[cfg(feature = "session")]
                route.delete("/api-keys/{id}", revoke_api_key);
            }
        }

        if enable_roles {
            route.post("/roles", create_role);
            route.post("/permissions", create_permission);
            route.post("/groups", create_group);
            route.post("/groups/{id}/members", add_group_member);
            route.delete("/groups/{id}/members/{membership_id}", remove_group_member);
        }
    };

    if trimmed.is_empty() {
        register(route);
    } else {
        let prefix = format!("/{trimmed}");
        route.prefix(&prefix).group(register);
    }
}

#[cfg(feature = "password")]
#[derive(Deserialize)]
#[serde(from = "String")]
struct Password(Zeroizing<String>);

#[cfg(feature = "password")]
impl From<String> for Password {
    fn from(value: String) -> Self {
        Self(Zeroizing::new(value))
    }
}

#[cfg(feature = "password")]
impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Password([redacted])")
    }
}

#[cfg(feature = "password")]
impl Password {
    fn into_bytes(mut self) -> Zeroizing<Vec<u8>> {
        let value = std::mem::take(&mut *self.0);
        Zeroizing::new(value.into_bytes())
    }
}

#[cfg(feature = "password")]
#[derive(Debug, Deserialize)]
struct Credentials {
    email: String,
    password: Password,
}

#[derive(Deserialize)]
struct EmailBody {
    email: String,
}

#[derive(Deserialize)]
struct TokenBody {
    token: String,
}

#[cfg(feature = "password")]
#[derive(Debug, Deserialize)]
struct PasswordResetBody {
    token: String,
    password: Password,
}

#[cfg(all(feature = "password", feature = "session"))]
#[derive(Debug, Deserialize)]
struct ChangePasswordBody {
    current_password: Password,
    new_password: Password,
}

#[cfg(feature = "session")]
#[derive(Deserialize)]
struct ChangeEmailBody {
    email: String,
}

#[derive(Deserialize)]
struct MembershipBody {
    user_id: String,
    #[serde(default)]
    status: Option<String>,
}

#[derive(Deserialize)]
struct InvitationBody {
    email: String,
    expires_at: String,
    #[serde(default)]
    role_ids: Vec<String>,
}

#[derive(Deserialize)]
struct NameBody {
    name: String,
}

#[derive(Deserialize)]
struct GroupMemberBody {
    membership_id: String,
}

#[cfg(feature = "apikeys")]
#[derive(Deserialize)]
struct ApiKeyBody {
    user_id: String,
    #[serde(default)]
    scopes: Vec<String>,
    expires_at: String,
}

fn now() -> Timestamp {
    Timestamp::now_utc()
}

fn axum_fail(status: StatusCode, message: &'static str) -> AxumResponse {
    (status, Json(json!({ "error": message }))).into_response()
}

fn fail(status: StatusCode, message: &'static str) -> Response {
    Response::from_http(axum_fail(status, message))
}

fn auth_error(err: AuthError) -> Response {
    let (status, message) = match err {
        AuthError::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
        AuthError::NotFound => (StatusCode::NOT_FOUND, "not found"),
        AuthError::Invalid => (StatusCode::BAD_REQUEST, "invalid input"),
        AuthError::Conflict => (StatusCode::CONFLICT, "conflict"),
        AuthError::Store => (StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
        AuthError::Unsupported => (StatusCode::NOT_IMPLEMENTED, "unsupported"),
    };
    fail(status, message)
}

fn accepted() -> Response {
    Response::from_http(
        (StatusCode::ACCEPTED, Json(json!({ "status": "accepted" }))).into_response(),
    )
}

fn ok_json(value: serde_json::Value) -> Response {
    Response::from_http((StatusCode::OK, Json(value)).into_response())
}

fn created_json(value: serde_json::Value) -> Response {
    Response::from_http((StatusCode::CREATED, Json(value)).into_response())
}

fn no_content() -> Response {
    Response::from_http(StatusCode::NO_CONTENT.into_response())
}

fn parse_id(value: &str) -> Result<Id, Response> {
    Id::parse_str(value).map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid identifier"))
}

fn parse_time(value: &str) -> Result<Timestamp, Response> {
    Timestamp::parse(value, &time::format_description::well_known::Rfc3339)
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid timestamp"))
}

fn localhost_origin(origin: &str) -> bool {
    ["http://localhost", "http://127.0.0.1", "http://[::1]"]
        .iter()
        .any(|host| {
            origin.strip_prefix(host).is_some_and(|rest| {
                rest.is_empty()
                    || rest.strip_prefix(':').is_some_and(|port| {
                        !port.is_empty()
                            && port.bytes().all(|byte| byte.is_ascii_digit())
                            && port.parse::<u16>().is_ok()
                    })
            })
        })
}

fn origin_ok(auth: &VaelspireAuth, request: &Request) -> bool {
    let Some(origin) = request.header(header::ORIGIN) else {
        return false;
    };
    match &auth.origins {
        None => localhost_origin(origin),
        Some(origins) => origins.iter().any(|allowed| allowed == origin),
    }
}

fn csrf_ok(auth: &VaelspireAuth, request: &Request) -> bool {
    match auth.csrf {
        CsrfPolicy::Disabled => true,
        CsrfPolicy::DoubleSubmit => {
            let Some(cookie) = request.cookie(&auth.csrf_cookie) else {
                return false;
            };
            let Some(hdr) = request.header(auth.csrf_header.as_str()) else {
                return false;
            };
            !cookie.is_empty() && cookie == hdr
        }
    }
}

fn guard(auth: &VaelspireAuth, request: &Request) -> Result<(), Response> {
    if !origin_ok(auth, request) {
        return Err(fail(StatusCode::FORBIDDEN, "origin"));
    }
    if !csrf_ok(auth, request) {
        return Err(fail(StatusCode::FORBIDDEN, "csrf"));
    }
    Ok(())
}

async fn json_body<T: DeserializeOwned>(request: Request) -> Result<T, Response> {
    let bytes = to_bytes(request.into_http().into_body(), MAX_AUTH_BODY_BYTES)
        .await
        .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid request"))?;
    serde_json::from_slice(&bytes).map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid request"))
}

#[cfg(feature = "password")]
async fn on_blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, AuthError> + Send + 'static,
) -> Result<T, Response> {
    match tokio::task::spawn_blocking(work).await {
        Ok(res) => res.map_err(auth_error),
        Err(_) => Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error")),
    }
}

fn call_for<'a>(
    auth: &'a VaelspireAuth,
    engine: &'a neotales_laravel_auth_engine::Auth<'a, SharedAuthStore>,
    request: &Request,
) -> neotales_laravel_auth_engine::Call<'a, SharedAuthStore> {
    let mut call = engine.call();
    let ip = client_ip(auth, request);
    if let Some(ref addr) = ip {
        call = call.ip(addr.as_str());
    }
    if let Some(ua) = request.header(header::USER_AGENT) {
        call = call.user_agent(ua);
    }
    call
}

fn client_ip(auth: &VaelspireAuth, request: &Request) -> Option<String> {
    if auth.trust_proxy
        && let Some(forwarded) = request.header("x-forwarded-for")
        && let Some(first) = forwarded.split(',').next()
    {
        let first = first.trim();
        if !first.is_empty() {
            return Some(first.to_owned());
        }
    }
    let ip = request.ip();
    if ip.is_unspecified() {
        None
    } else {
        Some(ip.to_string())
    }
}

fn cookie_value(auth: &VaelspireAuth, name: &str, value: &str, http_only: bool) -> String {
    let mut text = format!("{name}={value}; Path=/; SameSite=Lax");
    if http_only {
        text.push_str("; HttpOnly");
    }
    if auth.cookie_secure {
        text.push_str("; Secure");
    }
    text
}

fn cleared_cookie(auth: &VaelspireAuth, name: &str, http_only: bool) -> String {
    let mut text = format!("{name}=; Path=/; SameSite=Lax; Max-Age=0");
    if http_only {
        text.push_str("; HttpOnly");
    }
    if auth.cookie_secure {
        text.push_str("; Secure");
    }
    text
}

fn append_cookie(response: &mut Response, value: &str) {
    if let Ok(header_val) = HeaderValue::from_str(value) {
        response
            .headers_mut()
            .append(header::SET_COOKIE, header_val);
    }
}

#[cfg(feature = "session")]
fn ensure_csrf_cookie(had_csrf_cookie: bool, auth: &VaelspireAuth, response: &mut Response) {
    if !had_csrf_cookie {
        let token = Id::now_v7().simple().to_string();
        let value = cookie_value(auth, &auth.csrf_cookie, &token, false);
        append_cookie(response, &value);
    }
}

#[cfg(any(feature = "password", feature = "email-signin"))]
fn session_json(session: &neotales_laravel_auth_core::Session) -> serde_json::Value {
    json!({
        "user_id": session.user_id.to_string(),
        "tenant_id": session.tenant_id.to_string(),
        "expires_at": session.expires_at.unix_timestamp(),
    })
}

#[cfg(feature = "session")]
fn session_list_json(sessions: &[SessionInfo]) -> serde_json::Value {
    json!({
        "sessions": sessions
            .iter()
            .map(|session| json!({
                "id": session.id.to_string(),
                "expires_at": session.expires_at.unix_timestamp(),
                "current": session.current,
            }))
            .collect::<Vec<_>>(),
    })
}

fn membership_json(membership: &Membership) -> serde_json::Value {
    json!({
        "id": membership.id.to_string(),
        "tenant_id": membership.tenant_id.to_string(),
        "user_id": membership.user_id.to_string(),
        "status": membership.status.as_str(),
    })
}

#[cfg(feature = "session")]
async fn resolve_presented_session(
    auth: &VaelspireAuth,
    engine: &neotales_laravel_auth_engine::Auth<'_, SharedAuthStore>,
    request: &Request,
) -> Result<(neotales_laravel_auth_core::Session, Option<String>), Response> {
    let Some(token) = request.cookie(&auth.session_cookie) else {
        return Err(fail(StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    if token.is_empty() {
        return Err(fail(StatusCode::UNAUTHORIZED, "unauthorized"));
    }
    let (session, extended) = engine
        .resolve_session_sliding(&token, now())
        .await
        .map_err(|_| fail(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    let refresh = if extended {
        let ttl_secs = engine.call();
        let _ = ttl_secs;
        Some(cookie_value(auth, &auth.session_cookie, &token, true))
    } else {
        None
    };
    Ok((session, refresh))
}

#[cfg(feature = "password")]
async fn sign_up(auth: Inject<VaelspireAuth>, request: Request) -> Response {
    if let Err(resp) = guard(&auth, &request) {
        return resp;
    }
    let engine = auth.engine();
    let call = call_for(&auth, &engine, &request);
    let body: Credentials = match json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let password = body.password.into_bytes();
    let hash = match on_blocking(move || hash_password(&password)).await {
        Ok(h) => h,
        Err(resp) => return resp,
    };
    match call
        .sign_up(auth.tenant_id(), &body.email, &hash, now())
        .await
    {
        Ok(user) => created_json(json!({
            "user": {
                "id": user.id.to_string(),
                "tenant_id": user.tenant_id.to_string(),
                "email": user.email,
            }
        })),
        Err(err) => auth_error(err),
    }
}

#[cfg(all(feature = "password", feature = "session"))]
async fn sign_in(auth: Inject<VaelspireAuth>, request: Request) -> Response {
    if let Err(resp) = guard(&auth, &request) {
        return resp;
    }
    let engine = auth.engine();
    let call = call_for(&auth, &engine, &request);
    let body: Credentials = match json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let attempt = match call
        .begin_sign_in(auth.tenant_id(), &body.email, now())
        .await
    {
        Ok(a) => a,
        Err(err) => return auth_error(err),
    };
    let stored = attempt.password_hash().to_owned();
    let rehash = attempt.needs_rehash();
    let password = body.password.into_bytes();
    let checked = on_blocking(move || -> Result<(bool, Option<String>), AuthError> {
        if !verify_password(&password, &stored).unwrap_or(false) {
            return Ok((false, None));
        }
        let replacement_hash = if rehash {
            Some(hash_password(&password)?)
        } else {
            None
        };
        Ok((true, replacement_hash))
    })
    .await;
    let (verified, replacement) = match checked {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let outcome = if verified {
        SignInOutcome::Verified {
            replacement_hash: replacement.as_deref(),
        }
    } else {
        SignInOutcome::Failed
    };
    match call
        .finish_sign_in(attempt, outcome, now())
        .await
        .map(IntoFinishedSignIn::into_finished_sign_in)
    {
        Ok(FinishedSignIn::Session(issued)) => {
            issue_session_response(&auth, &engine, issued.token().expose()).await
        }
        Ok(FinishedSignIn::PendingToken(token)) => Response::from_http(
            (
                StatusCode::ACCEPTED,
                Json(json!({ "mfa_required": true, "token": token.expose() })),
            )
                .into_response(),
        ),
        Err(err) => auth_error(err),
    }
}

#[cfg(any(
    all(feature = "password", feature = "session"),
    feature = "email-signin"
))]
async fn issue_session_response(
    auth: &VaelspireAuth,
    engine: &neotales_laravel_auth_engine::Auth<'_, SharedAuthStore>,
    token: &str,
) -> Response {
    let mut response = match engine.resolve_session(token, now()).await {
        Ok(session) => ok_json(session_json(&session)),
        Err(_) => fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    };
    append_cookie(
        &mut response,
        &cookie_value(auth, &auth.session_cookie, token, true),
    );
    response
}

#[cfg(feature = "session")]
async fn sign_out(auth: Inject<VaelspireAuth>, request: Request) -> Response {
    if let Err(resp) = guard(&auth, &request) {
        return resp;
    }
    let engine = auth.engine();
    let call = call_for(&auth, &engine, &request);
    let token = request.cookie(&auth.session_cookie);
    let result = match token {
        Some(t) if !t.is_empty() => call.sign_out(&t, now()).await,
        _ => Ok(()),
    };
    let mut response = match result {
        Ok(()) => no_content(),
        Err(err) => auth_error(err),
    };
    append_cookie(
        &mut response,
        &cleared_cookie(&auth, &auth.session_cookie, true),
    );
    response
}

#[cfg(feature = "session")]
async fn session(auth: Inject<VaelspireAuth>, request: Request) -> Response {
    let had_csrf = request.cookie(&auth.csrf_cookie).is_some();
    let engine = auth.engine();
    let mut response = match resolve_presented_session(&auth, &engine, &request).await {
        Ok((sess, refresh)) => {
            let mut resp = ok_json(session_json(&sess));
            if let Some(cookie) = refresh {
                append_cookie(&mut resp, &cookie);
            }
            resp
        }
        Err(resp) => resp,
    };
    ensure_csrf_cookie(had_csrf, &auth, &mut response);
    response
}

#[cfg(feature = "session")]
async fn sessions(auth: Inject<VaelspireAuth>, request: Request) -> Response {
    let had_csrf = request.cookie(&auth.csrf_cookie).is_some();
    let engine = auth.engine();
    let mut response = match resolve_presented_session(&auth, &engine, &request).await {
        Ok((sess, _)) => match engine.list_sessions(&sess, now()).await {
            Ok(list) => ok_json(session_list_json(&list)),
            Err(err) => auth_error(err),
        },
        Err(resp) => resp,
    };
    ensure_csrf_cookie(had_csrf, &auth, &mut response);
    response
}

#[cfg(feature = "session")]
async fn revoke_session(auth: Inject<VaelspireAuth>, request: Request) -> Response {
    if let Err(resp) = guard(&auth, &request) {
        return resp;
    }
    let engine = auth.engine();
    let (sess, _) = match resolve_presented_session(&auth, &engine, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(raw_id) = request.route("session_id") else {
        return fail(StatusCode::BAD_REQUEST, "invalid identifier");
    };
    let id = match parse_id(raw_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let call = call_for(&auth, &engine, &request);
    match call.revoke_session(&sess, id, now()).await {
        Ok(()) => {
            let mut response = no_content();
            if id == sess.id {
                append_cookie(
                    &mut response,
                    &cleared_cookie(&auth, &auth.session_cookie, true),
                );
            }
            response
        }
        Err(err) => auth_error(err),
    }
}

#[cfg(feature = "session")]
async fn revoke_others(auth: Inject<VaelspireAuth>, request: Request) -> Response {
    if let Err(resp) = guard(&auth, &request) {
        return resp;
    }
    let engine = auth.engine();
    let (sess, _) = match resolve_presented_session(&auth, &engine, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let call = call_for(&auth, &engine, &request);
    match call.revoke_other_sessions(&sess, now()).await {
        Ok(()) => no_content(),
        Err(err) => auth_error(err),
    }
}

#[cfg(feature = "session")]
async fn revoke_all(auth: Inject<VaelspireAuth>, request: Request) -> Response {
    if let Err(resp) = guard(&auth, &request) {
        return resp;
    }
    let engine = auth.engine();
    let (sess, _) = match resolve_presented_session(&auth, &engine, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let call = call_for(&auth, &engine, &request);
    match call.revoke_all_sessions(&sess, now()).await {
        Ok(()) => {
            let mut response = no_content();
            append_cookie(
                &mut response,
                &cleared_cookie(&auth, &auth.session_cookie, true),
            );
            response
        }
        Err(err) => auth_error(err),
    }
}

#[cfg(all(feature = "password", feature = "session"))]
async fn change_password(auth: Inject<VaelspireAuth>, request: Request) -> Response {
    if let Err(resp) = guard(&auth, &request) {
        return resp;
    }
    let engine = auth.engine();
    let (sess, _) = match resolve_presented_session(&auth, &engine, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let call = call_for(&auth, &engine, &request);
    let body: ChangePasswordBody = match json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let credential = match engine.credential(sess.user_id).await {
        Ok(c) => c,
        Err(err) => return auth_error(err),
    };
    let stored = credential.password_hash.clone();
    let current = body.current_password.into_bytes();
    let new = body.new_password.into_bytes();
    let checked = on_blocking(move || -> Result<Option<String>, AuthError> {
        if !verify_password(&current, &stored).unwrap_or(false) {
            return Ok(None);
        }
        hash_password(&new).map(Some)
    })
    .await;
    let hash = match checked {
        Ok(Some(h)) => h,
        Ok(None) => return fail(StatusCode::UNAUTHORIZED, "unauthorized"),
        Err(resp) => return resp,
    };
    match call
        .change_password(&sess, &credential.password_hash, &hash, now())
        .await
    {
        Ok(()) => no_content(),
        Err(err) => auth_error(err),
    }
}

#[cfg(feature = "session")]
async fn change_email(auth: Inject<VaelspireAuth>, request: Request) -> Response {
    if let Err(resp) = guard(&auth, &request) {
        return resp;
    }
    let engine = auth.engine();
    let (sess, _) = match resolve_presented_session(&auth, &engine, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let call = call_for(&auth, &engine, &request);
    let body: ChangeEmailBody = match json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    match call.change_email(&sess, &body.email, now()).await {
        Ok(()) => no_content(),
        Err(err) => auth_error(err),
    }
}

#[cfg(feature = "session")]
async fn delete_user(auth: Inject<VaelspireAuth>, request: Request) -> Response {
    if let Err(resp) = guard(&auth, &request) {
        return resp;
    }
    let engine = auth.engine();
    let (sess, _) = match resolve_presented_session(&auth, &engine, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let call = call_for(&auth, &engine, &request);
    match call.delete_user(&sess, now()).await {
        Ok(()) => {
            let mut response = no_content();
            append_cookie(
                &mut response,
                &cleared_cookie(&auth, &auth.session_cookie, true),
            );
            response
        }
        Err(err) => auth_error(err),
    }
}

fn dispatch_proof(
    auth: &VaelspireAuth,
    email: &str,
    kind: TokenKind,
    result: Result<neotales_laravel_auth_engine::Secret, AuthError>,
) -> Response {
    match result {
        Ok(secret) => {
            if let Some(sink) = &auth.on_proof {
                sink(email, kind, &secret);
            }
            accepted()
        }
        Err(AuthError::Store) => auth_error(AuthError::Store),
        Err(_) => accepted(),
    }
}

async fn email_verify_request(auth: Inject<VaelspireAuth>, request: Request) -> Response {
    if let Err(resp) = guard(&auth, &request) {
        return resp;
    }
    let engine = auth.engine();
    let call = call_for(&auth, &engine, &request);
    let body: EmailBody = match json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let result = call
        .issue_proof(auth.tenant_id(), &body.email, Purpose::VerifyEmail, now())
        .await;
    dispatch_proof(&auth, &body.email, TokenKind::EmailVerification, result)
}

async fn email_verify(auth: Inject<VaelspireAuth>, request: Request) -> Response {
    if let Err(resp) = guard(&auth, &request) {
        return resp;
    }
    let engine = auth.engine();
    let call = call_for(&auth, &engine, &request);
    let body: TokenBody = match json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    match call.verify_email(&body.token, now()).await {
        Ok(user) => ok_json(json!({ "user_id": user.to_string() })),
        Err(err) => auth_error(err),
    }
}

#[cfg(feature = "email-signin")]
async fn email_signin_request(auth: Inject<VaelspireAuth>, request: Request) -> Response {
    if let Err(resp) = guard(&auth, &request) {
        return resp;
    }
    let engine = auth.engine();
    let call = call_for(&auth, &engine, &request);
    let body: EmailBody = match json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let email = body.email.trim().to_lowercase();
    let result = call
        .issue_proof(auth.tenant_id(), &email, Purpose::EmailOtp, now())
        .await;
    match result {
        Ok(secret) => {
            if let Some(sink) = &auth.on_proof {
                sink(&email, TokenKind::EmailSignIn, &secret);
            }
            accepted()
        }
        Err(AuthError::Invalid) => auth_error(AuthError::Invalid),
        Err(AuthError::Store) => auth_error(AuthError::Store),
        Err(_) => accepted(),
    }
}

#[cfg(feature = "email-signin")]
async fn email_signin(auth: Inject<VaelspireAuth>, request: Request) -> Response {
    if let Err(resp) = guard(&auth, &request) {
        return resp;
    }
    let engine = auth.engine();
    let call = call_for(&auth, &engine, &request);
    let body: TokenBody = match json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    match call.sign_in_with_email_proof(&body.token, now()).await {
        Ok(issued) => issue_session_response(&auth, &engine, issued.token().expose()).await,
        Err(err) => auth_error(err),
    }
}

#[cfg(feature = "password")]
async fn password_reset_request(auth: Inject<VaelspireAuth>, request: Request) -> Response {
    if let Err(resp) = guard(&auth, &request) {
        return resp;
    }
    let engine = auth.engine();
    let call = call_for(&auth, &engine, &request);
    let body: EmailBody = match json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let result = call
        .issue_proof(auth.tenant_id(), &body.email, Purpose::ResetPassword, now())
        .await;
    dispatch_proof(&auth, &body.email, TokenKind::PasswordReset, result)
}

#[cfg(feature = "password")]
async fn password_reset(auth: Inject<VaelspireAuth>, request: Request) -> Response {
    if let Err(resp) = guard(&auth, &request) {
        return resp;
    }
    let engine = auth.engine();
    let call = call_for(&auth, &engine, &request);
    let body: PasswordResetBody = match json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let password = body.password.into_bytes();
    let hash = match on_blocking(move || hash_password(&password)).await {
        Ok(h) => h,
        Err(resp) => return resp,
    };
    match call.reset_password(&body.token, &hash, now()).await {
        Ok(()) => no_content(),
        Err(err) => auth_error(err),
    }
}

async fn create_membership(auth: Inject<VaelspireAuth>, request: Request) -> Response {
    if let Err(resp) = guard(&auth, &request) {
        return resp;
    }
    let engine = auth.engine();
    let call = call_for(&auth, &engine, &request);
    let body: MembershipBody = match json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let user = match parse_id(&body.user_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let status = match body.status.as_deref() {
        None => MembershipStatus::Active,
        Some(raw) => match MembershipStatus::parse(raw) {
            Ok(s) => s,
            Err(_) => return fail(StatusCode::BAD_REQUEST, "invalid status"),
        },
    };
    match call
        .create_membership(auth.tenant_id(), user, status, now())
        .await
    {
        Ok(membership) => created_json(membership_json(&membership)),
        Err(err) => auth_error(err),
    }
}

async fn issue_invitation(auth: Inject<VaelspireAuth>, request: Request) -> Response {
    if let Err(resp) = guard(&auth, &request) {
        return resp;
    }
    let engine = auth.engine();
    let call = call_for(&auth, &engine, &request);
    let body: InvitationBody = match json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let expires_at = match parse_time(&body.expires_at) {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let mut role_ids = Vec::with_capacity(body.role_ids.len());
    for raw in &body.role_ids {
        match parse_id(raw) {
            Ok(id) => role_ids.push(id),
            Err(resp) => return resp,
        }
    }
    match call
        .issue_invitation(auth.tenant_id(), &body.email, expires_at, role_ids, now())
        .await
    {
        Ok(token) => {
            if let Some(sink) = &auth.on_proof {
                sink(&body.email, TokenKind::Invitation, &token);
            }
            accepted()
        }
        Err(err) => auth_error(err),
    }
}

async fn accept_invitation(auth: Inject<VaelspireAuth>, request: Request) -> Response {
    if let Err(resp) = guard(&auth, &request) {
        return resp;
    }
    let engine = auth.engine();
    let call = call_for(&auth, &engine, &request);
    let body: TokenBody = match json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    match call.accept_invitation(&body.token, now()).await {
        Ok(membership) => ok_json(membership_json(&membership)),
        Err(err) => auth_error(err),
    }
}

async fn create_role(auth: Inject<VaelspireAuth>, request: Request) -> Response {
    if let Err(resp) = guard(&auth, &request) {
        return resp;
    }
    let body: NameBody = match json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    match auth
        .engine()
        .create_role(auth.tenant_id(), &body.name)
        .await
    {
        Ok(id) => created_json(json!({ "id": id.to_string() })),
        Err(err) => auth_error(err),
    }
}

async fn create_permission(auth: Inject<VaelspireAuth>, request: Request) -> Response {
    if let Err(resp) = guard(&auth, &request) {
        return resp;
    }
    let body: NameBody = match json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    match auth
        .engine()
        .create_permission(auth.tenant_id(), &body.name)
        .await
    {
        Ok(id) => created_json(json!({ "id": id.to_string() })),
        Err(err) => auth_error(err),
    }
}

async fn create_group(auth: Inject<VaelspireAuth>, request: Request) -> Response {
    if let Err(resp) = guard(&auth, &request) {
        return resp;
    }
    let body: NameBody = match json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    match auth
        .engine()
        .create_group(auth.tenant_id(), &body.name, now())
        .await
    {
        Ok(id) => created_json(json!({ "id": id.to_string() })),
        Err(err) => auth_error(err),
    }
}

async fn add_group_member(auth: Inject<VaelspireAuth>, request: Request) -> Response {
    if let Err(resp) = guard(&auth, &request) {
        return resp;
    }
    let Some(raw_group) = request.route("id") else {
        return fail(StatusCode::BAD_REQUEST, "invalid identifier");
    };
    let group = match parse_id(raw_group) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let body: GroupMemberBody = match json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let membership = match parse_id(&body.membership_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    match auth
        .engine()
        .add_group_member(auth.tenant_id(), group, membership)
        .await
    {
        Ok(()) => no_content(),
        Err(err) => auth_error(err),
    }
}

async fn remove_group_member(auth: Inject<VaelspireAuth>, request: Request) -> Response {
    if let Err(resp) = guard(&auth, &request) {
        return resp;
    }
    let (Some(raw_group), Some(raw_member)) = (request.route("id"), request.route("membership_id"))
    else {
        return fail(StatusCode::BAD_REQUEST, "invalid identifier");
    };
    let group = match parse_id(raw_group) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let membership = match parse_id(raw_member) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    match auth
        .engine()
        .remove_group_member(auth.tenant_id(), group, membership)
        .await
    {
        Ok(()) => no_content(),
        Err(err) => auth_error(err),
    }
}

#[cfg(feature = "apikeys")]
async fn issue_api_key(auth: Inject<VaelspireAuth>, request: Request) -> Response {
    if let Err(resp) = guard(&auth, &request) {
        return resp;
    }
    let Some(keys) = auth.api_keys_with_default() else {
        return fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "api keys are not configured",
        );
    };
    let body: ApiKeyBody = match json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let user_id = match parse_id(&body.user_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let expires_at = match parse_time(&body.expires_at) {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let user = User {
        id: user_id,
        tenant_id: auth.tenant_id(),
        email: String::new(),
    };
    match keys.issue(&user, body.scopes, expires_at, now()).await {
        Ok(key) => created_json(json!({ "key": key.expose() })),
        Err(err) => auth_error(err),
    }
}

#[cfg(feature = "apikeys")]
async fn verify_api_key(auth: Inject<VaelspireAuth>, request: Request) -> Response {
    let Some(keys) = auth.api_keys_with_default() else {
        return fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "api keys are not configured",
        );
    };
    let Some(token) = request
        .header("x-api-key")
        .or_else(|| request.bearer_token())
    else {
        return fail(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    match keys.lookup(token, now()).await {
        Ok(key) => ok_json(json!({
            "id": key.id.to_string(),
            "tenant_id": key.tenant_id.to_string(),
            "user_id": key.user_id.to_string(),
            "prefix": key.prefix,
            "scopes": key.scopes,
            "expires_at": key.expires_at.unix_timestamp(),
        })),
        Err(err) => auth_error(err),
    }
}

#[cfg(all(feature = "apikeys", feature = "session"))]
async fn revoke_api_key(auth: Inject<VaelspireAuth>, request: Request) -> Response {
    if let Err(resp) = guard(&auth, &request) {
        return resp;
    }
    let engine = auth.engine();
    let (sess, _) = match resolve_presented_session(&auth, &engine, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(raw_id) = request.route("id") else {
        return fail(StatusCode::BAD_REQUEST, "invalid identifier");
    };
    let id = match parse_id(raw_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let Some(keys) = auth.api_keys_with_default() else {
        return fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "api keys are not configured",
        );
    };
    match keys.revoke(&sess, id, now()).await {
        Ok(()) => no_content(),
        Err(err) => auth_error(err),
    }
}
