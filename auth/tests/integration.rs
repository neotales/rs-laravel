//! End-to-end HTTP integration tests for `neotales-laravel-auth`.

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use laravel::Application;
use laravel::auth::{Access, Authenticate, Authenticated, policy};
use laravel::container::Inject;
use laravel::http::{Json, Request, StatusCode};
use laravel::testing::prelude::*;
use neotales_laravel_auth::{
    AuthMethod, AuthStore, Id, MembershipStatus, Timestamp, TokenKind, VaelspireApiKeyGuard,
    VaelspireAuth, VaelspireAuthConfig, VaelspireAuthExt, VaelspireGuard, VaelspireUser,
};
use neotales_laravel_dbapi::{DbapiConfig, DbapiExt};
use serde_json::json;

fn test_app_key() -> String {
    format!(
        "base64:{}",
        base64::engine::general_purpose::STANDARD.encode([0x22_u8; 32])
    )
}

const TEST_DIGEST_KEY: [u8; 32] = [0x42_u8; 32];
const LOCAL_ORIGIN: &str = "http://localhost:3000";
const CSRF_TOKEN: &str = "csrf-test-token-123";

struct ReportPolicy;

#[policy]
impl ReportPolicy {
    fn create(user: &VaelspireUser, is_editor: bool) -> Access {
        if is_editor || user.has_scope("reports:write") {
            Access::allow()
        } else {
            Access::deny("Missing editor role or reports:write scope.")
        }
    }
}

type ProofRecordList = Arc<Mutex<Vec<(String, TokenKind, String)>>>;

fn build_app(on_proof_sink: Option<ProofRecordList>) -> Application {
    let mut cfg = VaelspireAuthConfig::from_dbapi("acme", TEST_DIGEST_KEY)
        .cookie_secure(false)
        .api_keys("vsp")
        .roles(true)
        .auditing(true);

    if let Some(sink) = on_proof_sink {
        cfg = cfg.on_proof(move |email, kind, secret| {
            sink.lock()
                .unwrap()
                .push((email.to_owned(), kind, secret.expose().to_owned()));
        });
    }

    Application::configure()
        .with_env("APP_KEY", test_app_key())
        .with_env("SESSION_DRIVER", "database")
        .with_dbapi(DbapiConfig::sqlite_memory())
        .with_vaelspire_auth(cfg)
        .with_routing(|routing, _| {
            routing.web(|route| {
                route
                    .get(
                        "/protected",
                        |user: Authenticated<VaelspireUser>| async move {
                            let method = match &user.auth_method {
                                AuthMethod::Session { .. } => "session",
                                AuthMethod::ApiKey { .. } => "api_key",
                                AuthMethod::LaravelSession => "laravel_session",
                            };
                            Json(json!({
                                "user_id": user.id.to_string(),
                                "tenant_id": user.tenant_id.to_string(),
                                "method": method,
                            }))
                        },
                    )
                    .middleware(VaelspireAuth::middleware());

                route
                    .post(
                        "/reports",
                        |auth: Inject<VaelspireAuth>,
                         user: Authenticated<VaelspireUser>,
                         req: Request| async move {
                            let is_editor = auth
                                .has_role(user.id, "editor")
                                .await
                                .map_err(|_| laravel::abort_with(500, "rbac check failed"))?;
                            req.authorize(ReportPolicy::create, is_editor).await?;
                            Ok::<_, laravel::Error>(StatusCode::CREATED)
                        },
                    )
                    .middleware(Authenticate::via::<VaelspireGuard>());
            });

            routing.api(|route| {
                route
                    .get(
                        "/keys-only",
                        |user: Authenticated<VaelspireUser>| async move {
                            Json(json!({
                                "user_id": user.id.to_string(),
                                "scopes": user.scopes,
                            }))
                        },
                    )
                    .middleware(Authenticate::via::<VaelspireApiKeyGuard>());
            });
        })
        .create()
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn vaelspire_auth_replaces_builtin_laravel_auth_end_to_end() {
    let app = build_app(None);
    app.boot().await.expect("boot app");

    // 1. Fail-closed Origin + CSRF checks on state-changing routes.
    app.post("/auth/sign-up")
        .json(json!({
            "email": "alice@example.test",
            "password": "correct horse battery staple"
        }))
        .await
        .assert_status(403);

    app.post("/auth/sign-up")
        .header("origin", LOCAL_ORIGIN)
        .json(json!({
            "email": "alice@example.test",
            "password": "correct horse battery staple"
        }))
        .await
        .assert_status(403);

    // 2. Successful sign-up with valid Origin + double-submit CSRF.
    let signup = app
        .post("/auth/sign-up")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({
            "email": "alice@example.test",
            "password": "correct horse battery staple"
        }))
        .await;
    signup.assert_status(201);
    let user_id_str = signup.json()["user"]["id"].as_str().unwrap().to_owned();
    let user_id = Id::parse_str(&user_id_str).expect("valid user uuid");

    // 3. Proof-minting routes return 404 when `on_proof` is not configured.
    app.post("/auth/password/reset/request")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({ "email": "alice@example.test" }))
        .await
        .assert_status(404);

    // 4. Sign-in issues `HttpOnly` cookie and never puts the bearer token in the JSON body.
    let signin = app
        .post("/auth/sign-in")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({
            "email": "alice@example.test",
            "password": "correct horse battery staple"
        }))
        .await;
    signin.assert_status(200);
    signin.assert_cookie_present("neotales.session");
    let set_cookie = signin.header("set-cookie").expect("set-cookie header");
    assert!(
        set_cookie.contains("HttpOnly"),
        "session cookie must be HttpOnly: {set_cookie}"
    );
    let session_body = signin.json();
    assert_eq!(session_body["user_id"], user_id_str);
    assert!(session_body.get("token").is_none());

    // 5. `GET /auth/session` returns current session details.
    app.get("/auth/session")
        .with_cookies_from(&signin)
        .await
        .assert_status(200)
        .assert_json_path("user_id", user_id_str.as_str());

    // 6. Protected Laravel `web` route via `VaelspireGuard`: 401 without cookie, 200 with cookie.
    app.get("/protected").await.assert_status(401);
    app.get("/protected")
        .with_cookies_from(&signin)
        .await
        .assert_status(200)
        .assert_json_path("user_id", user_id_str.as_str())
        .assert_json_path("method", "session");

    // 7. Authorization policy backed by Vaelspire RBAC roles/scopes.
    app.post("/reports")
        .with_cookies_from(&signin)
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .await
        .assert_status(403);

    // Grant membership + editor role via VaelspireAuth and re-test policy.
    let auth = app.resolve::<VaelspireAuth>().await;
    let membership = auth
        .engine()
        .create_membership(
            auth.tenant_id(),
            user_id,
            MembershipStatus::Active,
            Timestamp::now_utc(),
        )
        .await
        .expect("membership");
    let editor_id = auth
        .engine()
        .create_role(auth.tenant_id(), "editor")
        .await
        .expect("create editor role");
    auth.store()
        .assign_role(membership.id, editor_id, None, Timestamp::now_utc())
        .await
        .expect("assign editor");
    assert!(
        auth.has_role(user_id, "editor").await.expect("has_role"),
        "assigned role must be visible"
    );

    app.post("/reports")
        .with_cookies_from(&signin)
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .await
        .assert_status(201);

    // 8. API keys work via `VaelspireApiKeyGuard` and `VaelspireGuard`.
    let expires_at = (Timestamp::now_utc() + time::Duration::hours(1))
        .format(&time::format_description::well_known::Rfc3339)
        .expect("rfc3339");
    let issued_key = app
        .post("/auth/api-keys")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({
            "user_id": user_id_str,
            "scopes": ["reports:write"],
            "expires_at": expires_at,
        }))
        .await;
    issued_key.assert_status(201);
    let raw_key = issued_key.json()["key"]
        .as_str()
        .expect("raw api key")
        .to_owned();
    assert!(raw_key.starts_with("vsp_"));

    app.get("/api/keys-only").await.assert_status(401);
    app.get("/api/keys-only")
        .header("authorization", format!("Bearer {raw_key}"))
        .await
        .assert_status(200)
        .assert_json_path("user_id", user_id_str.as_str());

    app.get("/protected")
        .header("authorization", format!("Bearer {raw_key}"))
        .await
        .assert_status(200)
        .assert_json_path("method", "api_key");

    // 9. Password change, session revocation, and sign-out invalidate protected access.
    app.post("/auth/password/change")
        .with_cookies_from(&signin)
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({
            "current_password": "correct horse battery staple",
            "new_password": "a brand new very strong passphrase"
        }))
        .await
        .assert_status(204);

    app.post("/auth/sign-out")
        .with_cookies_from(&signin)
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .await
        .assert_status(204);

    app.get("/protected")
        .with_cookies_from(&signin)
        .await
        .assert_status(401);
}

#[tokio::test]
async fn proof_routes_work_when_on_proof_callback_is_configured() {
    let proofs = Arc::new(Mutex::new(Vec::new()));
    let app = build_app(Some(Arc::clone(&proofs)));
    app.boot().await.expect("boot app");

    app.post("/auth/sign-up")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({
            "email": "bob@example.test",
            "password": "initial strong passphrase"
        }))
        .await
        .assert_status(201);

    app.post("/auth/password/reset/request")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({ "email": "bob@example.test" }))
        .await
        .assert_status(202);

    let captured = proofs.lock().unwrap().clone();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].0, "bob@example.test");
    assert_eq!(captured[0].1, TokenKind::PasswordReset);

    app.post("/auth/password/reset")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({
            "token": captured[0].2,
            "password": "rotated strong passphrase"
        }))
        .await
        .assert_status(204);

    app.post("/auth/sign-in")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF_TOKEN)
        .header("x-csrf-token", CSRF_TOKEN)
        .json(json!({
            "email": "bob@example.test",
            "password": "rotated strong passphrase"
        }))
        .await
        .assert_status(200);
}
