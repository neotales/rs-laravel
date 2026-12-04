//! Integration tests for `neotales-laravel-dbapi`.

use std::time::Duration;

use base64::Engine as _;
use laravel::Application;
use laravel::cache::Store;
use laravel::container::Inject;
use laravel::http::{Request, StatusCode};
use laravel::session::{Identity, SessionStore, Write};
use laravel::testing::prelude::*;
use neotales_dbapi::{Dialect, QueryOptions, Value};
use neotales_laravel_dbapi::{DbapiConfig, DbapiExt, DbapiManager, DbapiSessionStore};

fn test_app_key() -> String {
    format!(
        "base64:{}",
        base64::engine::general_purpose::STANDARD.encode([0x11_u8; 32])
    )
}

#[tokio::test]
async fn dbapi_manager_session_and_cache_replace_database_drivers_without_sqlx() {
    let app = Application::configure()
        .with_env("APP_KEY", test_app_key())
        .with_env("SESSION_DRIVER", "database")
        .with_env("CACHE_STORE", "database")
        .with_dbapi(DbapiConfig::sqlite_memory())
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.post("/session/set", |req: Request| async move {
                    req.session()?.put("greeting", "hello-dbapi");
                    Ok::<_, laravel::Error>(StatusCode::NO_CONTENT)
                });
                route.get("/session/get", |req: Request| async move {
                    let val: Option<String> = req.session()?.get("greeting");
                    Ok::<_, laravel::Error>(val.unwrap_or_else(|| "missing".to_owned()))
                });
                route.post("/session/destroy", |req: Request| async move {
                    req.session()?.invalidate()?;
                    Ok::<_, laravel::Error>(StatusCode::NO_CONTENT)
                });
                route.get("/db-check", |db: Inject<DbapiManager>| async move {
                    let pool = db.default_pool()?;
                    assert_eq!(pool.dialect(), Some(Dialect::Sqlite));
                    let row = pool
                        .fetch_scalar_async("SELECT 2 + 2", QueryOptions::new())
                        .await
                        .map_err(|err| laravel::Error::msg(err.to_string()))?;
                    let Value::I64(n) = row else {
                        panic!("unexpected scalar {row:?}");
                    };
                    Ok::<_, laravel::Error>(n.to_string())
                });
            });
        })
        .create();

    app.boot().await.expect("boot app");

    // 1. Direct DbapiManager query inside a Laravel handler.
    app.get("/db-check")
        .await
        .assert_status(200)
        .assert_see("4");

    // 2. Database session round-trip across requests.
    let set_resp = app.post("/session/set").await;
    set_resp.assert_status(204);
    app.get("/session/get")
        .with_cookies_from(&set_resp)
        .await
        .assert_status(200)
        .assert_see("hello-dbapi");

    // 3. Invalidate destroys the session.
    let destroy_resp = app
        .post("/session/destroy")
        .with_cookies_from(&set_resp)
        .await;
    destroy_resp.assert_status(204);
    app.get("/session/get")
        .with_cookies_from(&destroy_resp)
        .await
        .assert_status(200)
        .assert_see("missing");

    // 4. Cache store (`CACHE_STORE=database`) through CacheManager inside Application::scope.
    app.scope(async || {
        let cache = laravel::cache::manager();
        let store = cache.default_store().expect("default database cache store");
        store
            .put("alpha", &"one".to_owned(), Duration::from_secs(60))
            .await
            .expect("cache put");
        assert_eq!(
            store.get::<String>("alpha").await.expect("cache get"),
            Some("one".to_owned())
        );
        assert!(
            !store
                .add("alpha", &"two".to_owned(), Duration::from_secs(60))
                .await
                .expect("add")
        );
        assert!(
            store
                .add("beta", &10_i64, Duration::from_secs(60))
                .await
                .expect("add int")
        );
        assert_eq!(
            store.increment("beta", 5).await.expect("increment"),
            Some(15)
        );
        assert!(store.forget("alpha").await.expect("forget"));
        assert_eq!(
            store.get::<String>("alpha").await.expect("after forget"),
            None
        );
        store.flush().await.expect("flush");
        assert_eq!(store.get::<i64>("beta").await.expect("after flush"), None);
    })
    .await;
}

#[tokio::test]
async fn dbapi_session_and_cache_unit_contracts() {
    let manager = DbapiManager::connect(&DbapiConfig::sqlite_memory())
        .await
        .expect("connect sqlite memory");
    let pool = manager.default_pool().expect("default pool");

    let sessions = DbapiSessionStore::new(pool.clone(), "custom_sessions").expect("session store");
    sessions
        .write(
            "sess-1",
            "payload-1".to_owned(),
            Duration::from_secs(60),
            &Identity::default(),
            Write::New,
        )
        .await
        .expect("write new");
    assert_eq!(
        sessions
            .read("sess-1", Duration::from_secs(60))
            .await
            .expect("read"),
        Some("payload-1".to_owned())
    );
    sessions.destroy("sess-1").await.expect("destroy");
    // Write::Existing after destroy must NOT resurrect the destroyed row.
    sessions
        .write(
            "sess-1",
            "payload-resurrect".to_owned(),
            Duration::from_secs(60),
            &Identity::default(),
            Write::Existing,
        )
        .await
        .expect("write existing after destroy");
    assert_eq!(
        sessions
            .read("sess-1", Duration::from_secs(60))
            .await
            .expect("read after destroy"),
        None
    );

    let cache =
        neotales_laravel_dbapi::DbapiCacheStore::new(pool, "custom_cache").expect("cache store");
    assert!(
        Store::compare_and_swap(&cache, "k", None, "v1".to_owned(), Duration::from_secs(60))
            .await
            .expect("cas none->v1")
    );
    assert!(
        !Store::compare_and_swap(&cache, "k", None, "v2".to_owned(), Duration::from_secs(60))
            .await
            .expect("cas stale none->v2")
    );
    assert!(
        Store::compare_and_swap(
            &cache,
            "k",
            Some("v1"),
            "v2".to_owned(),
            Duration::from_secs(60)
        )
        .await
        .expect("cas v1->v2")
    );
    assert_eq!(
        Store::get(&cache, "k").await.expect("get"),
        Some("v2".to_owned())
    );
    assert!(Store::prune(&cache).await.expect("prune"));
}
