//! Tests de l'API HTTP : authentification, RBAC, en-têtes de sécurité,
//! cycle d'une opération, métriques et conformité.

#![allow(clippy::unwrap_used)]

mod common;

use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use common::{SPEC, good_release, harness_with};
use serde_json::{Value, json};
use socle::api::{AppState, router};
use socle::auth::Authenticator;
use tower::ServiceExt;

struct Api {
    app: axum::Router,
    admin: String,
    erp: String,
    viewer: String,
    _h: common::Harness,
}

async fn api() -> Api {
    api_with(SPEC, |_| {}).await
}

async fn api_with(spec: &str, tune: impl FnOnce(&mut socle::engine::EngineConfig)) -> Api {
    let h = harness_with(spec, tune).await;
    let e = &h.engine;
    let (_, admin) = e
        .create_token(
            None,
            "admin",
            "root@example.org",
            vec!["platform".into()],
            None,
        )
        .await
        .unwrap();
    let (_, erp) = e
        .create_token(None, "ci", "github:acme/erp", vec!["erp".into()], None)
        .await
        .unwrap();
    let (_, viewer) = e
        .create_token(
            None,
            "lecture",
            "auditor@example.org",
            vec!["audit".into()],
            None,
        )
        .await
        .unwrap();
    let auth = Arc::new(Authenticator::new(Arc::clone(&h.engine), None));
    Api {
        app: router(AppState {
            engine: Arc::clone(&h.engine),
            auth,
        }),
        admin,
        erp,
        viewer,
        _h: h,
    }
}

async fn call(
    app: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut req = Request::builder().method(method).uri(path);
    if let Some(t) = token {
        req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    let req = match body {
        Some(b) => req
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(b.to_string()))
            .unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    (status, headers, bytes)
}

fn json_of(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap_or(Value::Null)
}

#[tokio::test]
async fn public_endpoints_and_security_headers() {
    let a = api().await;
    let (s, _, body) = call(&a.app, "GET", "/healthz", None, None).await;
    assert_eq!((s, body.as_slice()), (StatusCode::OK, b"ok".as_slice()));
    let (s, headers, body) = call(&a.app, "GET", "/", None, None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(String::from_utf8_lossy(&body).contains("/assets/app.js"));
    let csp = headers
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("script-src 'self'") && csp.contains("frame-ancestors 'none'"));
    assert_eq!(
        headers.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );
    let (s, _, body) = call(&a.app, "GET", "/metrics", None, None).await;
    assert_eq!(s, StatusCode::OK);
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains("socle_build_info") && text.contains("socle_backup_rpo_compliant"));
    assert!(
        text.contains("socle_notifications{state=\"pending\"} 0"),
        "{text}"
    );
    assert!(text.contains("\nsocle_audit_events_total "), "{text}");
}

#[tokio::test]
async fn authentication_is_required() {
    let a = api().await;
    let (s, headers, body) = call(&a.app, "GET", "/api/v1/whoami", None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(headers.get(header::WWW_AUTHENTICATE).unwrap(), "Bearer");
    assert_eq!(json_of(&body)["error"]["code"], "unauthenticated");
    let (s, _, _) = call(
        &a.app,
        "GET",
        "/api/v1/whoami",
        Some("socle_pat_faux"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, body) = call(&a.app, "GET", "/api/v1/whoami", Some(&a.admin), None).await;
    assert_eq!(s, StatusCode::OK);
    let who = json_of(&body);
    assert_eq!(who["is_admin"], true);
    // Les rôles viennent des liaisons d'accès, pas des noms d'équipes.
    assert_eq!(who["teams"], serde_json::json!(["platform"]));
    assert_eq!(who["roles"], serde_json::json!(["admin"]));
}

#[tokio::test]
async fn operation_lifecycle_over_http() {
    let a = api().await;
    let release = serde_json::to_value(good_release("1.0.0", 'a')).unwrap();
    let (s, _, body) = call(
        &a.app,
        "POST",
        "/api/v1/releases",
        Some(&a.erp),
        Some(release),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));

    let req = json!({"environment": "dev", "action": {"kind": "deploy", "service": "erp-app", "release": "1.0.0"}, "reason": "CI"});
    let (s, _, body) = call(
        &a.app,
        "POST",
        "/api/v1/operations/preview",
        Some(&a.erp),
        Some(req.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(json_of(&body)["report"]["decision"], "proceed");

    let (s, _, body) = call(
        &a.app,
        "POST",
        "/api/v1/operations",
        Some(&a.erp),
        Some(req.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let id = json_of(&body)["id"].as_str().unwrap().to_string();
    let (s, _, body) = call(
        &a.app,
        "GET",
        &format!("/api/v1/operations/{id}"),
        Some(&a.viewer),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(json_of(&body)["status"], "queued");

    // RBAC : un lecteur ne peut pas déployer ; un déployeur ne lit pas l'audit.
    let (s, _, body) = call(
        &a.app,
        "POST",
        "/api/v1/operations",
        Some(&a.viewer),
        Some(req),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(json_of(&body)["error"]["code"], "forbidden");
    let (s, _, _) = call(&a.app, "GET", "/api/v1/audit", Some(&a.erp), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Requête invalide : champ inconnu refusé.
    let bad = json!({"environment": "dev", "action": {"kind": "deploy", "service": "erp-app", "release": "1.0.0", "x": 1}});
    let (s, _, _) = call(
        &a.app,
        "POST",
        "/api/v1/operations",
        Some(&a.erp),
        Some(bad),
    )
    .await;
    assert!(s.is_client_error());

    let (s, _, body) = call(&a.app, "GET", "/api/v1/audit/verify", Some(&a.admin), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(json_of(&body)["valid"], true);

    let (s, headers, body) = call(
        &a.app,
        "GET",
        "/api/v1/compliance?days=30&format=md",
        Some(&a.admin),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        headers
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("text/markdown")
    );
    assert!(String::from_utf8_lossy(&body).contains("ISO 27001 A.8.32"));
}

#[tokio::test]
async fn incidents_over_http() {
    let a = api().await;
    let (s, _, body) = call(
        &a.app,
        "POST",
        "/api/v1/incidents",
        Some(&a.admin),
        Some(json!({"title": "Latence élevée", "severity": "sev2", "environment": "prod"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let id = json_of(&body)["id"].as_str().unwrap().to_string();
    let (s, _, _) = call(
        &a.app,
        "POST",
        &format!("/api/v1/incidents/{id}/transition"),
        Some(&a.admin),
        Some(json!({"status": "resolved"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    // Clôture d'un Sev2 sans cause racine : refusée.
    let (s, _, _) = call(
        &a.app,
        "POST",
        &format!("/api/v1/incidents/{id}/transition"),
        Some(&a.admin),
        Some(json!({"status": "closed"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _, body) = call(
        &a.app,
        "GET",
        &format!("/api/v1/incidents/{id}/postmortem"),
        Some(&a.viewer),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(String::from_utf8_lossy(&body).starts_with("# Postmortem"));
}

#[tokio::test]
async fn refusals_follow_the_error_format() {
    let a = api().await;
    let requests = [
        (
            "POST",
            "/api/v1/operations",
            "{oups",
            StatusCode::BAD_REQUEST,
        ),
        (
            "POST",
            "/api/v1/operations",
            "{}",
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "GET",
            "/api/v1/audit?limit=beaucoup",
            "",
            StatusCode::BAD_REQUEST,
        ),
        // Le corps est facultatif, mais pas illisible.
        (
            "POST",
            "/api/v1/operations/x/cancel",
            "{oups",
            StatusCode::BAD_REQUEST,
        ),
        (
            "POST",
            "/api/v1/operations/x/cancel",
            "",
            StatusCode::NOT_FOUND,
        ),
    ];
    for (method, uri, body, expected) in requests {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {}", a.admin));
        if !body.is_empty() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        let response = a
            .app
            .clone()
            .oneshot(request.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), expected, "{method} {uri} {body}");
        let bytes = to_bytes(response.into_body(), 65_536).await.unwrap();
        let error: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(error["error"]["message"].is_string(), "{error}");
    }
}

#[tokio::test]
async fn forged_tokens_do_not_flood_the_identity_provider() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let calls = Arc::new(AtomicUsize::new(0));
    let app = axum::Router::new().route(
        "/jwks",
        axum::routing::get({
            let calls = Arc::clone(&calls);
            move || async move {
                calls.fetch_add(1, Ordering::SeqCst);
                axum::Json(json!({"keys": []}))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/jwks", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let verifier = socle::auth::OidcVerifier::new(socle::auth::OidcConfig {
        issuer: "https://idp.example".into(),
        audience: "socle".into(),
        jwks_url: Some(url),
        groups_claim: "groups".into(),
        subject_claim: "email".into(),
    });
    // {"alg":"RS256","kid":"k"}
    let token = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsifQ.e30.AA";
    for _ in 0..5 {
        assert!(verifier.verify(token).await.is_err());
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// Les valeurs saisies dans la console sont écrites, jamais relues : ni la
/// réponse, ni la liste, ni le journal d'audit ne les renvoient.
#[tokio::test]
async fn stack_inputs_are_write_only() {
    let spec = SPEC.replace(
        "environments:\n  dev:",
        "stacks:
  core:
    provider: aws-eu
    path: infra
    environments: [dev]
    variables:
      allowed_ssh_cidr: { required: true }
    credentials:
      AWS_SECRET_ACCESS_KEY: {}
environments:
  dev:",
    );
    let key: Vec<u8> = (1..=32).collect();
    let cipher = Arc::new(socle::vault::Cipher::new(&key).unwrap());
    let a = api_with(&spec, |cfg| cfg.secrets = Some(cipher)).await;
    let base = "/api/v1/stacks/core/environments/dev/inputs";
    let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

    let (s, _, body) = call(&a.app, "GET", base, Some(&a.viewer), None).await;
    assert_eq!(s, StatusCode::OK);
    let view = json_of(&body);
    assert_eq!(view["vault"]["configured"], true);
    assert_eq!(view["inputs"][0]["name"], "allowed_ssh_cidr");
    assert_eq!(view["inputs"][0]["env"], "TF_VAR_allowed_ssh_cidr");
    assert_eq!(view["inputs"][0]["state"], "missing");

    let path = format!("{base}/AWS_SECRET_ACCESS_KEY");
    for token in [&a.viewer, &a.erp] {
        let (s, _, _) = call(
            &a.app,
            "PUT",
            &path,
            Some(token),
            Some(json!({"value": secret})),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }
    let (s, _, _) = call(&a.app, "PUT", &path, None, Some(json!({"value": secret}))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // Champ inconnu : refusé plutôt qu'ignoré.
    let (s, _, _) = call(
        &a.app,
        "PUT",
        &path,
        Some(&a.admin),
        Some(json!({"value": secret, "clair": true})),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    let (s, _, body) = call(
        &a.app,
        "PUT",
        &path,
        Some(&a.admin),
        Some(json!({"value": secret})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(json_of(&body)["state"], "stored");
    assert_eq!(json_of(&body)["version"], 1);
    assert!(!String::from_utf8_lossy(&body).contains(secret));

    let (_, _, body) = call(&a.app, "GET", base, Some(&a.admin), None).await;
    let listed = String::from_utf8_lossy(&body).to_string();
    assert!(
        listed.contains("\"stored\"") && !listed.contains(secret),
        "{listed}"
    );
    let (_, _, body) = call(&a.app, "GET", "/api/v1/audit", Some(&a.admin), None).await;
    let audit = String::from_utf8_lossy(&body).to_string();
    assert!(audit.contains("stack_input.set") && !audit.contains(secret));

    let unknown = format!("{base}/AWS_SESSION_TOKEN");
    let (s, _, _) = call(
        &a.app,
        "PUT",
        &unknown,
        Some(&a.admin),
        Some(json!({"value": "x"})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let (s, _, _) = call(&a.app, "DELETE", &path, Some(&a.viewer), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = call(&a.app, "DELETE", &path, Some(&a.admin), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _, _) = call(&a.app, "DELETE", &path, Some(&a.admin), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

/// Sans clé de coffre, rien n'est enregistré, et la console le sait.
#[tokio::test]
async fn without_a_vault_key_nothing_is_stored() {
    let spec = SPEC.replace(
        "environments:\n  dev:",
        "stacks:
  core:
    provider: aws-eu
    path: infra
    environments: [dev]
    credentials:
      AWS_SECRET_ACCESS_KEY: {}
environments:
  dev:",
    );
    let a = api_with(&spec, |_| {}).await;
    let base = "/api/v1/stacks/core/environments/dev/inputs";
    let (_, _, body) = call(&a.app, "GET", base, Some(&a.admin), None).await;
    assert_eq!(json_of(&body)["vault"]["configured"], false);
    let (s, _, body) = call(
        &a.app,
        "PUT",
        &format!("{base}/AWS_SECRET_ACCESS_KEY"),
        Some(&a.admin),
        Some(json!({"value": "secret"})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert!(String::from_utf8_lossy(&body).contains("SOCLE_SECRETS_KEY"));
}
