//! Garanties propres au stockage MongoDB.

#![allow(clippy::unwrap_used)]

mod common;

use socle_core::audit::{AuditDraft, GENESIS_HASH, verify_chain};

/// Des écrivains concurrents (plusieurs réplicas du serveur) ne doivent ni
/// sauter ni dupliquer un maillon de la chaîne d'audit.
#[tokio::test]
async fn concurrent_audit_appends_keep_an_unbroken_chain() {
    let dir = tempfile::tempdir().unwrap();
    let store = common::test_store(dir.path()).await;
    let writers: Vec<_> = (0..24)
        .map(|i| {
            let store = store.clone();
            tokio::spawn(async move {
                store
                    .append_audit(AuditDraft::new(
                        format!("writer-{i}"),
                        "test.append",
                        "chain",
                        "success",
                        serde_json::json!({ "i": i, "ratio": 0.5, "nested": { "a": [1, 2] } }),
                    ))
                    .await
                    .unwrap()
            })
        })
        .collect();
    for w in writers {
        w.await.unwrap();
    }
    let events = store.audit_after(0, 1_000).await.unwrap();
    assert_eq!(events.len(), 24);
    let report = verify_chain(&events, GENESIS_HASH, 1);
    assert!(report.valid, "{report:?}");
    assert_eq!(report.head_seq, Some(24));
}
