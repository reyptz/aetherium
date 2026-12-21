//! Moteur RAG minimaliste : embeddings par hachage de features + similarité
//! cosinus sur les vecteurs stockés dans MongoDB (remplace
//! ChromaDB/sentence-transformers du prototype Python).

use anyhow::Result;
use chrono::{DateTime, Utc};
use mongodb::Database;
use mongodb::bson::{Bson, Document, doc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::store::{VECTORS, coll, find_all, get_string, parse_ts, ts};
use std::collections::HashMap;

const DIM: usize = 256;

#[derive(Debug, Clone)]
struct VectorRow {
    id: String,
    embedding: Vec<f32>,
    context: String,
    artifact_type: String,
    value: String,
    created_at: DateTime<Utc>,
}

impl VectorRow {
    fn from_doc(d: &Document) -> Result<Self> {
        let embedding = d
            .get_array("embedding")?
            .iter()
            .filter_map(|v| match v {
                Bson::Double(x) => Some(*x as f32),
                _ => None,
            })
            .collect();
        Ok(Self {
            id: get_string(d, "_id")?,
            embedding,
            context: get_string(d, "context")?,
            artifact_type: get_string(d, "artifact_type")?,
            value: get_string(d, "value")?,
            created_at: parse_ts(d, "created_at")?,
        })
    }
}

fn tokenize(text: &str) -> Vec<String> {
    text.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| t.len() > 1)
        .map(str::to_string)
        .collect()
}

fn hash_token(token: &str) -> usize {
    // FNV-1a 32 bits → index stable dans [0, DIM)
    let mut h: u32 = 0x811c9dc5;
    for b in token.as_bytes() {
        h ^= *b as u32;
        h = h.wrapping_mul(0x01000193);
    }
    (h as usize) % DIM
}

/// Embedding sparse dense : sac de mots haché + normalisation L2.
fn embed(text: &str) -> Vec<f32> {
    let mut v = vec![0f32; DIM];
    let mut counts: HashMap<usize, f32> = HashMap::new();
    for t in tokenize(text) {
        *counts.entry(hash_token(&t)).or_default() += 1.0;
    }
    let total: f32 = counts.values().sum();
    for (i, c) in counts {
        v[i] = c / total.max(1.0);
    }
    let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm > 0.0 {
        for x in &mut v {
            *x /= norm;
        }
    }
    v
}

fn cosine(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b).map(|(x, y)| x * y).sum()
}

#[derive(Debug, Deserialize)]
pub struct AddArtifact {
    pub id: Option<String>,
    pub artifact_type: String,
    pub value: String,
    pub context: Option<String>,
    #[allow(dead_code)]
    pub metadata: Option<Value>,
}

#[derive(Debug, Deserialize)]
pub struct QueryRequest {
    pub query: String,
    #[serde(alias = "top_k")]
    pub n_results: Option<usize>,
    pub artifact_type: Option<String>,
    pub min_similarity: Option<f64>,
}

#[derive(Debug, Deserialize)]
pub struct CorrelateRequest {
    pub artifact_value: String,
    pub artifact_type: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AnalyzeRequest {
    pub artifact_value: String,
    pub artifact_type: String,
}

#[derive(Debug, Serialize)]
pub struct RagStats {
    pub total_vectors: i64,
    pub artifact_types: Vec<String>,
    pub avg_similarity_threshold: f64,
    pub model: String,
    pub status: String,
}

pub async fn add_artifact(db: &Database, req: &AddArtifact) -> Result<String> {
    let id = req
        .id
        .clone()
        .unwrap_or_else(|| format!("art-{}", Utc::now().timestamp_millis()));
    let context = req
        .context
        .clone()
        .unwrap_or_else(|| format!("{}: {}", req.artifact_type, req.value));
    let text = format!("{} {}", context, req.value);
    let embedding: Vec<f64> = embed(&text).into_iter().map(f64::from).collect();
    coll(db, VECTORS)
        .replace_one(
            doc! { "_id": &id },
            doc! {
                "_id": &id,
                "embedding": embedding,
                "context": &context,
                "artifact_type": &req.artifact_type,
                "value": &req.value,
                "similarity_threshold": 0.8,
                "created_at": ts(&Utc::now()),
            },
        )
        .upsert(true)
        .await?;
    Ok(id)
}

pub async fn query_similar(db: &Database, req: &QueryRequest) -> Result<Vec<Value>> {
    let n = req.n_results.unwrap_or(5).clamp(1, 100);
    let min_sim = req.min_similarity.unwrap_or(0.0);
    let q = embed(&req.query);
    let filter = match &req.artifact_type {
        Some(t) => doc! { "artifact_type": t },
        None => doc! {},
    };
    let rows = find_all(db, VECTORS, filter, doc! { "_id": 1 }, None)
        .await?
        .iter()
        .map(VectorRow::from_doc)
        .collect::<Result<Vec<_>>>()?;
    let mut scored: Vec<(f32, &VectorRow)> = rows
        .iter()
        .map(|r| (cosine(&q, &r.embedding), r))
        .filter(|(s, _)| *s >= min_sim as f32)
        .collect();
    scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    Ok(scored
        .into_iter()
        .take(n)
        .map(|(s, r)| {
            serde_json::json!({
                "id": r.id,
                "context": r.context,
                "artifact_type": r.artifact_type,
                "value": r.value,
                "similarity": s,
                "score": s,
                "created_at": r.created_at,
            })
        })
        .collect())
}

pub async fn correlate_artifact(
    db: &Database,
    value: &str,
    artifact_type: Option<&str>,
) -> Result<Vec<Value>> {
    let mut req = QueryRequest {
        query: value.to_string(),
        n_results: Some(10),
        artifact_type: artifact_type.map(str::to_string),
        min_similarity: Some(0.5),
    };
    let results = query_similar(db, &req).await?;
    // Les artefacts « corrélés » sont ceux du même type ou à forte similarité.
    req.artifact_type = None;
    let _ = req;
    Ok(results
        .into_iter()
        .filter(|r| r.get("similarity").and_then(Value::as_f64).unwrap_or(0.0) >= 0.5)
        .collect())
}

/// Corrélation heuristique calquée sur `rag_engine.analyze_artifact_pattern`.
pub fn analyze_artifact_pattern(artifact_value: &str, artifact_type: &str) -> Value {
    let value = artifact_value.to_lowercase();
    let mut correlations = Vec::new();

    let mut add = |label: &str, confidence: f64, indicator: &str| {
        correlations.push(serde_json::json!({
            "label": label,
            "confidence": confidence,
            "indicator": indicator,
        }));
    };

    if artifact_type == "command" || artifact_type == "shell_command" {
        if value.contains("wget") || value.contains("curl") {
            add("Téléchargement de payload", 0.9, "wget/curl détecté");
            if value.contains("http") {
                add(
                    "Exfiltration potentielle",
                    0.7,
                    "URL externe dans la commande",
                );
            }
        }
        if value.contains("chmod") || value.contains("chown") {
            add("Modification de permissions", 0.8, "chmod/chown détecté");
        }
        if value.contains("nc ") || value.contains("netcat") || value.contains("/dev/tcp") {
            add(
                "Reverse shell potentiel",
                0.85,
                "netcat ou /dev/tcp détecté",
            );
        }
        if value.contains("rm -rf") || value.contains("mkfs") {
            add(
                "Destruction de données",
                0.95,
                "commande destructrice détectée",
            );
        }
        if value.contains("whoami") || value.contains("id") {
            add("Reconnaissance système", 0.6, "commande de reconnaissance");
        }
        if value.contains("crontab") || value.contains("systemctl") {
            add("Persistance", 0.75, "mécanisme de persistance détecté");
        }
    }

    if artifact_type == "file_path" {
        if value.contains("/etc/passwd") || value.contains("/etc/shadow") {
            add("Accès credentials", 0.9, "fichier sensible détecté");
        }
        if value.contains("/tmp/") || value.contains("/var/tmp/") {
            add("Exécution temporaire", 0.7, "répertoire temporaire");
        }
        if value.contains(".ssh") || value.contains("authorized_keys") {
            add("Backdoor SSH", 0.95, "clé SSH détectée");
        }
    }

    if artifact_type == "network" {
        if value.contains(":22") {
            add("Scan SSH", 0.8, "port 22 détecté");
        }
        if value.contains(":445") || value.contains(":139") {
            add("Scan SMB", 0.85, "port SMB détecté");
        }
        if value.contains(":80") || value.contains(":443") || value.contains(":8080") {
            add("Scan HTTP", 0.7, "port HTTP détecté");
        }
    }

    if artifact_type == "credential" || artifact_type == "password" || artifact_type == "secret" {
        add("Credentials exposés", 0.9, "type d'artefact sensible");
    }

    if artifact_type == "url" {
        if value.contains("http://") {
            add("URL en clair", 0.6, "schéma http non chiffré");
        }
        if value.contains("pastebin") || value.contains("hastebin") || value.contains("ngrok") {
            add("Exfiltration probable", 0.8, "service de paste exposé");
        }
        if value.contains(".onion") {
            add("Réseau Tor", 0.85, "domaine .onion détecté");
        }
    }

    if artifact_type == "ip" {
        add("Indicateur réseau", 0.7, "adresse IP collectée");
    }

    if artifact_type == "hash" {
        add(
            "Empreinte de fichier",
            0.65,
            "hash potentiellement malveillant",
        );
    }

    serde_json::json!({
        "artifact_value": artifact_value,
        "artifact_type": artifact_type,
        "correlations": correlations,
        "analyzed_at": Utc::now().to_rfc3339(),
    })
}

pub async fn stats(db: &Database) -> Result<RagStats> {
    let vectors = coll(db, VECTORS);
    let total = i64::try_from(vectors.count_documents(doc! {}).await?).unwrap_or(i64::MAX);
    let mut types: Vec<String> = vectors
        .distinct("artifact_type", doc! {})
        .await?
        .into_iter()
        .filter_map(|b| b.as_str().map(str::to_string))
        .collect();
    types.sort();
    let mut cursor = vectors
        .aggregate([
            doc! { "$group": { "_id": Bson::Null, "avg": { "$avg": "$similarity_threshold" } } },
        ])
        .await?;
    let avg = if cursor.advance().await? {
        let d: Document = cursor.deserialize_current()?;
        d.get_f64("avg").unwrap_or(0.0)
    } else {
        0.0
    };
    Ok(RagStats {
        total_vectors: total,
        artifact_types: types,
        avg_similarity_threshold: avg,
        model: "hash-embed-256".to_string(),
        status: "ok".to_string(),
    })
}

pub async fn delete_artifact(db: &Database, id: &str) -> Result<bool> {
    let res = coll(db, VECTORS).delete_one(doc! { "_id": id }).await?;
    Ok(res.deleted_count > 0)
}

pub async fn clear(db: &Database) -> Result<u64> {
    Ok(coll(db, VECTORS).delete_many(doc! {}).await?.deleted_count)
}
