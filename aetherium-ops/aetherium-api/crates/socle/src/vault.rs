//! Coffre des entrées de stack : variables Terraform et identifiants de
//! fournisseur saisis dans la console.
//!
//! Chaque valeur est chiffrée en AES-256-GCM avant d'être écrite en base, avec
//! une clé dérivée (HKDF-SHA256) de la clé maîtresse du serveur
//! (`SOCLE_SECRETS_KEY`, 32 octets aléatoires). Les données associées lient le
//! chiffré à son emplacement (stack, environnement, nom) : recopié sur une
//! autre entrée, il ne se déchiffre pas. Chaque enregistrement porte
//! l'empreinte de sa clé (`kid`) : une valeur chiffrée avec une autre clé est
//! signalée, jamais déchiffrée au hasard.
//!
//! Sans clé, rien n'est enregistré (aucun repli en clair) et rien n'est
//! déchiffré. L'API ne renvoie jamais une valeur : seul l'exécuteur la
//! déchiffre, au lancement de Terraform, et la masque dans le journal.

use std::env::VarError;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine as _;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::hkdf;
use socle_core::names;

use crate::executor::InputSource;
use crate::store::Store;

/// Schéma de chiffrement, inscrit dans chaque enregistrement et dans les
/// données associées : une évolution ne peut pas être confondue avec lui.
pub const SCHEME: &str = "aes-256-gcm/hkdf-sha256/v1";

/// Taille maximale d'une valeur : une clé JSON de compte de service tient en
/// quelques kilo-octets.
pub const MAX_VALUE_BYTES: usize = 32 * 1024;

const MASTER_KEY_LEN: usize = 32;
const HKDF_SALT: &[u8] = b"socle/stack-inputs";
const INFO_KEY: &[&[u8]] = &[b"aes-256-gcm key"];
const INFO_KID: &[&[u8]] = &[b"key id"];

/// Clé de chiffrement des entrées de stack.
pub struct Cipher {
    key: LessSafeKey,
    kid: String,
}

/// Valeur chiffrée, telle qu'enregistrée (hexadécimal).
#[derive(Clone, PartialEq, Eq)]
pub struct Sealed {
    pub scheme: String,
    pub kid: String,
    pub nonce: String,
    pub ciphertext: String,
}

impl fmt::Debug for Sealed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sealed")
            .field("scheme", &self.scheme)
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

/// Emplacement d'une entrée : il entre dans les données associées.
#[derive(Debug, Clone, Copy)]
pub struct Slot<'a> {
    pub stack: &'a str,
    pub environment: &'a str,
    pub name: &'a str,
}

impl Slot<'_> {
    /// Les noms validés ne contiennent pas d'octet nul : l'encodage est
    /// sans ambiguïté.
    fn aad(&self) -> Vec<u8> {
        format!(
            "{SCHEME}\0{}\0{}\0{}",
            self.stack, self.environment, self.name
        )
        .into_bytes()
    }
}

/// Longueur de sortie HKDF arbitraire.
struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

impl Cipher {
    /// Depuis les 32 octets de la clé maîtresse.
    pub fn new(master: &[u8]) -> Result<Self, String> {
        if master.len() != MASTER_KEY_LEN {
            return Err(format!(
                "la clé doit faire {MASTER_KEY_LEN} octets ({} reçus)",
                master.len()
            ));
        }
        if master.iter().all(|b| *b == master[0]) {
            return Err("clé triviale refusée : générez-la avec `openssl rand -hex 32`".into());
        }
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, HKDF_SALT).extract(master);
        let okm = prk
            .expand(INFO_KEY, &AES_256_GCM)
            .map_err(|_| "dérivation de la clé impossible")?;
        let key = LessSafeKey::new(UnboundKey::from(okm));
        let mut kid = [0u8; 8];
        prk.expand(INFO_KID, Len(kid.len()))
            .and_then(|okm| okm.fill(&mut kid))
            .map_err(|_| "dérivation de l'empreinte impossible")?;
        Ok(Self {
            key,
            kid: hex::encode(kid),
        })
    }

    /// Clé en hexadécimal (64 caractères, `openssl rand -hex 32`) ou en
    /// base64 (`openssl rand -base64 32`).
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let bytes = if text.len() == 2 * MASTER_KEY_LEN {
            hex::decode(text).map_err(|_| "clé hexadécimale illisible".to_string())?
        } else {
            base64::engine::general_purpose::STANDARD
                .decode(text)
                .map_err(|_| {
                    "clé illisible : 32 octets attendus, en hexadécimal (64 caractères) ou en base64"
                        .to_string()
                })?
        };
        Self::new(&bytes)
    }

    /// Clé donnée en clair (`inline`) ou par fichier (`file`) ; `None` si
    /// aucune des deux. `names` nomme les deux réglages dans les messages.
    pub fn from_sources(
        inline: Option<&str>,
        file: Option<&Path>,
        names: (&str, &str),
    ) -> Result<Option<Self>, String> {
        let (key_var, file_var) = names;
        match (inline.filter(|v| !v.trim().is_empty()), file) {
            (Some(_), Some(_)) => Err(format!(
                "{key_var} et {file_var} sont tous deux définis : n'en gardez qu'un"
            )),
            (Some(value), None) => Self::parse(value)
                .map(Some)
                .map_err(|e| format!("{key_var} : {e}")),
            (None, Some(path)) => {
                let text = std::fs::read_to_string(path).map_err(|e| {
                    format!(
                        "{file_var} : lecture de {} impossible ({e})",
                        path.display()
                    )
                })?;
                Self::parse(&text)
                    .map(Some)
                    .map_err(|e| format!("{file_var} : {e}"))
            }
            (None, None) => Ok(None),
        }
    }

    /// Clé lue dans l'environnement du processus : la variable `key_var`, ou
    /// le fichier désigné par `file_var`.
    pub fn from_env(key_var: &str, file_var: &str) -> Result<Option<Self>, String> {
        let inline = match std::env::var(key_var) {
            Ok(v) => Some(v),
            Err(VarError::NotPresent) => None,
            Err(VarError::NotUnicode(_)) => return Err(format!("{key_var} : valeur illisible")),
        };
        let file = std::env::var_os(file_var)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        Self::from_sources(inline.as_deref(), file.as_deref(), (key_var, file_var))
    }

    /// Empreinte publique de la clé (jamais la clé).
    pub fn kid(&self) -> &str {
        &self.kid
    }

    pub fn seal(&self, slot: Slot<'_>, value: &str) -> Result<Sealed, String> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|e| format!("aléa indisponible : {e}"))?;
        let mut in_out = value.as_bytes().to_vec();
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(slot.aad()),
                &mut in_out,
            )
            .map_err(|_| "chiffrement impossible")?;
        Ok(Sealed {
            scheme: SCHEME.into(),
            kid: self.kid.clone(),
            nonce: hex::encode(nonce),
            ciphertext: hex::encode(in_out),
        })
    }

    pub fn open(&self, slot: Slot<'_>, sealed: &Sealed) -> Result<String, String> {
        if sealed.scheme != SCHEME {
            return Err(format!(
                "schéma de chiffrement inconnu « {} »",
                sealed.scheme
            ));
        }
        if sealed.kid != self.kid {
            return Err(format!(
                "valeur chiffrée avec une autre clé ({}, clé du serveur : {}) : ressaisissez-la",
                sealed.kid, self.kid
            ));
        }
        let nonce: [u8; NONCE_LEN] = hex::decode(&sealed.nonce)
            .ok()
            .and_then(|n| n.try_into().ok())
            .ok_or("nonce illisible")?;
        let mut in_out = hex::decode(&sealed.ciphertext).map_err(|_| "chiffré illisible")?;
        let plain = self
            .key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(slot.aad()),
                &mut in_out,
            )
            .map_err(|_| "déchiffrement refusé : valeur altérée ou déplacée")?;
        String::from_utf8(plain.to_vec()).map_err(|_| "valeur déchiffrée illisible".into())
    }
}

impl fmt::Debug for Cipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cipher")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

/// Coffre adossé au magasin : l'exécuteur y lit les valeurs référencées par
/// les plans (`socle:<stack>/<environnement>/<nom>`).
#[derive(Clone)]
pub struct Vault {
    store: Store,
    cipher: Option<Arc<Cipher>>,
}

impl Vault {
    pub fn new(store: Store, cipher: Option<Arc<Cipher>>) -> Self {
        Self { store, cipher }
    }

    pub fn cipher(&self) -> Option<&Cipher> {
        self.cipher.as_deref()
    }
}

#[async_trait]
impl InputSource for Vault {
    async fn reveal(&self, reference: &str) -> Result<String, String> {
        let (stack, environment, name) = names::parse_stack_input_ref(reference)
            .ok_or_else(|| format!("référence d'entrée invalide : {reference}"))?;
        let cipher = self.cipher().ok_or_else(|| {
            format!("{reference} : aucune clé de chiffrement sur ce serveur (SOCLE_SECRETS_KEY)")
        })?;
        let sealed = self
            .store
            .sealed_stack_input(stack, environment, name)
            .await
            .map_err(|e| format!("{reference} : lecture impossible ({e})"))?
            .ok_or_else(|| format!("{reference} : valeur supprimée depuis la planification"))?;
        cipher
            .open(
                Slot {
                    stack,
                    environment,
                    name,
                },
                &sealed,
            )
            .map_err(|e| format!("{reference} : {e}"))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn key(seed: u8) -> Cipher {
        let bytes: Vec<u8> = (0..32u8)
            .map(|i| i.wrapping_mul(7).wrapping_add(seed))
            .collect();
        Cipher::new(&bytes).unwrap()
    }

    const SLOT: Slot<'static> = Slot {
        stack: "azure-dr",
        environment: "prod",
        name: "ARM_CLIENT_SECRET",
    };

    #[test]
    fn a_value_round_trips_and_is_not_stored_in_clear() {
        let c = key(1);
        let secret = "s3cr3t-Valeur~d'exemple";
        let sealed = c.seal(SLOT, secret).unwrap();
        assert_eq!(sealed.scheme, SCHEME);
        assert_eq!(sealed.kid, c.kid());
        assert!(!sealed.ciphertext.contains(&hex::encode(secret)));
        assert_eq!(c.open(SLOT, &sealed).unwrap(), secret);
        // Nonce aléatoire : deux chiffrements de la même valeur diffèrent.
        let again = c.seal(SLOT, secret).unwrap();
        assert_ne!(sealed.nonce, again.nonce);
        assert_ne!(sealed.ciphertext, again.ciphertext);
        assert!(!format!("{sealed:?}").contains(&sealed.ciphertext));
    }

    #[test]
    fn a_value_moved_altered_or_under_another_key_is_refused() {
        let c = key(1);
        let sealed = c.seal(SLOT, "valeur").unwrap();
        let other = Slot {
            environment: "dev",
            ..SLOT
        };
        assert!(c.open(other, &sealed).unwrap_err().contains("déplacée"));
        let mut altered = sealed.clone();
        altered.ciphertext.replace_range(
            0..2,
            if &sealed.ciphertext[0..2] == "00" {
                "01"
            } else {
                "00"
            },
        );
        assert!(c.open(SLOT, &altered).unwrap_err().contains("altérée"));
        let rotated = key(2);
        assert_ne!(rotated.kid(), c.kid());
        assert!(
            rotated
                .open(SLOT, &sealed)
                .unwrap_err()
                .contains("autre clé")
        );
        // Même en maquillant l'empreinte, l'authentification échoue.
        let forged = Sealed {
            kid: rotated.kid().into(),
            ..sealed
        };
        assert!(rotated.open(SLOT, &forged).is_err());
    }

    #[test]
    fn keys_are_parsed_strictly() {
        let hex_key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        let b64_key =
            base64::engine::general_purpose::STANDARD.encode(hex::decode(hex_key).unwrap());
        let a = Cipher::parse(hex_key).unwrap();
        let b = Cipher::parse(&format!("  {b64_key}\n")).unwrap();
        assert_eq!(a.kid(), b.kid(), "même clé, deux encodages");
        assert!(Cipher::parse("abcd").is_err());
        assert!(
            Cipher::parse(&"0".repeat(64))
                .unwrap_err()
                .contains("triviale")
        );
        assert!(Cipher::parse(&"zz".repeat(32)).is_err());
        assert!(!format!("{a:?}").contains(hex_key));
    }

    #[test]
    fn the_key_comes_from_one_source_only() {
        let names = ("SOCLE_SECRETS_KEY", "SOCLE_SECRETS_KEY_FILE");
        let hex_key = "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100";
        assert!(Cipher::from_sources(None, None, names).unwrap().is_none());
        assert!(
            Cipher::from_sources(Some("  "), None, names)
                .unwrap()
                .is_none()
        );
        assert!(
            Cipher::from_sources(Some(hex_key), None, names)
                .unwrap()
                .is_some()
        );
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("cle");
        std::fs::write(&file, format!("{hex_key}\n")).unwrap();
        let from_file = Cipher::from_sources(None, Some(&file), names)
            .unwrap()
            .unwrap();
        assert_eq!(from_file.kid(), Cipher::parse(hex_key).unwrap().kid());
        let both = Cipher::from_sources(Some(hex_key), Some(&file), names).unwrap_err();
        assert!(both.contains("tous deux définis"), "{both}");
        let missing =
            Cipher::from_sources(None, Some(&dir.path().join("absente")), names).unwrap_err();
        assert!(missing.starts_with("SOCLE_SECRETS_KEY_FILE"), "{missing}");
        let bad = Cipher::from_sources(Some("court"), None, names).unwrap_err();
        assert!(bad.starts_with("SOCLE_SECRETS_KEY :"), "{bad}");
    }
}
