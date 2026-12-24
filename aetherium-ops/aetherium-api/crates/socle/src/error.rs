use socle_core::CoreError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Core(#[from] CoreError),
    /// Le détail est déjà dans le message : pas de `source`, qui le répéterait
    /// dans les journaux affichant toute la chaîne des causes.
    #[error("base de données : {0}")]
    Db(mongodb::error::Error),
    /// Mise à jour concurrente détectée (verrouillage optimiste).
    #[error("modification concurrente de {0} : réessayez")]
    Stale(String),
    #[error("non authentifié : {0}")]
    Unauthenticated(String),
    #[error("{0}")]
    Internal(String),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    pub fn internal(msg: impl Into<String>) -> Self {
        Self::Internal(msg.into())
    }
}

impl From<mongodb::error::Error> for Error {
    fn from(e: mongodb::error::Error) -> Self {
        Self::Db(e)
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Self::Internal(format!("sérialisation : {e}"))
    }
}
