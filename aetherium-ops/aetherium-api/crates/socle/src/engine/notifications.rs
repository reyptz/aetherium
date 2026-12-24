//! Envoi des notifications : chaque message est enregistré avant d'être
//! envoyé, puis réessayé jusqu'à réception. Une panne de messagerie ou un
//! redémarrage ne fait perdre aucune demande d'approbation.

use std::collections::BTreeSet;

use uuid::Uuid;

use super::Engine;
use crate::error::Result;
use crate::notify::{Delivery, Event};

/// Réservation pendant un envoi (délai réseau : 10 s, secret compris).
const CLAIM_MS: i64 = 60_000;
const FIRST_RETRY_MS: i64 = 30_000;
const MAX_RETRY_MS: i64 = 3_600_000;
const GIVE_UP_MS: i64 = 24 * 3_600_000;
const KEEP_ABANDONED_MS: i64 = 30 * 24 * 3_600_000;

/// Attente après `attempts` essais : 30 s, 1 min, 2 min… au plus 1 h.
fn retry_delay_ms(attempts: i64) -> i64 {
    let doublings = u32::try_from(attempts.clamp(1, 20) - 1).unwrap_or(0);
    (FIRST_RETRY_MS << doublings).min(MAX_RETRY_MS)
}

impl Engine {
    /// Met un événement en file pour chaque canal concerné.
    pub(crate) async fn notify(&self, event: Event) {
        let spec = self.spec();
        let channels: BTreeSet<&String> = spec
            .notifications
            .routes
            .iter()
            .filter(|r| r.matches(&event.kind, event.environment.as_deref()))
            .flat_map(|r| r.channels.iter())
            .collect();
        if channels.is_empty() {
            return;
        }
        let created_ms = self.now_ms();
        let deliveries: Vec<Delivery> = channels
            .into_iter()
            .map(|channel| Delivery {
                id: Uuid::now_v7().to_string(),
                channel: channel.clone(),
                event: event.clone(),
                created_ms,
                attempts: 0,
            })
            .collect();
        match self.store.enqueue_notifications(&deliveries).await {
            Ok(()) => self.outbox.notify_one(),
            Err(e) => {
                tracing::error!(événement = %event.kind, "notification non enregistrée : {e}");
            }
        }
    }

    /// Envoie toutes les notifications dues ; renvoie le nombre de réussites.
    pub async fn deliver_notifications(&self) -> Result<usize> {
        // Quelques envois de front : un canal lent ne retient pas les autres.
        let (a, b, c, d) = tokio::join!(
            self.deliver_loop(),
            self.deliver_loop(),
            self.deliver_loop(),
            self.deliver_loop()
        );
        Ok(a? + b? + c? + d?)
    }

    async fn deliver_loop(&self) -> Result<usize> {
        let mut sent = 0;
        loop {
            let now = self.now_ms();
            let Some(delivery) = self.store.claim_notification(now, now + CLAIM_MS).await? else {
                return Ok(sent);
            };
            if self.store.earlier_notification(&delivery).await? {
                self.store
                    .postpone_notification(&delivery.id, now + 5_000)
                    .await?;
                continue;
            }
            let spec = self.spec();
            let result = match spec.notifications.channels.get(&delivery.channel) {
                Some(channel) => self.notifier.send(channel, &delivery).await,
                None => Err("canal absent de la spécification".into()),
            };
            match result {
                Ok(()) => {
                    self.store.notification_sent(&delivery.id).await?;
                    sent += 1;
                }
                Err(e) => {
                    let now = self.now_ms();
                    let give_up = now - delivery.created_ms >= GIVE_UP_MS;
                    let next = (!give_up).then(|| now + retry_delay_ms(delivery.attempts));
                    tracing::warn!(
                        canal = %delivery.channel, événement = %delivery.event.kind,
                        essai = delivery.attempts, abandon = give_up,
                        "notification non envoyée : {e}"
                    );
                    self.store
                        .notification_failed(&delivery.id, &e, next)
                        .await?;
                }
            }
        }
    }

    pub(crate) async fn purge_notifications(&self) -> Result<()> {
        self.store
            .purge_notifications(self.now_ms() - KEEP_ABANDONED_MS)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retries_slow_down_then_settle() {
        assert_eq!(retry_delay_ms(1), 30_000);
        assert_eq!(retry_delay_ms(2), 60_000);
        assert_eq!(retry_delay_ms(7), 1_920_000);
        assert_eq!(retry_delay_ms(8), MAX_RETRY_MS);
        assert_eq!(retry_delay_ms(1_000), MAX_RETRY_MS);
    }
}
