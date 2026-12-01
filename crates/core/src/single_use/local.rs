// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0
// Crypto inventory: none (bookkeeping of identifiers only).
//! # Local single-use store (ADR 0044 §1, §2)
//!
//! [`SingleUseStore`] over the in-process [`ReplayCache`]. It is the `local`
//! store of ADR 0044 §4: **per node only**, so with several Keystone
//! processes a credential can be used once on each of them, and a restart
//! empties it. The cluster store (§3) is a separate implementation of the
//! same trait.
//!
//! Callers record a credential only after it was fully authorized, never
//! before (ADR 0044 §5).
use async_trait::async_trait;

use super::replay::{ReplayCache, ReplayError};
use super::{SingleUseError, SingleUseStore, check_preconditions};

impl From<ReplayError> for SingleUseError {
    fn from(error: ReplayError) -> Self {
        match error {
            ReplayError::Replayed => Self::Replayed,
            ReplayError::CacheFull
            | ReplayError::ScopeQuotaExceeded
            | ReplayError::DomainQuotaExceeded => Self::Capacity,
            ReplayError::MalformedScope => Self::MalformedScope,
        }
    }
}

/// In-process [`SingleUseStore`].
pub struct LocalSingleUseStore {
    cache: ReplayCache,
    max_lifetime_secs: i64,
}

impl LocalSingleUseStore {
    /// Wrap `cache`. `max_lifetime_secs` is the longest `expires - now` the
    /// use case can produce (ADR 0044 §1); anything longer is refused as
    /// [`SingleUseError::InvalidLifetime`].
    pub fn new(cache: ReplayCache, max_lifetime_secs: i64) -> Self {
        Self {
            cache,
            max_lifetime_secs,
        }
    }

    /// Number of entries currently held (live or not yet purged).
    pub fn len(&self) -> usize {
        self.cache.len()
    }

    /// Whether the store holds no entry.
    pub fn is_empty(&self) -> bool {
        self.cache.is_empty()
    }
}

#[async_trait]
impl SingleUseStore for LocalSingleUseStore {
    async fn consume(
        &self,
        scope: &str,
        id: &str,
        expires: i64,
        now: i64,
    ) -> Result<(), SingleUseError> {
        check_preconditions(id, expires, now, self.max_lifetime_secs)?;
        Ok(self.cache.check_and_insert(scope, id, expires, now)?)
    }

    async fn cleanup(&self, now: i64) -> Result<(), SingleUseError> {
        self.cache.purge_expired(now);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::conformance::{MAX_LIFETIME_SECS, run_suite};
    use super::super::replay::ReplayLimits;
    use super::*;

    #[tokio::test]
    async fn suite_passes_for_local_store() {
        run_suite(|max_total, max_per_scope| {
            LocalSingleUseStore::new(
                ReplayCache::new(ReplayLimits {
                    max_per_scope,
                    max_total,
                    max_per_domain: None,
                }),
                MAX_LIFETIME_SECS,
            )
        })
        .await;
    }

    #[tokio::test]
    async fn suite_passes_with_domain_bound() {
        // A domain bound above the totals must not change the behaviour, and
        // the scopes of the suite name no domain, so they are wrapped.
        struct Wrapped(LocalSingleUseStore);

        #[async_trait]
        impl SingleUseStore for Wrapped {
            async fn consume(
                &self,
                scope: &str,
                id: &str,
                expires: i64,
                now: i64,
            ) -> Result<(), SingleUseError> {
                let scope = super::super::assertion_scope("d", scope);
                self.0.consume(&scope, id, expires, now).await
            }

            async fn cleanup(&self, now: i64) -> Result<(), SingleUseError> {
                self.0.cleanup(now).await
            }
        }

        run_suite(|max_total, max_per_scope| {
            Wrapped(LocalSingleUseStore::new(
                ReplayCache::new(ReplayLimits {
                    max_per_scope,
                    max_total,
                    max_per_domain: Some(max_total),
                }),
                MAX_LIFETIME_SECS,
            ))
        })
        .await;
    }

    #[tokio::test]
    async fn malformed_scope_is_reported_as_such() {
        let store = LocalSingleUseStore::new(
            ReplayCache::new(ReplayLimits {
                max_per_scope: 10,
                max_total: 10,
                max_per_domain: Some(10),
            }),
            600,
        );
        assert!(matches!(
            store.consume("no-length", "a", 160, 100).await,
            Err(SingleUseError::MalformedScope)
        ));
    }

    #[tokio::test]
    async fn domain_quota_is_capacity() {
        let store = LocalSingleUseStore::new(
            ReplayCache::new(ReplayLimits {
                max_per_scope: 10,
                max_total: 10,
                max_per_domain: Some(1),
            }),
            600,
        );
        let scope = |issuer| super::super::assertion_scope("d", issuer);
        store.consume(&scope("a"), "x", 160, 100).await.unwrap();
        assert!(matches!(
            store.consume(&scope("b"), "x", 160, 100).await,
            Err(SingleUseError::Capacity)
        ));
    }
}
