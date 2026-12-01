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
//! # Replay check for external assertions (ADR 0026 §1, ADR 0044)
//!
//! A JWT from an external IdP can be presented to the token endpoint more
//! than once while it is valid. This adapter records the `jti` of each
//! accepted assertion, per `(domain, issuer)`, in a [`SingleUseStore`] and
//! refuses a second use.
//!
//! An entry is kept until the assertion can no longer pass verification: the
//! profile accepts a token up to the clock skew after its `exp`, so the entry
//! dies at `exp` plus that skew plus one second.
//!
//! The store is chosen by the caller. [`AssertionReplayCache::local`] builds
//! the in-process store of ADR 0044 §2, which is **per node only**: with
//! several Keystone processes an assertion can be used once on each of them.
//! The Raft store of ADR 0044 §3 can be passed to
//! [`AssertionReplayCache::new`] later without a signature change.
//!
//! Rules for the caller (the token endpoint, once wired):
//!
//! - Record only after the assertion was verified **and** the mapping ruleset
//!   matched, never before (ADR 0044 §5). Recording earlier lets any holder of
//!   a valid signature fill the store.
//! - Reject an assertion whose `jti` is missing, empty or longer than
//!   [`MAX_ID_LEN`](crate::single_use::MAX_ID_LEN) bytes with `invalid_grant`
//!   before calling [`AssertionReplayCache::check_and_insert`]. It is never
//!   accepted without a check and never truncated.
//! - Map [`SingleUseError`] to the responses of ADR 0044 §6.
use std::sync::Arc;

use super::verify::{EXTERNAL_MAX_AGE, PROFILE_CLOCK_SKEW};
use crate::single_use::{
    LocalSingleUseStore, ReplayCache, ReplayLimits, SingleUseError, SingleUseStore, assertion_scope,
};

/// Seconds the clock skew adds on each side of an assertion's validity.
const SKEW_SECS: i64 = PROFILE_CLOCK_SKEW.as_secs() as i64;

/// Longest `expires - now` an accepted assertion can produce.
///
/// The external profiles accept `iat` up to the skew in the future and
/// `exp - iat` up to 300 seconds, so `exp <= now + skew + 300`
/// and the entry dies at `exp + skew + 1`.
pub const ASSERTION_MAX_LIFETIME_SECS: i64 = EXTERNAL_MAX_AGE.as_secs() as i64 + 2 * SKEW_SECS + 1;

/// Bounds of the local store, from `[oauth2]
/// assertion_replay_cache_max_entries_per_issuer`,
/// `assertion_replay_cache_max_entries_per_domain` and
/// `assertion_replay_cache_max_entries`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssertionReplayLimits {
    /// Live entries of one `(domain, issuer)`, so a single IdP cannot fill
    /// the store.
    pub max_per_issuer: usize,
    /// Live entries of one domain, so one domain cannot use up the total for
    /// the others.
    pub max_per_domain: usize,
    /// Live entries of the whole store.
    pub max_total: usize,
}

/// Replay check for the `jti` of external assertions.
#[derive(Clone)]
pub struct AssertionReplayCache {
    store: Arc<dyn SingleUseStore>,
}

impl AssertionReplayCache {
    /// Use `store` to record assertions.
    pub fn new(store: Arc<dyn SingleUseStore>) -> Self {
        Self { store }
    }

    /// Build the in-process store of ADR 0044 §2, bounded by `limits`.
    pub fn local(limits: AssertionReplayLimits) -> Self {
        Self::new(Arc::new(LocalSingleUseStore::new(
            ReplayCache::new(ReplayLimits {
                max_per_scope: limits.max_per_issuer,
                max_total: limits.max_total,
                max_per_domain: Some(limits.max_per_domain),
            }),
            ASSERTION_MAX_LIFETIME_SECS,
        )))
    }

    /// Record the `jti` of a verified and authorized assertion, refusing a
    /// replay.
    ///
    /// `exp` is the `exp` claim of the verified token and `now` the current
    /// unix time.
    ///
    /// # Errors
    /// [`SingleUseError::EmptyId`] for an empty `jti`, checked before the
    /// store is touched; [`SingleUseError::Replayed`] for a seen
    /// `(domain, issuer, jti)`,
    /// [`SingleUseError::Capacity`] when a bound is reached (live entries are
    /// never evicted), [`SingleUseError::InvalidLifetime`] for an `exp` the
    /// profile could not have accepted or a `jti` over [`MAX_ID_LEN`](crate::single_use::MAX_ID_LEN) bytes,
    /// and [`SingleUseError::Unavailable`] when the store fails.
    pub async fn check_and_insert(
        &self,
        domain_id: &str,
        issuer: &str,
        jti: &str,
        exp: i64,
        now: i64,
    ) -> Result<(), SingleUseError> {
        // Every assertion with an empty `jti` from one issuer would share
        // one entry, so the second of them would look like a replay.
        if jti.is_empty() {
            return Err(SingleUseError::EmptyId);
        }
        let expires = exp.saturating_add(SKEW_SECS).saturating_add(1);
        self.store
            .consume(&assertion_scope(domain_id, issuer), jti, expires, now)
            .await
    }

    /// Drop expired entries; meant for a periodic background task.
    ///
    /// # Errors
    /// [`SingleUseError::Unavailable`] when the store fails.
    pub async fn cleanup(&self, now: i64) -> Result<(), SingleUseError> {
        self.store.cleanup(now).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_760_000_000;
    const ISSUER: &str = "https://token.actions.githubusercontent.com";
    const OTHER_ISSUER: &str = "https://idp.example.com";
    const SKEW: i64 = 60;

    fn cache() -> AssertionReplayCache {
        AssertionReplayCache::local(AssertionReplayLimits {
            max_per_issuer: 10,
            max_per_domain: 100,
            max_total: 100,
        })
    }

    fn is_replayed(result: Result<(), SingleUseError>) -> bool {
        matches!(result, Err(SingleUseError::Replayed))
    }

    fn is_capacity(result: Result<(), SingleUseError>) -> bool {
        matches!(result, Err(SingleUseError::Capacity))
    }

    #[tokio::test]
    async fn test_second_use_of_a_jti_is_refused() {
        let cache = cache();
        let exp = NOW + 300;
        cache
            .check_and_insert("d1", ISSUER, "a", exp, NOW)
            .await
            .unwrap();
        assert!(is_replayed(
            cache
                .check_and_insert("d1", ISSUER, "a", exp, NOW + 1)
                .await
        ));
        assert!(
            cache
                .check_and_insert("d1", ISSUER, "b", exp, NOW)
                .await
                .is_ok()
        );
    }

    /// Two assertions with `jti: ""` from one issuer would share an entry.
    #[tokio::test]
    async fn test_empty_jti_is_refused() {
        let cache = cache();
        let exp = NOW + 300;
        for _ in 0..2 {
            assert!(matches!(
                cache.check_and_insert("d1", ISSUER, "", exp, NOW).await,
                Err(SingleUseError::EmptyId)
            ));
        }
        // Nothing was recorded: a real jti is still accepted.
        assert!(
            cache
                .check_and_insert("d1", ISSUER, "a", exp, NOW)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn test_same_jti_is_independent_per_domain_and_issuer() {
        let cache = cache();
        let exp = NOW + 300;
        cache
            .check_and_insert("d1", ISSUER, "a", exp, NOW)
            .await
            .unwrap();
        assert!(
            cache
                .check_and_insert("d2", ISSUER, "a", exp, NOW)
                .await
                .is_ok()
        );
        assert!(
            cache
                .check_and_insert("d1", OTHER_ISSUER, "a", exp, NOW)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn test_scope_is_injective() {
        // Both pairs concatenate to "ab"; the scopes still differ.
        assert_ne!(assertion_scope("a", "b"), assertion_scope("ab", ""));
        let cache = cache();
        let exp = NOW + 300;
        cache
            .check_and_insert("a", "b", "x", exp, NOW)
            .await
            .unwrap();
        assert!(
            cache
                .check_and_insert("ab", "", "x", exp, NOW)
                .await
                .is_ok()
        );
    }

    /// The token still passes verification until `exp` plus the skew, so a
    /// replay up to then must be caught and not a second longer.
    #[tokio::test]
    async fn test_entry_lives_until_exp_plus_skew() {
        let cache = cache();
        let exp = NOW + 300;
        cache
            .check_and_insert("d1", ISSUER, "a", exp, NOW)
            .await
            .unwrap();
        assert!(is_replayed(
            cache
                .check_and_insert("d1", ISSUER, "a", exp, exp + SKEW)
                .await
        ));
        assert!(
            cache
                .check_and_insert("d1", ISSUER, "a", exp + 2 * SKEW, exp + SKEW + 1)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn test_one_issuer_cannot_fill_the_cache() {
        let cache = AssertionReplayCache::local(AssertionReplayLimits {
            max_per_issuer: 2,
            max_per_domain: 100,
            max_total: 100,
        });
        let exp = NOW + 300;
        cache
            .check_and_insert("d1", ISSUER, "a", exp, NOW)
            .await
            .unwrap();
        cache
            .check_and_insert("d1", ISSUER, "b", exp, NOW)
            .await
            .unwrap();
        assert!(is_capacity(
            cache.check_and_insert("d1", ISSUER, "c", exp, NOW).await
        ));
        assert!(
            cache
                .check_and_insert("d1", OTHER_ISSUER, "a", exp, NOW)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn test_one_domain_cannot_fill_the_cache() {
        let cache = AssertionReplayCache::local(AssertionReplayLimits {
            max_per_issuer: 10,
            max_per_domain: 2,
            max_total: 100,
        });
        let exp = NOW + 300;
        cache
            .check_and_insert("d1", ISSUER, "a", exp, NOW)
            .await
            .unwrap();
        cache
            .check_and_insert("d1", OTHER_ISSUER, "a", exp, NOW)
            .await
            .unwrap();
        assert!(is_capacity(
            cache
                .check_and_insert("d1", "https://third.example.com", "a", exp, NOW)
                .await
        ));
        assert!(
            cache
                .check_and_insert("d2", ISSUER, "a", exp, NOW)
                .await
                .is_ok()
        );
    }

    /// The longest lifetime the profile accepts fits, one more second does
    /// not.
    #[tokio::test]
    async fn test_lifetime_bound_matches_profile() {
        let cache = cache();
        let max_exp = NOW + SKEW + 300;
        assert!(
            cache
                .check_and_insert("d1", ISSUER, "a", max_exp, NOW)
                .await
                .is_ok()
        );
        assert!(matches!(
            cache
                .check_and_insert("d1", ISSUER, "b", max_exp + 1, NOW)
                .await,
            Err(SingleUseError::InvalidLifetime)
        ));
    }

    #[tokio::test]
    async fn test_cleanup() {
        let store = Arc::new(LocalSingleUseStore::new(
            ReplayCache::new(ReplayLimits {
                max_per_scope: 10,
                max_total: 100,
                max_per_domain: Some(100),
            }),
            ASSERTION_MAX_LIFETIME_SECS,
        ));
        let cache = AssertionReplayCache::new(store.clone());
        cache
            .check_and_insert("d1", ISSUER, "a", NOW + 300, NOW)
            .await
            .unwrap();
        cache.cleanup(NOW + 300 + SKEW).await.unwrap();
        assert_eq!(store.len(), 1);
        cache.cleanup(NOW + 300 + SKEW + 1).await.unwrap();
        assert!(store.is_empty());
    }
}
