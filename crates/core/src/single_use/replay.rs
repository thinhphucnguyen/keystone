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
//! # Bounded replay cache (ADR 0044 §1, §2)
//!
//! Bounded in-memory set of `(scope, id)` pairs, each kept until the moment
//! the caller says the credential can no longer be accepted. It is the sync
//! engine behind [`LocalSingleUseStore`](super::LocalSingleUseStore) and
//! behind the DPoP proof cache.
//!
//! The cache never evicts a live entry to make room: once a scope, a domain
//! or the whole cache holds its share, new credentials are rejected instead.
//! Otherwise an attacker could flood the cache with credentials from fresh
//! scopes, push out the entry of a captured credential and replay it.
//!
//! The cache is **per node only**. A credential refused here can still be
//! accepted by another Keystone process, and a restart empties the cache.
//! ADR 0044 §3 describes the cluster store that closes that gap.
//!
//! Callers record a credential only after it was fully authorized (for an
//! external assertion: after the mapping matched), never before. Recording
//! earlier lets any holder of a valid signature fill the cache (ADR 0044 §5).
use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use thiserror::Error;

use super::assertion_scope_domain;

/// Why a credential was refused by the cache.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ReplayError {
    /// The cache holds its maximum number of live entries.
    #[error("replay cache is full")]
    CacheFull,

    /// The scope already holds its share of live entries.
    #[error("too many live entries for this scope")]
    ScopeQuotaExceeded,

    /// The domain of the scope already holds its share of live entries.
    #[error("too many live entries for this domain")]
    DomainQuotaExceeded,

    /// The per-domain bound is on and the scope was not built by
    /// [`assertion_scope`](super::assertion_scope); a caller bug.
    #[error("scope does not name a domain")]
    MalformedScope,

    /// The `(scope, id)` pair was already seen and has not expired.
    #[error("credential was already used")]
    Replayed,
}

#[derive(Default)]
struct Inner {
    /// Lower bound of the earliest expiry held. Nothing can be dead before
    /// it, so a purge before then is skipped instead of scanning every entry.
    earliest: i64,
    /// scope -> (id -> unix second at which the entry is dead).
    scopes: HashMap<String, HashMap<String, i64>>,
    /// domain -> number of entries held. Only kept with a per-domain bound.
    domains: HashMap<String, usize>,
    total: usize,
}

impl Inner {
    fn purge(&mut self, now: i64, track_domains: bool) {
        if self.earliest > now {
            return;
        }
        let mut removed = 0;
        let mut earliest = i64::MAX;
        let domains = &mut self.domains;
        self.scopes.retain(|scope, ids| {
            let before = ids.len();
            ids.retain(|_, expires| *expires > now);
            let gone = before - ids.len();
            removed += gone;
            if track_domains
                && gone > 0
                && let Some(domain) = assertion_scope_domain(scope)
                && let Some(count) = domains.get_mut(domain)
            {
                *count = count.saturating_sub(gone);
                if *count == 0 {
                    domains.remove(domain);
                }
            }
            earliest = ids.values().fold(earliest, |acc, e| acc.min(*e));
            !ids.is_empty()
        });
        self.total -= removed;
        self.earliest = earliest;
    }
}

/// Bounds of a [`ReplayCache`]. Named fields, so a caller cannot swap two
/// bounds by accident.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplayLimits {
    /// Live entries of one scope.
    pub max_per_scope: usize,
    /// Live entries of the whole cache.
    pub max_total: usize,
    /// Live entries of all scopes of one domain, so one domain's tenants
    /// cannot use up the total for every other domain. With it set, every
    /// scope must be built by [`assertion_scope`](super::assertion_scope).
    /// `None` for use cases whose scope is not tied to a domain (DPoP, TOTP).
    pub max_per_domain: Option<usize>,
}

/// Bounded set of seen `(scope, id)` pairs.
pub struct ReplayCache {
    inner: Mutex<Inner>,
    limits: ReplayLimits,
}

impl ReplayCache {
    /// Create a cache bounded by `limits`.
    pub fn new(limits: ReplayLimits) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            limits,
        }
    }

    /// Record a credential, refusing a replay.
    ///
    /// `expires` is the first unix second at which the entry is dead. It must
    /// not be earlier than the last moment the same credential could still
    /// pass verification; an earlier value opens a replay gap.
    ///
    /// # Errors
    /// [`ReplayError::Replayed`] for a seen `(scope, id)`, the quota errors
    /// when a bound is reached (live entries are never evicted), and
    /// [`ReplayError::MalformedScope`] when the per-domain bound is on and the
    /// scope names no domain.
    pub fn check_and_insert(
        &self,
        scope: &str,
        id: &str,
        expires: i64,
        now: i64,
    ) -> Result<(), ReplayError> {
        let domain = match self.limits.max_per_domain {
            Some(_) => Some(assertion_scope_domain(scope).ok_or(ReplayError::MalformedScope)?),
            None => None,
        };
        let track_domains = domain.is_some();

        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);

        // Free dead entries only when a bound is about to be hit; the common
        // path stays O(1).
        if inner.total >= self.limits.max_total
            || inner
                .scopes
                .get(scope)
                .is_some_and(|ids| ids.len() >= self.limits.max_per_scope)
            || self.domain_full(&inner, domain)
        {
            inner.purge(now, track_domains);
        }

        // An expired entry for the same id is overwritten, so it grows
        // neither the scope, the domain nor the cache.
        let mut overwrites = false;
        if let Some(ids) = inner.scopes.get(scope) {
            match ids.get(id) {
                Some(e) if *e > now => return Err(ReplayError::Replayed),
                Some(_) => overwrites = true,
                None => {}
            }
            if !overwrites && ids.len() >= self.limits.max_per_scope {
                return Err(ReplayError::ScopeQuotaExceeded);
            }
        }
        if !overwrites && self.domain_full(&inner, domain) {
            return Err(ReplayError::DomainQuotaExceeded);
        }
        if !overwrites && inner.total >= self.limits.max_total {
            return Err(ReplayError::CacheFull);
        }

        inner
            .scopes
            .entry(scope.to_owned())
            .or_default()
            .insert(id.to_owned(), expires);
        if !overwrites {
            inner.total += 1;
            if let Some(domain) = domain {
                *inner.domains.entry(domain.to_owned()).or_default() += 1;
            }
        }
        inner.earliest = inner.earliest.min(expires);
        Ok(())
    }

    fn domain_full(&self, inner: &Inner, domain: Option<&str>) -> bool {
        match (self.limits.max_per_domain, domain) {
            (Some(max), Some(domain)) => inner.domains.get(domain).is_some_and(|n| *n >= max),
            _ => false,
        }
    }

    /// Drop expired entries; meant for a periodic background task.
    pub fn purge_expired(&self, now: i64) {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .purge(now, self.limits.max_per_domain.is_some());
    }

    /// Number of entries currently held (live or not yet purged).
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .total
    }

    /// Whether the cache holds no entry.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Engine tests. The behaviour shared by every store (replay until
/// `expires`, separate scopes, quotas without eviction, cleanup) is covered
/// by the conformance suite run in [`super::local`].
#[cfg(test)]
mod tests {
    use super::super::assertion_scope;
    use super::*;

    const NOW: i64 = 1_760_000_000;
    const LIFETIME: i64 = 60;

    fn insert(cache: &ReplayCache, scope: &str, id: &str, at: i64) -> Result<(), ReplayError> {
        cache.check_and_insert(scope, id, at + LIFETIME, at)
    }

    #[test]
    fn test_fresh_scope_flood_keeps_count() {
        let cache = ReplayCache::new(ReplayLimits {
            max_per_scope: 10,
            max_total: 3,
            max_per_domain: None,
        });
        insert(&cache, "victim", "x", NOW).unwrap();
        insert(&cache, "f1", "a", NOW).unwrap();
        insert(&cache, "f2", "a", NOW).unwrap();
        assert_eq!(insert(&cache, "f3", "a", NOW), Err(ReplayError::CacheFull));
        assert_eq!(cache.len(), 3);
    }

    #[test]
    fn test_expired_entries_free_room() {
        let cache = ReplayCache::new(ReplayLimits {
            max_per_scope: 10,
            max_total: 2,
            max_per_domain: None,
        });
        insert(&cache, "s1", "a", NOW).unwrap();
        insert(&cache, "s2", "a", NOW).unwrap();
        let later = NOW + 100;
        assert!(insert(&cache, "s3", "a", later).is_ok());
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn test_reusing_expired_id_does_not_inflate_count() {
        let cache = ReplayCache::new(ReplayLimits {
            max_per_scope: 10,
            max_total: 2,
            max_per_domain: None,
        });
        // Each round reuses the id once the previous entry has expired,
        // without a purge in between.
        for round in 0..5 {
            insert(&cache, "s1", "a", NOW + round * 100).unwrap();
        }
        assert_eq!(cache.len(), 1);
        // The cache is not spuriously full.
        assert!(insert(&cache, "s2", "a", NOW + 500).is_ok());
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn test_overwrite_allowed_at_quota() {
        let cache = ReplayCache::new(ReplayLimits {
            max_per_scope: 1,
            max_total: 1,
            max_per_domain: None,
        });
        insert(&cache, "s1", "a", NOW).unwrap();
        assert!(insert(&cache, "s1", "a", NOW + 100).is_ok());
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn test_purge_expired() {
        let cache = ReplayCache::new(ReplayLimits {
            max_per_scope: 10,
            max_total: 100,
            max_per_domain: None,
        });
        insert(&cache, "s1", "a", NOW).unwrap();
        insert(&cache, "s1", "b", NOW + 30).unwrap();
        // Nothing dead yet: the entries stay.
        cache.purge_expired(NOW + 10);
        assert_eq!(cache.len(), 2);
        cache.purge_expired(NOW + 70);
        assert_eq!(cache.len(), 1);
        cache.purge_expired(NOW + 91);
        assert!(cache.is_empty());
    }

    /// The domain bound counts the entries of every issuer of the domain.
    #[test]
    fn test_domain_bound_spans_issuers() {
        let cache = ReplayCache::new(ReplayLimits {
            max_per_scope: 10,
            max_total: 100,
            max_per_domain: Some(2),
        });
        let d1_a = assertion_scope("d1", "https://a");
        let d1_b = assertion_scope("d1", "https://b");
        insert(&cache, &d1_a, "x", NOW).unwrap();
        insert(&cache, &d1_b, "x", NOW).unwrap();
        assert_eq!(
            insert(&cache, &assertion_scope("d1", "https://c"), "x", NOW),
            Err(ReplayError::DomainQuotaExceeded)
        );
        // The live entries are still protected.
        assert_eq!(insert(&cache, &d1_a, "x", NOW), Err(ReplayError::Replayed));
        // Another domain is not affected.
        assert!(insert(&cache, &assertion_scope("d2", "https://a"), "x", NOW).is_ok());
    }

    #[test]
    fn test_domain_bound_freed_by_expiry_and_purge() {
        let cache = ReplayCache::new(ReplayLimits {
            max_per_scope: 10,
            max_total: 100,
            max_per_domain: Some(1),
        });
        let scope = assertion_scope("d1", "https://a");
        insert(&cache, &scope, "x", NOW).unwrap();
        // Dead entries are purged lazily when the bound is hit.
        assert!(insert(&cache, &scope, "y", NOW + 100).is_ok());
        // And by the periodic purge.
        cache.purge_expired(NOW + 200);
        assert!(cache.is_empty());
        assert!(insert(&cache, &scope, "z", NOW + 200).is_ok());
    }

    #[test]
    fn test_domain_bound_overwrite_does_not_inflate_count() {
        let cache = ReplayCache::new(ReplayLimits {
            max_per_scope: 10,
            max_total: 100,
            max_per_domain: Some(1),
        });
        let scope = assertion_scope("d1", "https://a");
        for round in 0..5 {
            insert(&cache, &scope, "x", NOW + round * 100).unwrap();
        }
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn test_malformed_scope_with_domain_bound() {
        let cache = ReplayCache::new(ReplayLimits {
            max_per_scope: 10,
            max_total: 100,
            max_per_domain: Some(10),
        });
        for scope in ["no-length", "x:abc", "9:short"] {
            assert_eq!(
                insert(&cache, scope, "a", NOW),
                Err(ReplayError::MalformedScope),
                "scope {scope}"
            );
        }
        assert!(cache.is_empty());
        // Without the bound any scope is accepted.
        let cache = ReplayCache::new(ReplayLimits {
            max_per_scope: 10,
            max_total: 100,
            max_per_domain: None,
        });
        assert!(insert(&cache, "no-length", "a", NOW).is_ok());
    }
}
