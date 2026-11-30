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

//! Metrics of the driver-side projection caches.
//!
//! A cache hit is the hottest path of the service, so nothing here may add a
//! shared write to it. The counters are *striped*: every thread adds to its
//! own cache line, and the stripes are summed only when the metrics are
//! scraped (the instruments are observable counters that read them). The
//! gauges are not maintained on the hit path at all: each map shard publishes
//! its size under the write lock it already holds, and a scrape adds them up.
//!
//! The series are aggregated by [`CacheKind`], not by cache instance: a cache
//! that is rebuilt (a configuration reload) continues the series of its
//! predecessor, and several caches of one kind share one.
//!
//! - `keystone_projection_cache_lookups_total{cache,result}`: one per read.
//!   `hit` was served at once. `coalesced` was served after another reader's
//!   load of the same key. The others needed a load: `absent` (no entry),
//!   `expired` (older than the TTL), `invalidated` (a write of this replica
//!   dropped it), `stale` (the table counters moved or the entry is older
//!   than the tolerance) or `bypass` (the counters could not vouch for an
//!   entry: the poller is not healthy, the tolerance is below its interval or
//!   a linearizable read could not sync).
//! - `keystone_projection_cache_load_duration_seconds{cache}`: the cost of a
//!   miss, whose count is the number of loads.
//! - `keystone_projection_cache_{entries,bytes,max_bytes}{cache}`: the use of
//!   the memory budget.
//! - `keystone_projection_cache_evictions_total{cache,reason}`: `capacity`
//!   (the budget is too small), `ttl` and `invalidate`.
//! - `keystone_projection_cache_invalidations_total{cache}`, and
//!   `keystone_projection_cache_discarded_loads_total{cache}` for loads that a
//!   concurrent write made too old to store.
//! - `keystone_projection_cache_oversize_rejected_total{cache}`: values larger
//!   than a map shard, which are never cached.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Once, Weak};

use openstack_keystone_telemetry::metrics::{
    self, Emit, HistogramVec, Label, observe_counter, observe_gauge,
};

use crate::projection_cache::CacheKind;

/// Number of cache lines a counter is spread over.
const STRIPES: usize = 16;

/// One counter cell alone on its cache line.
#[repr(align(64))]
struct Cell(AtomicU64);

/// A counter that is cheap to increment from many threads at once.
///
/// A thread always uses the same stripe, so concurrent threads write to
/// different cache lines. The total is the sum of the stripes.
pub(crate) struct Striped([Cell; STRIPES]);

static NEXT_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static STRIPE: usize = NEXT_STRIPE.fetch_add(1, Ordering::Relaxed) % STRIPES;
}

impl Striped {
    pub(crate) const fn new() -> Self {
        Self([const { Cell(AtomicU64::new(0)) }; STRIPES])
    }

    /// Count `n` events.
    #[inline]
    pub(crate) fn add(&self, n: u64) {
        // The stripe is below `STRIPES`; a thread that is being torn down
        // falls back to the first one.
        let stripe = STRIPE.try_with(|s| *s).unwrap_or(0);
        self.0[stripe].0.fetch_add(n, Ordering::Relaxed);
    }

    /// Count one event.
    #[inline]
    pub(crate) fn inc(&self) {
        self.add(1);
    }

    /// The events counted so far.
    pub(crate) fn total(&self) -> u64 {
        self.0.iter().fold(0u64, |sum, cell| {
            sum.wrapping_add(cell.0.load(Ordering::Relaxed))
        })
    }
}

/// How a read ended, see the module documentation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lookup {
    Hit,
    Coalesced,
    Absent,
    Expired,
    Invalidated,
    Stale,
    Bypass,
}

impl Lookup {
    const ALL: [Lookup; 7] = [
        Self::Hit,
        Self::Coalesced,
        Self::Absent,
        Self::Expired,
        Self::Invalidated,
        Self::Stale,
        Self::Bypass,
    ];

    const fn label(self) -> &'static str {
        match self {
            Self::Hit => "hit",
            Self::Coalesced => "coalesced",
            Self::Absent => "absent",
            Self::Expired => "expired",
            Self::Invalidated => "invalidated",
            Self::Stale => "stale",
            Self::Bypass => "bypass",
        }
    }
}

/// Why an entry left the cache before it was replaced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Eviction {
    Capacity,
    Ttl,
    Invalidate,
}

impl Eviction {
    const ALL: [Eviction; 3] = [Self::Capacity, Self::Ttl, Self::Invalidate];

    const fn label(self) -> &'static str {
        match self {
            Self::Capacity => "capacity",
            Self::Ttl => "ttl",
            Self::Invalidate => "invalidate",
        }
    }
}

/// The size of one map shard, published under its write lock.
pub(crate) struct ShardGauge {
    pub(crate) entries: AtomicUsize,
    pub(crate) bytes: AtomicUsize,
    /// Budget of the shard; never changes.
    pub(crate) max_bytes: usize,
}

/// The counters of all the caches of one [`CacheKind`].
pub(crate) struct CacheStats {
    /// A cache of the kind was created: the kind is exposed.
    used: AtomicBool,
    lookups: [Striped; Lookup::ALL.len()],
    evictions: [Striped; Eviction::ALL.len()],
    invalidations: Striped,
    discarded_loads: Striped,
    oversize: Striped,
    shards: Mutex<Vec<Weak<ShardGauge>>>,
}

impl CacheStats {
    pub(crate) const fn new() -> Self {
        Self {
            used: AtomicBool::new(false),
            lookups: [const { Striped::new() }; Lookup::ALL.len()],
            evictions: [const { Striped::new() }; Eviction::ALL.len()],
            invalidations: Striped::new(),
            discarded_loads: Striped::new(),
            oversize: Striped::new(),
            shards: Mutex::new(Vec::new()),
        }
    }

    #[inline]
    pub(crate) fn lookup(&self, result: Lookup) {
        self.lookups[result as usize].inc();
    }

    #[inline]
    pub(crate) fn evicted(&self, reason: Eviction, n: usize) {
        if n > 0 {
            self.evictions[reason as usize].add(u64::try_from(n).unwrap_or(u64::MAX));
        }
    }

    pub(crate) fn invalidated(&self) {
        self.invalidations.inc();
    }

    pub(crate) fn discarded_load(&self) {
        self.discarded_loads.inc();
    }

    pub(crate) fn oversize(&self) {
        self.oversize.inc();
    }

    /// Add the `shards` of a new cache to the sizes this kind reports.
    pub(crate) fn attach(&self, shards: &[Arc<ShardGauge>]) {
        self.used.store(true, Ordering::Relaxed);
        if let Ok(mut registered) = self.shards.lock() {
            registered.retain(|shard| shard.strong_count() > 0);
            registered.extend(shards.iter().map(Arc::downgrade));
        }
    }

    #[cfg(test)]
    pub(crate) fn lookups_of(&self, result: Lookup) -> u64 {
        self.lookups[result as usize].total()
    }

    #[cfg(test)]
    pub(crate) fn evictions_of(&self, reason: Eviction) -> u64 {
        self.evictions[reason as usize].total()
    }

    #[cfg(test)]
    pub(crate) fn invalidations_total(&self) -> u64 {
        self.invalidations.total()
    }

    #[cfg(test)]
    pub(crate) fn oversize_total(&self) -> u64 {
        self.oversize.total()
    }

    #[cfg(test)]
    pub(crate) fn sizes_total(&self) -> (u64, u64, u64) {
        self.sizes()
    }

    /// Entries, bytes and budget of the live caches of the kind.
    fn sizes(&self) -> (u64, u64, u64) {
        let mut sizes = (0u64, 0u64, 0u64);
        if let Ok(registered) = self.shards.lock() {
            for shard in registered.iter().filter_map(Weak::upgrade) {
                sizes.0 += shard.entries.load(Ordering::Relaxed) as u64;
                sizes.1 += shard.bytes.load(Ordering::Relaxed) as u64;
                sizes.2 += shard.max_bytes as u64;
            }
        }
        sizes
    }
}

/// Stats of the caches built without a kind (tests, benchmarks).
const UNLABELLED: usize = CacheKind::ALL.len();

static STATS: [CacheStats; CacheKind::ALL.len() + 1] =
    [const { CacheStats::new() }; CacheKind::ALL.len() + 1];

/// The stats of the caches of `kind`.
pub(crate) fn stats(kind: Option<CacheKind>) -> &'static CacheStats {
    register();
    &STATS[kind.map_or(UNLABELLED, |kind| kind as usize)]
}

/// Whether a cache of the kind at `index` was created.
fn used(index: usize) -> bool {
    STATS[index].used.load(Ordering::Relaxed)
}

/// The value of the `cache` label of the stats at `index`.
fn cache_name(index: usize) -> &'static str {
    CacheKind::ALL
        .get(index)
        .map_or("unlabelled", |kind| kind.name())
}

/// The cost of loading a value after a miss.
static LOAD_DURATION: LazyLock<HistogramVec<1>> = LazyLock::new(|| {
    HistogramVec::new(
        &metrics::meter(),
        "keystone_projection_cache_load_duration_seconds",
        "Time to load a projection that the cache did not hold.",
        ["cache"],
        &metrics::LATENCY_BUCKETS,
    )
});

/// Record the time a miss took to load. This runs next to a database query,
/// which costs far more than the record.
pub(crate) fn record_load(kind: Option<CacheKind>, seconds: f64) {
    let name = kind.map_or("unlabelled", CacheKind::name);
    LOAD_DURATION.record(seconds, [Label::fixed(name)]);
}

/// Expose the counters of every kind that has a cache. Runs once.
fn register() {
    static REGISTERED: Once = Once::new();
    REGISTERED.call_once(|| {
        let meter = metrics::meter();

        observe_counter(
            &meter,
            "keystone_projection_cache_lookups_total",
            "Reads of a projection cache by how they ended.",
            ["cache", "result"],
            |emit: Emit<'_, 2>| {
                for (index, stats) in STATS.iter().enumerate() {
                    if !used(index) {
                        continue;
                    }
                    for result in Lookup::ALL {
                        emit(
                            [
                                Label::fixed(cache_name(index)),
                                Label::fixed(result.label()),
                            ],
                            stats.lookups[result as usize].total(),
                        );
                    }
                }
            },
        );
        observe_counter(
            &meter,
            "keystone_projection_cache_evictions_total",
            "Entries removed from a projection cache before they were replaced.",
            ["cache", "reason"],
            |emit: Emit<'_, 2>| {
                for (index, stats) in STATS.iter().enumerate() {
                    if !used(index) {
                        continue;
                    }
                    for reason in Eviction::ALL {
                        emit(
                            [
                                Label::fixed(cache_name(index)),
                                Label::fixed(reason.label()),
                            ],
                            stats.evictions[reason as usize].total(),
                        );
                    }
                }
            },
        );
        let per_cache = |name: &'static str, help: &'static str, read: fn(&CacheStats) -> u64| {
            observe_counter(&meter, name, help, ["cache"], move |emit: Emit<'_, 1>| {
                for (index, stats) in STATS.iter().enumerate() {
                    if used(index) {
                        emit([Label::fixed(cache_name(index))], read(stats));
                    }
                }
            });
        };
        per_cache(
            "keystone_projection_cache_invalidations_total",
            "Invalidations of a projection cache by the driver's own writes.",
            |stats| stats.invalidations.total(),
        );
        per_cache(
            "keystone_projection_cache_discarded_loads_total",
            "Loaded projections not stored because a write invalidated them meanwhile.",
            |stats| stats.discarded_loads.total(),
        );
        per_cache(
            "keystone_projection_cache_oversize_rejected_total",
            "Projections never cached because they are larger than a cache shard.",
            |stats| stats.oversize.total(),
        );

        let sizes = |name: &'static str, help: &'static str, read: fn((u64, u64, u64)) -> u64| {
            observe_gauge(&meter, name, help, ["cache"], move |emit: Emit<'_, 1>| {
                for (index, stats) in STATS.iter().enumerate() {
                    if used(index) {
                        emit([Label::fixed(cache_name(index))], read(stats.sizes()));
                    }
                }
            });
        };
        sizes(
            "keystone_projection_cache_entries",
            "Entries held by a projection cache.",
            |(entries, _, _)| entries,
        );
        sizes(
            "keystone_projection_cache_bytes",
            "Approximate bytes held by a projection cache.",
            |(_, bytes, _)| bytes,
        );
        sizes(
            "keystone_projection_cache_max_bytes",
            "Memory budget of a projection cache.",
            |(_, _, max)| max,
        );
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn striped_counter_sums_the_threads() {
        let counter = Arc::new(Striped::new());
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let counter = counter.clone();
                std::thread::spawn(move || {
                    for _ in 0..1000 {
                        counter.inc();
                    }
                    counter.add(5);
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(8 * 1005, counter.total());
    }

    #[test]
    fn sizes_ignore_dropped_caches() {
        let stats = CacheStats::new();
        let live = Arc::new(ShardGauge {
            entries: AtomicUsize::new(2),
            bytes: AtomicUsize::new(100),
            max_bytes: 1000,
        });
        {
            let gone = Arc::new(ShardGauge {
                entries: AtomicUsize::new(7),
                bytes: AtomicUsize::new(7),
                max_bytes: 7,
            });
            stats.attach(&[live.clone(), gone]);
        }
        assert_eq!((2, 100, 1000), stats.sizes());
    }
}
