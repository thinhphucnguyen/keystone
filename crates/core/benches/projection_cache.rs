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

//! Benchmarks of the projection cache under concurrency.
//!
//! They exist to catch lock contention: every scenario runs the same work on
//! 1, 8 and 32 tasks of a multi-threaded runtime, so a cache that scales
//! shows a throughput that grows (or at least holds) with the tasks, and one
//! that serializes on a lock shows it dropping. Run with
//! `cargo bench -p openstack-keystone-core --bench projection_cache` and
//! compare the `thrpt` of the task counts, and runs before and after a change
//! (`--save-baseline` / `--baseline`).
//!
//! | group | what it exercises |
//! |-------|-------------------|
//! | `hit_any` | read lock and hit path of a warm cache, small value |
//! | `hit_any_large` | the same with a value that is expensive to clone |
//! | `hit_linearizable` | hits that first sync the counters (one `SELECT` shared) |
//! | `read_write` | readers while a writer invalidates single keys |
//! | `read_invalidate_all` | readers while a writer drops the whole cache |
//! | `miss_storm` | every task misses one key after an invalidation (single-flight) |
//! | `churn_*` | stores that evict: one shard, the default share of a weight-1 cache, 16 shards |

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::future::Future;
use std::hint::black_box;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use sea_orm::{ConnectionTrait, Database, DatabaseConnection};
use tokio::runtime::Runtime;

use openstack_keystone_core::projection_cache::{CacheLimits, ProjectionCache};
use openstack_keystone_core::table_watermark::{ReadScope, TableWatermarks, install};
use openstack_keystone_core_types::freshness::Freshness;

const TABLES: &[&str] = &["assignment"];
/// Operations of one task in one iteration.
const OPS: usize = 2_000;
/// Distinct keys of the warm scenarios.
const KEYS: usize = 1_024;
const TASKS: [usize; 3] = [1, 8, 32];

struct Env {
    rt: Runtime,
    db: DatabaseConnection,
    wm: Arc<TableWatermarks>,
}

/// A runtime, an in-memory database with the counters installed and a poller
/// state that stays healthy for the whole run.
fn env() -> Env {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(std::thread::available_parallelism().map_or(4, usize::from))
        .enable_all()
        .build()
        .unwrap();
    let db = rt.block_on(async {
        let db = Database::connect("sqlite::memory:").await.unwrap();
        db.execute_unprepared("CREATE TABLE assignment (id TEXT PRIMARY KEY, name TEXT)")
            .await
            .unwrap();
        install(&db, &["assignment"]).await.unwrap();
        db
    });
    let wm = Arc::new(TableWatermarks::new());
    wm.configure(Duration::from_secs(3600));
    rt.block_on(wm.poll(&db)).unwrap();
    Env { rt, db, wm }
}

fn limits(max_bytes: usize) -> CacheLimits {
    CacheLimits {
        max_bytes,
        ttl: Duration::from_secs(3600),
        any_ttl_without_poller: Duration::from_secs(3600),
        kind: None,
    }
}

/// The key `n`, formatted once so the benchmarks measure the cache and not
/// the allocator.
fn key(n: usize) -> &'static str {
    static KEYS: OnceLock<Vec<String>> = OnceLock::new();
    KEYS.get_or_init(|| (0..65_536).map(|n| format!("key-{n}")).collect())[n].as_str()
}

/// A cheap deterministic generator, one per task.
struct Rng(u64);

impl Rng {
    fn new(seed: usize) -> Self {
        Self(0x9E37_79B9_7F4A_7C15 ^ (seed as u64 + 1).wrapping_mul(0xD1B5_4A32_D192_ED03))
    }

    fn next(&mut self) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize
    }
}

async fn get<V: Clone>(
    cache: &ProjectionCache<V>,
    env: &(Arc<TableWatermarks>, DatabaseConnection),
    key: &str,
    freshness: Freshness,
    make: impl FnOnce() -> V,
) -> V {
    cache
        .get_or_load(&env.0, &env.1, key, freshness, || async {
            Ok::<_, ()>(make())
        })
        .await
        .unwrap()
}

/// Run `task(index)` on `tasks` spawned tasks and wait for all of them.
async fn run<F, Fut>(tasks: usize, task: F)
where
    F: Fn(usize) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    let handles: Vec<_> = (0..tasks).map(|t| tokio::spawn(task(t))).collect();
    for handle in handles {
        handle.await.unwrap();
    }
}

type Shared = (Arc<TableWatermarks>, DatabaseConnection);

fn shared(env: &Env) -> Arc<Shared> {
    Arc::new((env.wm.clone(), env.db.clone()))
}

/// Fill the cache with `keys` entries of `make()`.
fn warm<V: Clone + Send + Sync + 'static>(
    env: &Env,
    cache: &Arc<ProjectionCache<V>>,
    shared: &Arc<Shared>,
    keys: usize,
    make: fn() -> V,
) {
    env.rt.block_on(async {
        for n in 0..keys {
            get(cache, shared, key(n), Freshness::Any, make).await;
        }
    });
}

fn bench_hits<V: Clone + Send + Sync + 'static>(
    c: &mut Criterion,
    group: &str,
    freshness: Freshness,
    scoped: bool,
    make: fn() -> V,
) {
    let env = env();
    let cache = Arc::new(ProjectionCache::<V>::new(TABLES, limits(64 << 20), |_| 0));
    let shared = shared(&env);
    // Entries are stamped with the counters, so warm them with the freshness
    // under test.
    env.rt.block_on(async {
        for n in 0..KEYS {
            get(&cache, &shared, key(n), freshness, make).await;
        }
    });
    let mut g = c.benchmark_group(group);
    for tasks in TASKS {
        g.throughput(Throughput::Elements((tasks * OPS) as u64));
        g.bench_with_input(BenchmarkId::from_parameter(tasks), &tasks, |b, &tasks| {
            b.to_async(&env.rt).iter(|| {
                let (cache, shared) = (cache.clone(), shared.clone());
                run(tasks, move |t| {
                    let (cache, shared) = (cache.clone(), shared.clone());
                    async move {
                        let mut rng = Rng::new(t);
                        for _ in 0..OPS {
                            let key = key(rng.next() % KEYS);
                            let read = get(&cache, &shared, key, freshness, make);
                            black_box(if scoped {
                                ReadScope::run(read).await
                            } else {
                                read.await
                            });
                        }
                    }
                })
            });
        });
    }
    g.finish();
}

fn small() -> u64 {
    42
}

/// A user's groups: a list of records, expensive to clone.
fn large() -> Vec<String> {
    (0..32).map(|n| format!("group-{n:0>30}")).collect()
}

fn hit_any(c: &mut Criterion) {
    bench_hits(c, "hit_any", Freshness::Any, false, small);
}

fn hit_any_large(c: &mut Criterion) {
    bench_hits(c, "hit_any_large", Freshness::Any, false, large);
}

fn hit_linearizable(c: &mut Criterion) {
    // One scope per read, like a request that makes a single lookup.
    bench_hits(c, "hit_linearizable", Freshness::Linearizable, true, small);
}

/// Readers while one task writes. `all` drops the whole cache on a write,
/// otherwise a single key.
fn bench_read_write(c: &mut Criterion, group: &str, all: bool) {
    let env = env();
    let cache = Arc::new(ProjectionCache::<Vec<String>>::new(
        TABLES,
        limits(64 << 20),
        |_| 0,
    ));
    let shared = shared(&env);
    warm(&env, &cache, &shared, KEYS, large);
    let mut g = c.benchmark_group(group);
    for tasks in TASKS {
        g.throughput(Throughput::Elements((tasks * OPS) as u64));
        g.bench_with_input(BenchmarkId::from_parameter(tasks), &tasks, |b, &tasks| {
            b.to_async(&env.rt).iter(|| {
                let (cache, shared) = (cache.clone(), shared.clone());
                run(tasks + 1, move |t| {
                    let (cache, shared) = (cache.clone(), shared.clone());
                    async move {
                        let mut rng = Rng::new(t);
                        if t == tasks {
                            // The writer: a write every few reads of the others.
                            for _ in 0..OPS / 4 {
                                if all {
                                    cache.invalidate();
                                } else {
                                    cache.invalidate_key(key(rng.next() % KEYS));
                                }
                                tokio::task::yield_now().await;
                            }
                            return;
                        }
                        for _ in 0..OPS {
                            let key = key(rng.next() % KEYS);
                            black_box(get(&cache, &shared, key, Freshness::Any, large).await);
                        }
                    }
                })
            });
        });
    }
    g.finish();
}

fn read_write(c: &mut Criterion) {
    bench_read_write(c, "read_write", false);
}

fn read_invalidate_all(c: &mut Criterion) {
    bench_read_write(c, "read_invalidate_all", true);
}

/// Every task wants one key that was just invalidated: one load, the others
/// wait for it. Also exercises the table of the loads in progress.
fn miss_storm(c: &mut Criterion) {
    let env = env();
    let cache = Arc::new(ProjectionCache::<Vec<String>>::new(
        TABLES,
        limits(64 << 20),
        |_| 0,
    ));
    let shared = shared(&env);
    let mut g = c.benchmark_group("miss_storm");
    for tasks in TASKS {
        g.throughput(Throughput::Elements((tasks * 64) as u64));
        g.bench_with_input(BenchmarkId::from_parameter(tasks), &tasks, |b, &tasks| {
            b.to_async(&env.rt).iter(|| {
                let (cache, shared) = (cache.clone(), shared.clone());
                async move {
                    for round in 0..64 {
                        cache.invalidate_key(key(round));
                    }
                    run(tasks, move |_| {
                        let (cache, shared) = (cache.clone(), shared.clone());
                        async move {
                            for round in 0..64 {
                                let key = key(round);
                                let value = cache
                                    .get_or_load(
                                        &shared.0,
                                        &shared.1,
                                        key,
                                        Freshness::Any,
                                        || async {
                                            // A database round trip.
                                            tokio::task::yield_now().await;
                                            Ok::<_, ()>(large())
                                        },
                                    )
                                    .await
                                    .unwrap();
                                black_box(value);
                            }
                        }
                    })
                    .await;
                }
            });
        });
    }
    g.finish();
}

/// A key space twice the capacity: most reads miss, store and evict.
fn bench_churn(c: &mut Criterion, group: &str, budget: usize) {
    let env = env();
    let cache = Arc::new(ProjectionCache::<Vec<u8>>::new(
        TABLES,
        limits(budget),
        |v| v.len(),
    ));
    let shared = shared(&env);
    // An entry takes about 1.2 KiB with its overhead.
    let keyspace = budget / 600;
    let mut g = c.benchmark_group(group);
    for tasks in TASKS {
        g.throughput(Throughput::Elements((tasks * OPS) as u64));
        g.bench_with_input(BenchmarkId::from_parameter(tasks), &tasks, |b, &tasks| {
            b.to_async(&env.rt).iter(|| {
                let (cache, shared) = (cache.clone(), shared.clone());
                run(tasks, move |t| {
                    let (cache, shared) = (cache.clone(), shared.clone());
                    async move {
                        let mut rng = Rng::new(t);
                        for _ in 0..OPS {
                            let key = key(rng.next() % keyspace);
                            black_box(
                                get(&cache, &shared, key, Freshness::Any, || vec![0u8; 1024]).await,
                            );
                        }
                    }
                })
            });
        });
    }
    g.finish();
}

fn churn_one_shard(c: &mut Criterion) {
    // Under two shards' worth of memory the cache keeps a single shard.
    bench_churn(c, "churn_one_shard", 96 << 10);
}

fn churn_default_share(c: &mut Criterion) {
    // The share of a weight-1 cache of the default 64 MiB (total weight 24).
    bench_churn(c, "churn_default_share", 64 * 1024 * 1024 / 24);
}

fn churn_sharded(c: &mut Criterion) {
    bench_churn(c, "churn_sharded", 16 << 20);
}

criterion_group! {
    name = benches;
    config = Criterion::default()
        .sample_size(20)
        .measurement_time(Duration::from_secs(3))
        .warm_up_time(Duration::from_secs(1));
    targets = hit_any, hit_any_large, hit_linearizable, read_write,
        read_invalidate_all, miss_storm, churn_one_shard, churn_default_share, churn_sharded
}
criterion_main!(benches);
