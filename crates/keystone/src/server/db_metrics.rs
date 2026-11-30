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

//! # Database metrics
//!
//! - `keystone_db_query_duration_seconds{outcome}`: every statement, from the
//!   start of its execution (after the pool checkout, so without the wait for
//!   a pooled connection) to the last row. The count is the statement rate. Statements of the
//!   background tasks are included.
//! - `keystone_db_queries_per_request`: statements per HTTP request. It is
//!   the direct measure of what the caches save (a token validation without
//!   caches issues about 14).
//! - `keystone_db_request_seconds`: statement time per HTTP request.
//! - `keystone_db_pool_connections{state}` and
//!   `keystone_db_pool_max_connections`: `in_use == max` for a sustained time
//!   together with a rising `keystone_watermark_poll_queued_seconds` means the
//!   pool is the bottleneck, not the database.
//!
//! The pool is read when the metrics are scraped, from the connection that is
//! active at that time, so a reconnect needs no re-registration. The
//! statement metrics are recorded by the callback that
//! [`crate::server::db_timing::install`] puts on every connection.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use openstack_keystone_core::keystone::ServiceState;
use openstack_keystone_telemetry::metrics::{self, Emit, HistogramVec, Label, observe_gauge};
use sea_orm::DatabaseConnection;
#[cfg(any(feature = "mysql", feature = "postgres", feature = "sqlite"))]
use sea_orm::DbBackend;

/// Upper bounds of the statement count per request.
const COUNT_BUCKETS: [f64; 9] = [0.0, 1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0];

static QUERY_DURATION: LazyLock<HistogramVec<1>> = LazyLock::new(|| {
    HistogramVec::new(
        &metrics::meter(),
        "keystone_db_query_duration_seconds",
        "Time of a database statement, without the wait for a pooled connection.",
        ["outcome"],
        &metrics::LATENCY_BUCKETS,
    )
});

static QUERIES_PER_REQUEST: LazyLock<HistogramVec<0>> = LazyLock::new(|| {
    HistogramVec::new(
        &metrics::meter(),
        "keystone_db_queries_per_request",
        "Database statements issued by one HTTP request.",
        [],
        &COUNT_BUCKETS,
    )
});

static REQUEST_DB_TIME: LazyLock<HistogramVec<0>> = LazyLock::new(|| {
    HistogramVec::new(
        &metrics::meter(),
        "keystone_db_request_seconds",
        "Time one HTTP request spent in database statements.",
        [],
        &metrics::LATENCY_BUCKETS,
    )
});

/// Record one finished statement.
pub fn record_query(elapsed: Duration, failed: bool) {
    let outcome = if failed { "error" } else { "ok" };
    QUERY_DURATION.record(elapsed.as_secs_f64(), [Label::fixed(outcome)]);
}

/// Record the statements of one finished HTTP request.
pub fn record_request(queries: u64, micros: u64) {
    QUERIES_PER_REQUEST.record(queries as f64, []);
    REQUEST_DB_TIME.record(micros as f64 / 1_000_000.0, []);
}

/// Connections of the pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PoolStats {
    open: u32,
    idle: u32,
    max: u32,
}

impl PoolStats {
    fn in_use(self) -> u32 {
        self.open.saturating_sub(self.idle)
    }
}

/// The pool behind `conn`; `None` for a connection that is not a pool of an
/// enabled backend.
#[cfg(any(feature = "mysql", feature = "postgres", feature = "sqlite"))]
fn pool_stats(conn: &DatabaseConnection) -> Option<PoolStats> {
    // The accessors panic for another kind of connection, so the backend is
    // checked first. A mock connection never reaches the metrics: it is only
    // registered for the connection opened at startup.
    match conn.get_database_backend() {
        #[cfg(feature = "postgres")]
        DbBackend::Postgres => {
            let pool = conn.get_postgres_connection_pool();
            Some(PoolStats {
                open: pool.size(),
                idle: u32::try_from(pool.num_idle()).unwrap_or(u32::MAX),
                max: pool.options().get_max_connections(),
            })
        }
        #[cfg(feature = "mysql")]
        DbBackend::MySql => {
            let pool = conn.get_mysql_connection_pool();
            Some(PoolStats {
                open: pool.size(),
                idle: u32::try_from(pool.num_idle()).unwrap_or(u32::MAX),
                max: pool.options().get_max_connections(),
            })
        }
        #[cfg(feature = "sqlite")]
        DbBackend::Sqlite => {
            let pool = conn.get_sqlite_connection_pool();
            Some(PoolStats {
                open: pool.size(),
                idle: u32::try_from(pool.num_idle()).unwrap_or(u32::MAX),
                max: pool.options().get_max_connections(),
            })
        }
        #[allow(unreachable_patterns)]
        _ => None,
    }
}

#[cfg(not(any(feature = "mysql", feature = "postgres", feature = "sqlite")))]
fn pool_stats(_conn: &DatabaseConnection) -> Option<PoolStats> {
    None
}

/// Expose the pool of the connection the service holds.
pub fn register(state: &ServiceState) {
    let meter = metrics::meter();
    let weak = Arc::downgrade(state);
    let connections = weak.clone();
    observe_gauge(
        &meter,
        "keystone_db_pool_connections",
        "Connections of the database pool by state.",
        ["state"],
        move |emit: Emit<'_, 1>| {
            if let Some(stats) = connections
                .upgrade()
                .and_then(|state| pool_stats(&state.db.connection()))
            {
                emit([Label::fixed("idle")], u64::from(stats.idle));
                emit([Label::fixed("in_use")], u64::from(stats.in_use()));
            }
        },
    );
    observe_gauge(
        &meter,
        "keystone_db_pool_max_connections",
        "Configured size limit of the database pool.",
        [],
        move |emit: Emit<'_, 0>| {
            if let Some(stats) = weak
                .upgrade()
                .and_then(|state| pool_stats(&state.db.connection()))
            {
                emit([], u64::from(stats.max));
            }
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_use_is_open_minus_idle() {
        let stats = PoolStats {
            open: 10,
            idle: 3,
            max: 20,
        };
        assert_eq!(7, stats.in_use());
        let racing = PoolStats {
            open: 2,
            idle: 3,
            max: 20,
        };
        assert_eq!(0, racing.in_use());
    }

    #[test]
    fn the_request_records_render() {
        record_query(Duration::from_millis(3), false);
        record_request(14, 4_000);
        let text = metrics::render_prometheus();
        assert!(
            text.contains("keystone_db_query_duration_seconds_count{outcome=\"ok\"}"),
            "{text}"
        );
        assert!(
            text.contains("keystone_db_queries_per_request_count"),
            "{text}"
        );
    }
}
