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

//! Metrics of the table watermarks.
//!
//! A linearizable read syncs the counters first, so the sync is on the path
//! of nearly every request. Like the cache metrics, the counters are striped
//! and summed when scraped; the histograms are recorded only by the callers
//! that wait for, or perform, a database read.
//!
//! - `keystone_watermark_syncs_total{outcome}`: one per [`TableWatermarks::sync`]
//!   call. `scope` and `fresh` were answered without waiting (the request's
//!   scope already synced, or a snapshot read after the arrival existed).
//!   `joined` waited for the read of another caller. `performed` read the
//!   counters itself. `failed` tried and the read failed, and `skipped`
//!   did not try (a recent read failed, the back-off applies).
//!   `performed / (performed + joined + scope + fresh)` is the share of
//!   requests that cost a `SELECT`.
//! - `keystone_watermark_sync_wait_seconds{outcome}`: the latency a
//!   linearizable read pays for `joined`, `performed` and `failed` syncs.
//! - `keystone_watermark_polls_total{result}` and
//!   `keystone_watermark_poll_duration_seconds`: the reads of the counter
//!   table, by the poller or a sync.
//! - `keystone_watermark_healthy`: `1` while the counters are recent enough
//!   to validate cache entries; `0` means every cache reads the database.
//! - `keystone_watermark_snapshot_age_seconds`: how stale a relaxed read can
//!   be; absent until the first poll.
//! - `keystone_watermark_table_version{table}`: the counter of a watched table.
//!   Its rate is the write rate of the table, which tells which caches can
//!   ever hold an entry.

use std::sync::{Arc, LazyLock, Mutex, Once, Weak};
use std::time::Duration;

use openstack_keystone_telemetry::metrics::{
    self, Emit, HistogramVec, Label, observe_counter, observe_gauge, observe_gauge_f64,
};

use crate::projection_cache_metrics::Striped;
use crate::table_watermark::TableWatermarks;

/// How a [`TableWatermarks::sync`] call ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SyncResult {
    Scope,
    Fresh,
    Joined,
    Performed,
    Failed,
    Skipped,
}

impl SyncResult {
    const ALL: [SyncResult; 6] = [
        Self::Scope,
        Self::Fresh,
        Self::Joined,
        Self::Performed,
        Self::Failed,
        Self::Skipped,
    ];

    const fn label(self) -> &'static str {
        match self {
            Self::Scope => "scope",
            Self::Fresh => "fresh",
            Self::Joined => "joined",
            Self::Performed => "performed",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
        }
    }

    /// Whether the caller waited for a database read.
    const fn waited(self) -> bool {
        matches!(self, Self::Joined | Self::Performed | Self::Failed)
    }
}

static SYNCS: [Striped; SyncResult::ALL.len()] = [const { Striped::new() }; SyncResult::ALL.len()];
static POLLS_OK: Striped = Striped::new();
static POLLS_FAILED: Striped = Striped::new();

static SYNC_WAIT: LazyLock<HistogramVec<1>> = LazyLock::new(|| {
    HistogramVec::new(
        &metrics::meter(),
        "keystone_watermark_sync_wait_seconds",
        "Time a linearizable read waited for the table counters to be read.",
        ["outcome"],
        &metrics::LATENCY_BUCKETS,
    )
});

static POLL_DURATION: LazyLock<HistogramVec<0>> = LazyLock::new(|| {
    HistogramVec::new(
        &metrics::meter(),
        "keystone_watermark_poll_duration_seconds",
        "Time to read the table counters from the database.",
        [],
        &metrics::LATENCY_BUCKETS,
    )
});

static POLL_QUEUED: LazyLock<HistogramVec<0>> = LazyLock::new(|| {
    HistogramVec::new(
        &metrics::meter(),
        "keystone_watermark_poll_queued_seconds",
        "Time of a counter read outside the statement: waiting for a pooled connection and for the task to resume.",
        [],
        &metrics::LATENCY_BUCKETS,
    )
});

/// Count a sync that did not wait for the database.
#[inline]
pub(crate) fn sync_answered(outcome: SyncResult) {
    SYNCS[outcome as usize].inc();
}

/// Count a sync and record how long its caller waited.
pub(crate) fn sync_waited(outcome: SyncResult, waited: Duration) {
    SYNCS[outcome as usize].inc();
    if outcome.waited() {
        SYNC_WAIT.record(waited.as_secs_f64(), [Label::fixed(outcome.label())]);
    }
}

/// Count a read of the counter table. `executed` is the time the statement
/// itself took; the rest of `took` is the wait for a pooled connection and
/// for the task to run again.
pub(crate) fn counters_read(ok: bool, took: Duration, executed: Duration) {
    if ok { &POLLS_OK } else { &POLLS_FAILED }.inc();
    POLL_DURATION.record(took.as_secs_f64(), []);
    POLL_QUEUED.record(took.saturating_sub(executed).as_secs_f64(), []);
}

/// The registry the gauges read. Replaced by every [`register`], so a rebuilt
/// registry keeps the gauges alive.
static CURRENT: LazyLock<Mutex<Weak<TableWatermarks>>> = LazyLock::new(|| Mutex::new(Weak::new()));

fn current() -> Option<Arc<TableWatermarks>> {
    CURRENT.lock().ok().and_then(|weak| weak.upgrade())
}

/// Expose the metrics of `watermarks`. The observers are created once per
/// process; later calls only point them at the new registry.
pub fn register(watermarks: &Arc<TableWatermarks>) {
    static REGISTERED: Once = Once::new();
    if let Ok(mut current) = CURRENT.lock() {
        *current = Arc::downgrade(watermarks);
    }
    REGISTERED.call_once(|| {
        let meter = metrics::meter();
        observe_counter(
            &meter,
            "keystone_watermark_syncs_total",
            "Counter syncs of linearizable reads by how they ended.",
            ["outcome"],
            |emit: Emit<'_, 1>| {
                for outcome in SyncResult::ALL {
                    emit(
                        [Label::fixed(outcome.label())],
                        SYNCS[outcome as usize].total(),
                    );
                }
            },
        );
        observe_counter(
            &meter,
            "keystone_watermark_polls_total",
            "Reads of the table counters.",
            ["result"],
            |emit: Emit<'_, 1>| {
                emit([Label::fixed("ok")], POLLS_OK.total());
                emit([Label::fixed("error")], POLLS_FAILED.total());
            },
        );

        observe_gauge(
            &meter,
            "keystone_watermark_healthy",
            "1 while the table counters are recent enough to validate cache entries.",
            [],
            move |emit: Emit<'_, 0>| {
                if let Some(watermarks) = current() {
                    emit([], u64::from(watermarks.is_healthy()));
                }
            },
        );
        observe_gauge_f64(
            &meter,
            "keystone_watermark_snapshot_age_seconds",
            "Seconds since the published table counters were read.",
            [],
            move |emit| {
                if let Some(age) = current().and_then(|w| w.snapshot_age()) {
                    emit([], age.as_secs_f64());
                }
            },
        );
        observe_counter(
            &meter,
            "keystone_watermark_table_version",
            "Change counter of a watched table; its rate is the write rate.",
            ["table"],
            move |emit: Emit<'_, 1>| {
                if let Some(watermarks) = current() {
                    for (table, version) in watermarks.versions().iter() {
                        if let Ok(version) = u64::try_from(*version) {
                            emit([Label::bounded(table)], version);
                        }
                    }
                }
            },
        );
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_database_waits_are_timed() {
        assert!(!SyncResult::Scope.waited());
        assert!(!SyncResult::Fresh.waited());
        assert!(!SyncResult::Skipped.waited());
        assert!(SyncResult::Joined.waited());
        assert!(SyncResult::Performed.waited());
        assert!(SyncResult::Failed.waited());
    }
}
