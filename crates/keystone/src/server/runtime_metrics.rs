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

//! # Tokio runtime metrics
//!
//! Only what tokio offers without `tokio_unstable`, plus two probes for what
//! it does not:
//!
//! - `keystone_tokio_workers`, `keystone_tokio_alive_tasks` and
//!   `keystone_tokio_global_queue_depth`: a global queue that stays above zero
//!   means the workers cannot keep up.
//! - `keystone_tokio_worker_busy_seconds_total` (all workers added up):
//!   `rate / workers` is the utilization of the runtime.
//!   `keystone_tokio_worker_parks_total` rises when workers go idle.
//! - `keystone_tokio_scheduling_delay_seconds`: a task sleeps for a fixed
//!   interval and records how much later than that it ran. It is the delay of
//!   every other task, and it grows when a handler blocks a worker thread.
//! - `keystone_tokio_blocking_delay_seconds`: the time a trivial
//!   `spawn_blocking` job waits before it starts. The size and the queue of the
//!   blocking pool are unstable metrics, but its saturation shows here.
//!
//! The probes cost one timer and one trivial task per interval.

use std::sync::LazyLock;
use std::time::{Duration, Instant};

use openstack_keystone_telemetry::metrics::{
    self, Emit, EmitFloat, HistogramVec, observe_counter, observe_counter_f64, observe_gauge,
};
use tokio::runtime::Handle;
use tokio_util::sync::CancellationToken;

/// How often the scheduling delay is probed.
const SCHEDULING_PROBE_INTERVAL: Duration = Duration::from_millis(100);

/// How often the blocking pool is probed.
const BLOCKING_PROBE_INTERVAL: Duration = Duration::from_secs(1);

/// Upper bounds (seconds) of the delay histograms: a healthy runtime stays
/// in the first buckets.
const DELAY_BUCKETS: [f64; 12] = [
    0.0001, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0,
];

static SCHEDULING_DELAY: LazyLock<HistogramVec<0>> = LazyLock::new(|| {
    HistogramVec::new(
        &metrics::meter(),
        "keystone_tokio_scheduling_delay_seconds",
        "How much later than requested a sleeping task was run by the runtime.",
        [],
        &DELAY_BUCKETS,
    )
});

static BLOCKING_DELAY: LazyLock<HistogramVec<0>> = LazyLock::new(|| {
    HistogramVec::new(
        &metrics::meter(),
        "keystone_tokio_blocking_delay_seconds",
        "Time a trivial blocking job waited for a blocking pool thread.",
        [],
        &DELAY_BUCKETS,
    )
});

/// Expose the metrics of the runtime `handle` and start the probes, which
/// stop with `cancel`.
pub fn register(handle: &Handle, cancel: &CancellationToken) {
    let meter = metrics::meter();
    let runtime = handle.clone();
    observe_gauge(
        &meter,
        "keystone_tokio_workers",
        "Worker threads of the async runtime.",
        [],
        {
            let runtime = runtime.clone();
            move |emit: Emit<'_, 0>| emit([], runtime.metrics().num_workers() as u64)
        },
    );
    observe_gauge(
        &meter,
        "keystone_tokio_alive_tasks",
        "Tasks of the async runtime that have not finished.",
        [],
        {
            let runtime = runtime.clone();
            move |emit: Emit<'_, 0>| emit([], runtime.metrics().num_alive_tasks() as u64)
        },
    );
    observe_gauge(
        &meter,
        "keystone_tokio_global_queue_depth",
        "Tasks waiting in the global queue of the async runtime.",
        [],
        {
            let runtime = runtime.clone();
            move |emit: Emit<'_, 0>| emit([], runtime.metrics().global_queue_depth() as u64)
        },
    );
    observe_counter_f64(
        &meter,
        "keystone_tokio_worker_busy_seconds_total",
        "Time the worker threads spent running tasks, added up over the workers.",
        [],
        {
            let runtime = runtime.clone();
            move |emit: EmitFloat<'_, 0>| {
                let metrics = runtime.metrics();
                let busy: Duration = (0..metrics.num_workers())
                    .map(|worker| metrics.worker_total_busy_duration(worker))
                    .sum();
                emit([], busy.as_secs_f64());
            }
        },
    );
    observe_counter(
        &meter,
        "keystone_tokio_worker_parks_total",
        "Times a worker thread went idle, added up over the workers.",
        [],
        move |emit: Emit<'_, 0>| {
            let metrics = runtime.metrics();
            let parks: u64 = (0..metrics.num_workers())
                .map(|worker| metrics.worker_park_count(worker))
                .sum();
            emit([], parks);
        },
    );

    let scheduling = cancel.clone();
    tokio::spawn(async move {
        loop {
            let started = Instant::now();
            tokio::select! {
                () = tokio::time::sleep(SCHEDULING_PROBE_INTERVAL) => {}
                () = scheduling.cancelled() => break,
            }
            SCHEDULING_DELAY.record(
                started
                    .elapsed()
                    .saturating_sub(SCHEDULING_PROBE_INTERVAL)
                    .as_secs_f64(),
                [],
            );
        }
    });
    let blocking = cancel.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = tokio::time::sleep(BLOCKING_PROBE_INTERVAL) => {}
                () = blocking.cancelled() => break,
            }
            let submitted = Instant::now();
            // The job only reports when it started; a failed join (the
            // runtime is shutting down) records nothing.
            if let Ok(started) = tokio::task::spawn_blocking(Instant::now).await {
                BLOCKING_DELAY.record(
                    started.saturating_duration_since(submitted).as_secs_f64(),
                    [],
                );
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn runtime_metrics_render() {
        let cancel = CancellationToken::new();
        register(&Handle::current(), &cancel);
        tokio::time::sleep(Duration::from_millis(350)).await;
        let text = metrics::render_prometheus();
        cancel.cancel();
        assert!(text.contains("keystone_tokio_workers 2"), "{text}");
        assert!(text.contains("keystone_tokio_global_queue_depth"), "{text}");
        assert!(
            text.contains("keystone_tokio_worker_busy_seconds_total"),
            "{text}"
        );
        assert!(
            text.contains("keystone_tokio_scheduling_delay_seconds_count"),
            "{text}"
        );
    }
}
