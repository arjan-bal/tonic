/*
 *
 * Copyright 2026 gRPC authors.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to
 * deal in the Software without restriction, including without limitation the
 * rights to use, copy, modify, merge, publish, distribute, sublicense, and/or
 * sell copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
 * IN THE SOFTWARE.
 *
 */

//! Preview of the RLS picker and policy with a mock control channel.
//! No registration, throttling, timers or channel replacement.
//!
//! The RLS lock protects the cache and pending lookups, not the child policies.
//! Only the work loop owns those. While holding the RLS lock, picks can briefly
//! take a child's state lock to copy its state and picker, never the reverse.
//! Neither side calls into a child policy or picker with either lock held.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::mpsc;
use std::time::Instant;

use grpc::__internal::backoff::ExponentialBackoff;
use grpc::__unstable::client::load_balancing::ChannelController;
use grpc::__unstable::client::load_balancing::LbPolicy;
use grpc::__unstable::client::load_balancing::LbPolicyOptions;
use grpc::__unstable::client::load_balancing::LbState;
use grpc::__unstable::client::load_balancing::PickOptions;
use grpc::__unstable::client::load_balancing::PickResult;
use grpc::__unstable::client::load_balancing::Picker;
use grpc::__unstable::client::load_balancing::WorkData;
use grpc::__unstable::client::load_balancing::WorkScheduler;
use grpc::__unstable::client::name_resolution::ResolverUpdate;
use grpc::StatusCodeError;
use grpc::StatusError;
use grpc::client::ConnectivityState;
use grpc::rt::GrpcRuntime;

use crate::cache::BackoffTimer;
use crate::cache::DataCache;
use crate::cache::Evicted;
use crate::child_policy::ChildPolicyMap;
use crate::child_policy::ChildStateRef;
use crate::config::RlsLbConfig;
use crate::config::RouteLookupConfig;
use crate::keys::CacheKey;
use crate::keys::CacheKeyRef;
use crate::keys::KeyMap;

mod tests;

/// All generations of RLS pickers share this same cache. Replacing an entry
/// releases its references even if the channel still has an older picker.
#[derive(Debug)]
struct SharedState {
    cache: DataCache<ChildStateRef>,
    // A pending lookup owns the backoff state until its response arrives.
    pending: HashMap<CacheKey, Option<ExponentialBackoff>>,
}

#[derive(Clone, Debug)]
struct RlsPicker {
    shared: Arc<Mutex<SharedState>>,
    runtime: GrpcRuntime,
    config: Arc<RouteLookupConfig>,
    authority: Arc<str>,
    default: Option<LbState>,
    control: MockControlChannel,
}

impl Picker for RlsPicker {
    fn pick(&self, options: PickOptions<'_>) -> PickResult {
        let headers = options.request_headers;
        let key = self.config.key_builders.build_key_map(
            headers.method_name(),
            headers.metadata(),
            &self.authority,
        );
        let (decision, lookup) = {
            let mut shared = self.shared.lock().unwrap();
            shared.prepare_pick(&key, self.default.as_ref(), self.runtime.now())
        };
        if let Some(request) = lookup {
            self.control.start(request);
        }
        decision.pick(options)
    }
}

impl SharedState {
    /// Selects a pick action and reserves any needed lookup under the RLS lock.
    /// The caller performs both after unlocking. A stale hit can do both:
    /// delegate to a child and refresh the cached response.
    fn prepare_pick(
        &mut self,
        key: &KeyMap<'_>,
        default: Option<&LbState>,
        now: Instant,
    ) -> (Decision, Option<Request>) {
        let borrowed: &dyn CacheKeyRef = key;
        let entry = self.cache.get(borrowed);
        let data = entry.and_then(|e| e.valid_data(now));
        let decision = if let Some(data) = data {
            // Borrow each ChildStateRef and clone only the selected picker.
            // An in-flight pick must not keep the child policy in the map.
            let targets = data.targets();
            let (_, state) = targets
                .iter()
                .map(ChildStateRef::state)
                .enumerate()
                .find(|(i, state)| {
                    state.connectivity_state != ConnectivityState::TransientFailure
                        || i + 1 == targets.len()
                })
                .expect("non-empty RLS response");
            Decision::Delegate(state.picker, data.header_data().into())
        } else if let Some(error) = entry.and_then(|e| e.backoff_status(now)) {
            match default {
                Some(state) => Decision::Delegate(state.picker.clone(), Box::default()),
                None => Decision::Fail(unavailable(format!("RLS lookup failed: {error}"))),
            }
        } else {
            Decision::Queue
        };

        let lookup = if entry.is_none_or(|e| e.should_refresh(now))
            && !self.pending.contains_key(borrowed)
        {
            let stale_header = data.map(|d| d.header_data().into());
            let key = key.to_cache_key();
            let backoff = self.cache.take_backoff_state(borrowed);
            self.pending.insert(key.clone(), backoff);
            Some(Request { key, stale_header })
        } else {
            None
        };
        (decision, lookup)
    }
}

/// Only the selected picker and the header need to outlive the cache guard.
enum Decision {
    Delegate(Arc<dyn Picker>, Box<str>),
    Queue,
    Fail(StatusError),
}

impl Decision {
    fn pick(self, options: PickOptions<'_>) -> PickResult {
        match self {
            Self::Queue => PickResult::Queue,
            Self::Fail(status) => PickResult::Fail(status),
            Self::Delegate(picker, header) => {
                let mut result = picker.pick(options);
                if let PickResult::Pick(pick) = &mut result
                    && !header.is_empty()
                {
                    let Ok(value) = header.parse() else {
                        return PickResult::Fail(unavailable("invalid RLS header data"));
                    };
                    pick.metadata.append("x-google-rls-data", value);
                }
                result
            }
        }
    }
}

/// The work loop's state after the first resolver update.
#[derive(Debug)]
struct PolicyState {
    children: ChildPolicyMap,
    default: Option<ChildStateRef>,
    picker: RlsPicker,
}

#[derive(Debug)]
struct RlsLbPolicy {
    options: LbPolicyOptions,
    authority: Arc<str>,
    requests: mpsc::Sender<Lookup>,
    state: Option<PolicyState>,
}

impl LbPolicy for RlsLbPolicy {
    type LbConfig = RlsLbConfig;

    fn resolver_update(
        &mut self,
        update: ResolverUpdate,
        config: &RlsLbConfig,
        controller: &mut dyn ChannelController,
    ) -> Result<(), String> {
        let route = Arc::new(config.route_lookup.clone());
        let result;
        let state = match &mut self.state {
            None => {
                let shared = SharedState {
                    // TODO: Start a timer that schedules work when backoff expires
                    // so the policy publishes a new picker for queued wait-for-ready
                    // RPCs. Cancel the timer when the BackoffTimer is dropped.
                    cache: DataCache::new(route.cache_size_bytes, |_| BackoffTimer::new(|| {})),
                    pending: HashMap::new(),
                };
                let options = LbPolicyOptions {
                    runtime: self.options.runtime.clone(),
                    work_scheduler: self.options.work_scheduler.clone(),
                };
                result = Ok(());
                self.state.insert(PolicyState {
                    children: ChildPolicyMap::new(options, update, config.child_policy.clone()),
                    default: None,
                    picker: RlsPicker {
                        shared: Arc::new(Mutex::new(shared)),
                        runtime: self.options.runtime.clone(),
                        authority: self.authority.clone(),
                        default: None,
                        config: route.clone(),
                        control: MockControlChannel {
                            requests: self.requests.clone(),
                            scheduler: self.options.work_scheduler.clone(),
                        },
                    },
                })
            }
            Some(state) => {
                result = state
                    .children
                    .update(update, config.child_policy.clone(), controller);
                state.picker.config = route.clone();
                state
            }
        };
        state.default = route
            .default_target
            .as_deref()
            .map(|target| state.children.get_or_create(target, controller));
        let evicted = {
            let mut shared = state.picker.shared.lock().unwrap();
            shared
                .cache
                .resize(route.cache_size_bytes, self.options.runtime.now())
        };
        state.finish_update(evicted, controller);
        result
    }

    fn work(&mut self, data: Option<WorkData>, controller: &mut dyn ChannelController) {
        let (Some(state), Some(data)) = (&mut self.state, data) else {
            return;
        };
        match data.downcast::<LookupComplete>() {
            Ok(reply) => state.complete(reply, controller),
            Err(data) => {
                state.children.work(data, controller);
                if state.children.take_updated() {
                    state.publish(controller);
                }
            }
        }
    }

    fn exit_idle(&mut self, controller: &mut dyn ChannelController) {
        if let Some(state) = &mut self.state {
            state.children.exit_idle(controller);
            if state.children.take_updated() {
                state.publish(controller);
            }
        }
    }
}

impl PolicyState {
    fn complete(&mut self, reply: LookupComplete, controller: &mut dyn ChannelController) {
        let LookupComplete { key, result } = reply;
        // The key stays pending while we call into child policies. Acquire the
        // new refs before releasing the old ones, so overlapping targets survive.
        let result = result.and_then(|response| {
            if response.targets.is_empty() {
                return Err(unavailable("RLS returned no targets"));
            }
            let targets = response
                .targets
                .iter()
                .map(|target| self.children.get_or_create(target, controller))
                .collect::<Box<[_]>>();
            Ok((targets, response.header))
        });
        let evicted = {
            let mut shared = self.picker.shared.lock().unwrap();
            let now = self.picker.runtime.now();
            let backoff = shared.pending.remove(&key).expect("one reply per lookup");
            match result {
                Ok((targets, header)) => shared.cache.update_success(
                    key,
                    now,
                    targets,
                    header,
                    self.picker.config.max_age,
                    self.picker.config.stale_age,
                ),
                Err(error) => shared.cache.update_failure(key, now, error, backoff),
            }
        };
        self.finish_update(evicted, controller);
    }

    /// Finish a resolver update or lookup response on the work loop.
    fn finish_update(
        &mut self,
        evicted: Evicted<ChildStateRef>,
        controller: &mut dyn ChannelController,
    ) {
        // Evicted entries, replaced target lists and the previous default can
        // all hold the last ref. Release them before pruning, outside the lock.
        drop(evicted);
        self.children.remove_unreferenced();
        // Clear the flag, but wake queued RPCs even if no child changed.
        // For example, a lookup may have returned an already READY target.
        self.children.take_updated();
        self.publish(controller);
    }

    fn publish(&mut self, controller: &mut dyn ChannelController) {
        // A published picker never owns a reference counted by the child map.
        self.picker.default = self.default.as_ref().map(ChildStateRef::state);
        controller.update_picker(LbState {
            connectivity_state: self.children.aggregate_state(),
            picker: Arc::new(self.picker.clone()),
        });
    }
}

fn unavailable(message: impl Into<String>) -> StatusError {
    StatusError::new(StatusCodeError::Unavailable, message)
}

// The fake lets the test choose when to complete each request. Even an
// immediate answer goes through the same work queue as child policy updates.
#[derive(Clone, Debug)]
struct MockControlChannel {
    requests: mpsc::Sender<Lookup>,
    scheduler: Arc<dyn WorkScheduler>,
}

impl MockControlChannel {
    fn start(&self, request: Request) {
        self.requests
            .send(Lookup {
                request,
                scheduler: self.scheduler.clone(),
            })
            .unwrap();
    }
}

#[derive(Debug)]
struct Request {
    key: CacheKey,
    // None for a miss; Some (possibly empty) for a stale refresh.
    stale_header: Option<Box<str>>,
}

#[derive(Debug)]
struct Lookup {
    request: Request,
    scheduler: Arc<dyn WorkScheduler>,
}

impl Lookup {
    fn reply(self, result: Result<Response, StatusError>) {
        let complete = LookupComplete {
            key: self.request.key,
            result,
        };
        self.scheduler.schedule_work(Some(WorkData::new(complete)));
    }
}

#[derive(Debug)]
struct LookupComplete {
    key: CacheKey,
    result: Result<Response, StatusError>,
}

#[derive(Debug)]
struct Response {
    targets: Vec<String>,
    header: Box<str>,
}
