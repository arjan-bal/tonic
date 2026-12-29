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

use std::sync::Once;
use std::sync::Weak;
use std::time::Duration;

use grpc::__unstable::client::load_balancing::FailingPicker;
use grpc::__unstable::client::load_balancing::Pick;
use grpc::__unstable::client::load_balancing::test_utils::StubPolicyFuncs;
use grpc::__unstable::client::load_balancing::test_utils::TestEnv;
use grpc::__unstable::client::load_balancing::test_utils::TestSubchannel;
use grpc::__unstable::client::load_balancing::test_utils::reg_stub_policy;
use grpc::__unstable::client::load_balancing::test_utils::test_address;
use grpc::client::CallOptions;
use grpc::client::RequestHeaders;
use grpc::metadata::MetadataMap;
use grpc::rt::test_runtime;
use serde_json::json;

use super::*;
use ConnectivityState::*;

const TIMEOUT: Duration = Duration::from_secs(5);
const CHILD_POLICY: &str = "rls_prototype_child";

#[tokio::test(start_paused = true)]
async fn refresh_removes_child_while_its_picker_is_running() {
    let mut h = Harness::new();
    let initial = h.configure(None, Idle);
    assert_eq!(pick(&initial, "One"), PickResult::Queue);
    h.reply(&["A"], "old");
    h.picker(Connecting);
    let a = h.child();
    let (entered, paused) = mpsc::channel();
    a.report(
        Ready,
        Backend {
            name: "A",
            entered: Some(entered),
        },
    );
    h.env.run_work();
    let retained = h.picker(Ready);

    // The entry is stale but still valid. This pick both starts a refresh
    // and delegates to A. Keep it inside A's picker while B replaces A.
    tokio::time::advance(Duration::from_secs(10)).await;
    let worker = retained.clone();
    // Run the blocking picker on another thread with the same paused clock.
    let in_flight = tokio::task::spawn_blocking(move || pick(&worker, "One"));
    let resume = paused.recv_timeout(TIMEOUT).unwrap();
    assert!(
        h.shared().try_lock().is_ok(),
        "child pick holds the RLS lock"
    );
    // A state update takes A's own mutex. It too must be able to finish
    // before the in-flight pick returns, without changing that pick's result.
    a.fail("A disconnected");
    h.env.run_work();
    h.picker(TransientFailure);
    assert_failure(pick(&retained, "One"), "A disconnected");
    let refresh = h.requests.try_recv().unwrap();
    assert!(h.requests.try_recv().is_err(), "duplicate refresh");
    assert_eq!(refresh.request.stale_header.as_deref(), Some("old"));
    refresh.reply(Ok(response(&["B"], "new")));
    h.env.run_work();
    assert!(a.dropped(), "no later cleanup pass should be needed");
    h.picker(Connecting);
    h.child().ready("B");
    h.env.run_work();
    h.picker(Ready);

    resume.send(()).unwrap();
    assert_pick(in_flight.await.unwrap(), "A", Some("old"));
    // Even a picker published before the refresh sees the replacement.
    assert_pick(pick(&retained, "One"), "B", Some("new"));
    h.env.expect_no_events();
}

#[test]
fn one_lookup_per_key_and_reusing_a_child_still_wakes_queued_picks() {
    let mut h = Harness::new();
    let picker = h.configure(None, Idle);
    assert_eq!(pick(&picker, "One"), PickResult::Queue);
    assert_eq!(pick(&picker, "One"), PickResult::Queue);
    h.reply(&["A"], "one");
    assert!(h.requests.try_recv().is_err());
    h.picker(Connecting);
    h.child().ready("A");
    h.env.run_work();
    let picker = h.picker(Ready);
    assert_pick(pick(&picker, "One"), "A", Some("one"));
    assert_eq!(pick(&picker, "Two"), PickResult::Queue);
    h.reply(&["A"], "two");
    let next = h.picker(Ready);
    assert!(!Arc::ptr_eq(&picker, &next));
    assert!(h.children.try_recv().is_err());
    assert_pick(pick(&next, "Two"), "A", Some("two"));
    assert_pick(pick(&next, "One"), "A", Some("one"));
    assert!(h.requests.try_recv().is_err());
}

#[test]
fn pick_in_response_order_even_when_the_aggregate_state_does_not_change() {
    let mut h = Harness::new();
    let initial = h.configure(None, Idle);
    assert_eq!(pick(&initial, "One"), PickResult::Queue);
    h.reply(&["A", "B"], "header");
    h.picker(Connecting);
    let a = h.child();
    let b = h.child();
    b.ready("B");
    h.env.run_work();
    // A is still CONNECTING, so even though B is READY, wait for A.
    assert_eq!(pick(&h.picker(Ready), "One"), PickResult::Queue);
    a.fail("A failed");
    h.env.run_work();
    assert_pick(pick(&h.picker(Ready), "One"), "B", Some("header"));
    b.fail("B failed");
    h.env.run_work();
    assert_failure(pick(&h.picker(TransientFailure), "One"), "B failed");
}

#[tokio::test(start_paused = true)]
async fn default_keeps_a_child_alive_but_an_old_picker_does_not() {
    let mut h = Harness::new();
    h.configure(Some("A"), Connecting);
    let a = h.child();
    a.ready("A");
    h.env.run_work();
    let retained = h.picker(Ready);
    // A miss queues even if the default is ready.
    assert_eq!(pick(&retained, "One"), PickResult::Queue);
    h.reply(&["A"], "route");
    assert!(h.children.try_recv().is_err());
    let picker = h.picker(Ready);
    tokio::time::advance(Duration::from_secs(60)).await;
    assert_eq!(pick(&picker, "One"), PickResult::Queue);
    h.reply(&["B"], "new");
    h.picker(Ready);
    assert!(!a.dropped());

    // An empty response is a failure. Use the default without a route header.
    assert_eq!(pick(&retained, "Two"), PickResult::Queue);
    h.reply(&[], "unused");
    assert_pick(pick(&h.picker(Ready), "Two"), "A", None);
    let no_default = h.configure(None, Connecting);
    assert!(a.dropped());
    assert_failure(pick(&no_default, "Two"), "RLS returned no targets");
    assert!(h.requests.try_recv().is_err());
    drop(retained);
}

#[tokio::test(start_paused = true)]
async fn failed_refresh_preserves_valid_data_and_suppresses_another_lookup() {
    let mut h = Harness::new();
    let picker = h.configure(None, Idle);
    assert_eq!(pick(&picker, "One"), PickResult::Queue);
    h.reply(&["A"], "old");
    h.picker(Connecting);
    h.child().ready("A");
    h.env.run_work();
    let picker = h.picker(Ready);
    tokio::time::advance(Duration::from_secs(10)).await;
    assert_pick(pick(&picker, "One"), "A", Some("old"));
    h.requests
        .try_recv()
        .unwrap()
        .reply(Err(unavailable("offline")));
    h.env.run_work();
    assert_pick(pick(&h.picker(Ready), "One"), "A", Some("old"));
    assert!(h.requests.try_recv().is_err());
    tokio::time::advance(Duration::from_secs(60)).await;
    assert_eq!(pick(&picker, "One"), PickResult::Queue);
    assert!(
        h.requests
            .try_recv()
            .unwrap()
            .request
            .stale_header
            .is_none()
    );
}

fn pick(picker: &Arc<dyn Picker>, method: &str) -> PickResult {
    let headers = RequestHeaders::new().with_method_name(format!("/demo/{method}"));
    picker.pick(PickOptions::new(&headers, &CallOptions::new()))
}

fn assert_pick(result: PickResult, backend: &str, header: Option<&str>) {
    let picked = result.unwrap_pick();
    assert_eq!(picked.subchannel.address().to_string(), backend);
    assert_eq!(picked.metadata.get("x-child").unwrap(), "kept");
    assert!(picked.on_complete.is_some());
    assert_eq!(
        picked.metadata.get("x-google-rls-data").map(|v| v.to_str()),
        header
    );
}

fn assert_failure(result: PickResult, message: &str) {
    let PickResult::Fail(status) = result else {
        panic!("expected failure, got {result:?}")
    };
    assert_eq!(status.code(), StatusCodeError::Unavailable);
    assert!(status.message().contains(message), "{status}");
}

fn response(targets: &[&str], header: &str) -> Response {
    Response {
        targets: targets.iter().map(|s| s.to_string()).collect(),
        header: header.into(),
    }
}

struct Harness {
    env: TestEnv<RlsLbPolicy>,
    requests: mpsc::Receiver<Lookup>,
    created: mpsc::Sender<Child>,
    children: mpsc::Receiver<Child>,
}

impl Harness {
    fn new() -> Self {
        register_child();
        let (tx, requests) = mpsc::channel();
        let (created, children) = mpsc::channel();
        let env = TestEnv::new(|work_scheduler| RlsLbPolicy {
            options: LbPolicyOptions {
                work_scheduler,
                runtime: test_runtime(),
            },
            authority: "channel.example.com".into(),
            requests: tx,
            state: None,
        });
        Self {
            env,
            requests,
            created,
            children,
        }
    }

    fn configure(&mut self, default: Option<&str>, want: ConnectivityState) -> Arc<dyn Picker> {
        let config = serde_json::from_value(json!({
            "routeLookupConfig": {
                "lookupService": "dns:///rls.example.com",
                "grpcKeybuilders": [{"names": [{"service": "demo"}], "extraKeys": {"method": "method"}}],
                "cacheSizeBytes": 10000,
                "maxAge": "60s",
                "staleAge": "10s",
                "defaultTarget": default,
            },
            "childPolicy": [{ CHILD_POLICY: {} }],
            "childPolicyConfigTargetFieldName": "target",
        })).unwrap();
        let mut update = ResolverUpdate::default();
        update.attributes = update.attributes.add(self.created.clone());
        self.env
            .policy
            .resolver_update(update, &config, &mut self.env.tcc)
            .unwrap();
        self.picker(want)
    }

    fn shared(&self) -> &Mutex<SharedState> {
        &self.env.policy.state.as_ref().unwrap().picker.shared
    }

    fn child(&self) -> Child {
        self.children.try_recv().unwrap()
    }

    fn picker(&mut self, state: ConnectivityState) -> Arc<dyn Picker> {
        self.env.expect_picker_state(state)
    }

    fn reply(&mut self, targets: &[&str], header: &str) {
        self.requests
            .try_recv()
            .unwrap()
            .reply(Ok(response(targets, header)));
        self.env.run_work();
    }
}

// The stub reports states via the child's real work scheduler. A token owned
// only by the policy lets the test distinguish its lifetime from the picker's.
fn register_child() {
    static REGISTER: Once = Once::new();
    REGISTER.call_once(|| {
        reg_stub_policy(
            CHILD_POLICY,
            StubPolicyFuncs {
                resolver_update: Some(Arc::new(|data, update, _, _| {
                    if data.test_data.is_none() {
                        let token = Arc::new(());
                        update
                            .attributes
                            .get::<mpsc::Sender<Child>>()
                            .unwrap()
                            .send(Child {
                                scheduler: data.lb_policy_options.work_scheduler.clone(),
                                lifetime: Arc::downgrade(&token),
                            })
                            .unwrap();
                        data.test_data = Some(Box::new(token));
                    }
                    Ok(())
                })),
                work: Some(Arc::new(|_, data, controller| {
                    controller.update_picker(data.unwrap().downcast().unwrap());
                })),
                ..Default::default()
            },
        )
    });
}

#[derive(Debug)]
struct Child {
    scheduler: Arc<dyn WorkScheduler>,
    lifetime: Weak<()>,
}

impl Child {
    fn report(&self, connectivity_state: ConnectivityState, picker: impl Picker + 'static) {
        let state = LbState {
            connectivity_state,
            picker: Arc::new(picker),
        };
        self.scheduler.schedule_work(Some(WorkData::new(state)));
    }

    fn ready(&self, name: &'static str) {
        self.report(
            Ready,
            Backend {
                name,
                entered: None,
            },
        );
    }

    fn fail(&self, error: &str) {
        self.report(
            TransientFailure,
            FailingPicker {
                error: error.into(),
            },
        );
    }

    fn dropped(&self) -> bool {
        self.lifetime.upgrade().is_none()
    }
}

#[derive(Debug)]
struct Backend {
    name: &'static str,
    entered: Option<mpsc::Sender<mpsc::Sender<()>>>,
}

impl Picker for Backend {
    fn pick(&self, _: PickOptions<'_>) -> PickResult {
        if let Some(entered) = &self.entered {
            let (resume, wait) = mpsc::channel();
            entered.send(resume).unwrap();
            // A failing test drops the sender. Bound the wait as well, so a
            // regression that holds a lock across pick cannot hang the suite.
            wait.recv_timeout(TIMEOUT).unwrap();
        }
        let mut metadata = MetadataMap::new();
        metadata.insert("x-child", "kept".parse().unwrap());
        PickResult::Pick(Pick {
            subchannel: Arc::new(TestSubchannel::new(
                test_address(self.name),
                mpsc::channel().0,
            )),
            metadata,
            on_complete: Some(Box::new(|_| {})),
        })
    }
}
