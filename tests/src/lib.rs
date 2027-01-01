//! Anchor library for `cp-integration-tests` workspace crate.

pub fn _workspace_test_deps_anchor() {
    let _ = std::mem::size_of::<cloudpilot::runtime::RuntimeConfig>();
    let _ = std::mem::size_of::<cp_sim::SimClock>();
}
