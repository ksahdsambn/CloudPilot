//! Stage E acceptance task E02 integration test suite (`VM-01`, `VM-02`, `VM-04`, `JOB-03`, `DNS-01-007..012`, `MSG-01-006`).

mod dns_authz_quota;
mod dns_dual_stack_partial_recovery;
mod dns_external_conflict_diff;
mod dns_lifecycle_sync;
mod dns_normalization_conflicts;
mod dns_templates_stack;
mod harness;
mod job03_ip_rotation;
mod msg_user_admin_toggles;
mod vm01_create_and_access;
mod vm02_instances_and_batch;
mod vm04_resources;
