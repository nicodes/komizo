//! Authenticated application releases and policy-constrained native execution.
pub const VERSION: &str = match option_env!("KOMIZO_VERSION") {
    Some(version) => version,
    None => "dev",
};
pub mod assets;
pub mod authority;
pub mod bootstrap;
pub mod capacity;
pub mod cgroups;
pub mod commands;
#[cfg(target_os = "linux")]
mod conntrack;
/// The host is Linux; the client only has to compile elsewhere.
#[cfg(not(target_os = "linux"))]
mod conntrack {
    use anyhow::{Result, anyhow};
    use std::{collections::BTreeSet, net::SocketAddrV4, time::Instant};

    pub(super) fn probe(_: Instant) -> Result<()> {
        Err(anyhow!("connection tracking requires the Linux host"))
    }
    pub(super) fn forget(_: &BTreeSet<SocketAddrV4>, _: Instant) -> Result<usize> {
        Err(anyhow!("connection tracking requires the Linux host"))
    }
}
pub mod controller;
pub mod daemon;
pub mod data;
pub mod engine;
pub mod evidence;
pub mod explain;
pub mod failure;
pub(crate) mod fault;
mod held_deployment;
pub mod infrastructure;
mod inspections;
pub mod jobs;
pub mod ledger;
mod maintenance_state;
pub mod model;
pub mod native;
pub mod observation;
pub mod operator;
mod present_policy;
pub mod proxy;
pub mod recovery;
pub mod registry;
pub mod render;
mod repair;
pub mod retention;
pub(crate) mod return_record;
pub mod secrets;
pub mod store;
pub mod system;
pub mod tls;
pub mod transport;
pub mod udp;
mod unfinished;
pub mod units;
pub mod validation;
mod workload_guard;

pub use model::*;
pub use validation::{canonical, document_digest, read_release};
