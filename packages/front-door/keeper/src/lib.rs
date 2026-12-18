//! The keeper: holds the front door's seed, proves which image this sandbox runs,
//! hands one person's secret to one person sandbox, and encrypts what the two say.
//!
//! Read in this order: PROTOCOL.md, `wire`, `attest`, `handoff`, `channel`, `cms`,
//! `seed`, `keeper`, `boot`, `main`. `testing` is not part of a release build.

#[cfg(all(feature = "fake-nsm", not(debug_assertions)))]
compile_error!("fake-nsm trusts a public test key. It must never be in a release build.");

pub mod attest;
#[cfg(target_os = "linux")]
pub mod boot;
pub mod channel;
mod cms;
mod envelope;
#[cfg(any(target_os = "linux", test))]
mod events;
pub mod handoff;
pub mod keeper;
#[cfg(feature = "seed-maker")]
pub mod maker;
#[cfg(feature = "measure")]
pub mod measure;
pub mod seed;
#[cfg(feature = "fake-nsm")]
pub mod testing;
pub mod wire;

/// Starts a thread. If that fails there is no safe way on, so the process ends.
pub fn spawn(name: &str, work: impl FnOnce() + Send + 'static) {
    let thread = std::thread::Builder::new().name(format!("keeper-{name}"));
    if thread.stack_size(512 * 1024).spawn(work).is_err() {
        keeper::log("stopped", "failed");
        std::process::exit(1);
    }
}
