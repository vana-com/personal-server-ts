//! One program for both roles, and process 1 of the sandbox. It never returns: if
//! it ends, the kernel stops and the sandbox with it.

#[cfg(target_os = "linux")]
fn main() {
    if let Err(why) = linux::run() {
        keeper::keeper::log("stopped", &why.name());
        std::process::exit(1);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("the keeper runs on Linux only");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
mod linux {
    use keeper::attest::{measure_and_lock, measurement, Clock, IMAGE_PCR, ROLE_PCR};
    use keeper::channel::SocketDir;
    use keeper::handoff::{Me, FRONT};
    use keeper::keeper::{Keeper, PERSON_PORT};
    use keeper::wire::Refusal;
    use keeper::{boot, spawn};
    use std::io::Write;
    use std::net::{SocketAddr, TcpListener};
    use std::sync::Arc;
    use std::time::Duration;

    #[cfg(not(feature = "fake-nsm"))]
    fn device() -> Arc<dyn keeper::attest::Nsm> {
        Arc::new(keeper::attest::Device)
    }
    #[cfg(not(feature = "fake-nsm"))]
    use boot::{boot, RUN_DIR};
    #[cfg(feature = "fake-nsm")]
    use keeper::testing::{boot, device, RUN_DIR};

    /// The host may send people here now. Closes its stream.
    fn tell(mut host: impl Write) -> Result<(), Refusal> {
        Ok(host.write_all(b"ok\n")?)
    }

    pub fn run() -> Result<(), Refusal> {
        let clock = Clock::default();
        let (settings, line, host) = boot(&clock)?;
        let nsm = device();
        // From here on every document says which role this is.
        measure_and_lock(&*nsm, ROLE_PCR, line.role.as_bytes())?;
        let image = measurement(&*nsm, IMAGE_PCR)?;
        let sockets = SocketDir {
            path: format!("{RUN_DIR}/keeper-{}", line.address).into(),
            group: settings.node_user,
        };
        let api = sockets.path.join("api");
        let me = Me { nsm, image, clock };
        let keeper = Keeper::new(me, line.role, settings.clone(), sockets);
        let keeper = Arc::new(keeper);
        keeper.serve_api()?;

        let control = SocketAddr::from((line.host, settings.host_port));
        let worker = keeper.clone();
        if line.role == FRONT {
            spawn("seed", move || worker.fetch_seed(control));
        } else {
            let listener = TcpListener::bind((line.address, PERSON_PORT))?;
            spawn("person", move || worker.serve_person(listener));
        }
        spawn("clock", move || loop {
            std::thread::sleep(Duration::from_secs(60));
            keeper.check_clock();
        });

        let node = boot::start_node(&settings, line.role, &api.to_string_lossy(), control)?;
        #[cfg(all(feature = "measure", not(feature = "fake-nsm")))]
        {
            let mut host = host;
            tell(&mut host)?;
            spawn("measure", move || {
                let _ = keeper::measure::sample(host);
            });
        }
        #[cfg(any(not(feature = "measure"), feature = "fake-nsm"))]
        tell(host)?;
        boot::wait_for(node)?;
        #[cfg(feature = "fake-nsm")]
        return Ok(());
        #[cfg(not(feature = "fake-nsm"))]
        // SAFETY: process 1 powers off only its own guest after Node exits cleanly.
        unsafe {
            libc::reboot(libc::RB_POWER_OFF);
        }
        #[cfg(not(feature = "fake-nsm"))]
        Err(Refusal::Failed)
    }
}
