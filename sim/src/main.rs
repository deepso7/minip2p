mod gossipsub;
mod nat;
mod swarm;

fn main() {
    let tests: Vec<Box<dyn tear_host::ErasedTest>> = vec![
        Box::new(gossipsub::GossipsubTest),
        Box::new(nat::NatTest),
        Box::new(swarm::SwarmTest),
    ];
    if let Err(err) = tear_host::serve_tests(tests) {
        eprintln!("minip2p-sim host error: {err}");
        std::process::exit(1);
    }
}
