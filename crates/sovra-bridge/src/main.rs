//! User-side bridge and executor CLI.
//!
//! Joins only the groups it is authorized for, as its own MLS leaf, one bridge
//! per persona. Decrypts locally and calls local agents through their official
//! CLI/SDK. As an executor it verifies signed task contracts, claims a lease,
//! and gets short-lived tokens from the group's task broker
//! (docs/adr/0007).

fn main() {
    eprintln!("sovra-bridge: not implemented yet (design phase)");
    std::process::exit(1);
}
