//! Pure-safe CLI entrypoint for `elysian-pnr-route` (`DAB-3500`, M26).

#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

use elysian_pnr_route::{MAX_GRID_DIM, MAX_NODES, MAX_PIPS, RoutingGraph};

fn main() -> ExitCode {
    match env::args().nth(1).as_deref() {
        Some("--help" | "-h") => {
            println!("Usage: elysian-pnr-route [--self-check | --version | --help]");
            ExitCode::SUCCESS
        }
        Some("--version" | "-V") => {
            println!("elysian-pnr-route {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("--self-check") | None => match RoutingGraph::build_mesh_2d(4, 4) {
            Ok(graph) => {
                println!(
                    "elysian-pnr-route ok mesh_nodes={} max_grid_dim={MAX_GRID_DIM} max_nodes={MAX_NODES} max_pips={MAX_PIPS}",
                    graph.node_count()
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("elysian-pnr-route: mesh build failed: {err:?}");
                ExitCode::from(1)
            }
        },
        Some(other) => {
            eprintln!("elysian-pnr-route: unknown argument: {other}");
            ExitCode::from(2)
        }
    }
}
