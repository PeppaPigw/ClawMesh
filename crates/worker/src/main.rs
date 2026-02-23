// SPDX-License-Identifier: MIT

#[tokio::main]
async fn main() {
    if let Some(arg) = std::env::args().nth(1)
        && matches!(arg.as_str(), "--version" | "-V")
    {
        println!("clawmesh-worker {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    if let Err(err) = clawmesh_worker::run().await {
        eprintln!("{err}");
        std::process::exit(1);
    }
}
