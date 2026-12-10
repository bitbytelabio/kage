//! `kaged`: the kage daemon. Run it yourself (`kaged --data <dir>`) or let `kage` spawn a
//! managed one that exits when idle.

use std::process::ExitCode;

fn main() -> ExitCode {
    kage_daemon::cli::main()
}
