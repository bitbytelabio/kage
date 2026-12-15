//! `kage completions <shell>`: completion scripts for the built-in commands and the registry
//! verbs (`kage account otp add --uri …`), generated from the same descriptors as `--help`.

use std::io::{self, Write};

use clap::CommandFactory;
use clap_complete::Generator;
use kage_rpc::{RpcError, exit};

use crate::domain;

/// Shells `kage completions` writes a script for.
#[derive(Clone, Copy, clap::ValueEnum)]
pub(crate) enum Shell {
    Bash,
    Zsh,
    Fish,
    Elvish,
    Powershell,
    Nushell,
}

/// The full command tree: the built-in commands plus the registry verbs they do not shadow.
pub(crate) fn command() -> clap::Command {
    let cmd = crate::Cli::command();
    let builtins: Vec<String> = cmd
        .get_subcommands()
        .map(|c| c.get_name().to_owned())
        .collect();
    let globals: Vec<String> = cmd
        .get_arguments()
        .filter(|a| a.is_global_set())
        .filter_map(|a| a.get_long().map(str::to_owned))
        .collect();
    cmd.subcommands(domain::verb_commands(&builtins, &globals))
}

fn write(shell: Shell, out: &mut dyn Write) {
    fn gen_to(g: impl Generator, out: &mut dyn Write) {
        clap_complete::generate(g, &mut command(), "kage", out);
    }
    match shell {
        Shell::Bash => gen_to(clap_complete::Shell::Bash, out),
        Shell::Zsh => gen_to(clap_complete::Shell::Zsh, out),
        Shell::Fish => gen_to(clap_complete::Shell::Fish, out),
        Shell::Elvish => gen_to(clap_complete::Shell::Elvish, out),
        Shell::Powershell => gen_to(clap_complete::Shell::PowerShell, out),
        Shell::Nushell => gen_to(clap_complete_nushell::Nushell, out),
    }
}

/// Prints the completion script of `shell` to stdout. `clap_complete` panics on a failed
/// write, so the script is rendered first.
pub(crate) fn print(shell: Shell) -> Result<u8, RpcError> {
    let mut script = Vec::new();
    write(shell, &mut script);
    let mut out = io::stdout().lock();
    match out.write_all(&script).and_then(|()| out.flush()) {
        // A reader that stops early (`kage completions fish | grep -q otp`) is not an error.
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(RpcError::new(
            "runtime",
            format!("write the completion script: {e}"),
            exit::RUNTIME,
        )),
        _ => Ok(exit::OK),
    }
}

#[cfg(test)]
mod tests {
    use clap::ValueEnum;

    use super::*;

    #[test]
    fn command_is_valid() {
        command().debug_assert();
    }

    #[test]
    fn registry_verbs_nest() {
        let cmd = command();
        assert!(
            cmd.find_subcommand("account")
                .and_then(|c| c.find_subcommand("otp"))
                .and_then(|c| c.find_subcommand("add"))
                .is_some(),
            "account.otp_add completes as `account otp add`"
        );
        assert!(cmd.find_subcommand("send").is_some());
    }

    #[test]
    fn every_shell_generates() {
        for shell in Shell::value_variants() {
            let mut out = Vec::new();
            write(*shell, &mut out);
            let text = String::from_utf8(out).expect("utf-8 script");
            assert!(text.contains("kage"), "{text}");
        }
    }
}
