//! `kage skill install`: the bundled agent skill plus its generated references.

use std::path::PathBuf;

use kage_rpc::{RpcError, exit};
use serde_json::json;

use crate::output::{self, Fmt};

const SKILL_MD: &str = include_str!("../../../skills/kage/SKILL.md");

#[derive(clap::Subcommand)]
pub(crate) enum SkillCmd {
    /// Write skills/kage/{SKILL.md, references/api.md, references/examples/*.rhai}.
    Install {
        /// omp (~/.omp/agent/skills), claude (~/.claude/skills) or agents (~/.agents/skills).
        #[arg(long, value_enum, default_value_t = Target::Omp)]
        target: Target,
        /// Skills root to write into instead of the target's default.
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Print SKILL.md.
    Show,
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub(crate) enum Target {
    Omp,
    Claude,
    Agents,
}

fn io(e: std::io::Error) -> RpcError {
    RpcError::new("io", e.to_string(), exit::RUNTIME)
}

pub(crate) fn run(fmt: Fmt, cmd: SkillCmd) -> Result<u8, RpcError> {
    match cmd {
        SkillCmd::Show => {
            output::text(SKILL_MD);
            Ok(exit::OK)
        }
        SkillCmd::Install { target, dir } => {
            let root = match dir {
                Some(d) => d,
                None => {
                    let home = std::env::var_os("HOME").map(PathBuf::from).ok_or_else(|| {
                        RpcError::new("usage", "HOME is unset; pass --dir", exit::USAGE)
                    })?;
                    match target {
                        Target::Omp => home.join(".omp/agent/skills"),
                        Target::Claude => home.join(".claude/skills"),
                        Target::Agents => home.join(".agents/skills"),
                    }
                }
            };
            let skill = root.join("kage");
            let ex_dir = skill.join("references/examples");
            std::fs::create_dir_all(&ex_dir).map_err(io)?;
            std::fs::write(skill.join("SKILL.md"), SKILL_MD).map_err(io)?;
            std::fs::write(skill.join("references/api.md"), kage_daemon::api_dump()).map_err(io)?;
            let mut n = 0;
            for (name, text) in kage_daemon::examples() {
                if let Some(file) = name.strip_prefix("recipe/") {
                    std::fs::write(ex_dir.join(file), text).map_err(io)?;
                    n += 1;
                }
            }
            output::value(fmt, &json!({"installed": skill, "examples": n}));
            Ok(exit::OK)
        }
    }
}
