//! `kage skill install`: the bundled agent skill, its references and the generated API reference.

use std::path::PathBuf;

use kage_rpc::{RpcError, exit};
use serde_json::json;

use crate::output::{self, Fmt};

const SKILL_MD: &str = include_str!("../../../skills/kage/SKILL.md");

/// `references/<name>.md`.
const REFERENCES: [(&str, &str); 5] = [
    (
        "proxy",
        include_str!("../../../skills/kage/references/proxy.md"),
    ),
    (
        "traffic",
        include_str!("../../../skills/kage/references/traffic.md"),
    ),
    (
        "attack",
        include_str!("../../../skills/kage/references/attack.md"),
    ),
    (
        "identity",
        include_str!("../../../skills/kage/references/identity.md"),
    ),
    (
        "project",
        include_str!("../../../skills/kage/references/project.md"),
    ),
];

#[derive(clap::Subcommand)]
pub(crate) enum SkillCmd {
    /// Write skills/kage/{SKILL.md, references/*.md}.
    Install {
        /// omp (~/.omp/agent/skills), claude (~/.claude/skills) or agents (~/.agents/skills).
        #[arg(long, value_enum, default_value_t = Target::Omp)]
        target: Target,
        /// Skills root to write into instead of the target's default.
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Print SKILL.md, or one of its references.
    Show {
        #[arg(value_parser = REFERENCES.map(|(name, _)| name))]
        reference: Option<String>,
    },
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
        SkillCmd::Show { reference } => {
            let text = REFERENCES
                .iter()
                .find(|(name, _)| Some(*name) == reference.as_deref())
                .map_or(SKILL_MD, |(_, text)| text);
            output::text(text);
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
            let refs = skill.join("references");
            std::fs::create_dir_all(&refs).map_err(io)?;
            std::fs::write(skill.join("SKILL.md"), SKILL_MD).map_err(io)?;
            for (name, text) in REFERENCES {
                std::fs::write(refs.join(format!("{name}.md")), text).map_err(io)?;
            }
            std::fs::write(refs.join("api.md"), kage_daemon::api_dump()).map_err(io)?;
            output::value(fmt, &json!({"installed": skill}));
            Ok(exit::OK)
        }
    }
}
