//! `kage intruder`: run a Turbo Intruder-style Rhai attack script.

use std::path::Path;
use std::sync::Arc;

use kage_intruder::{RunConfig, TableRow, TableSink};
use kage_proxy::{Traffic, TrafficOptions};

#[derive(clap::Args)]
pub(crate) struct IntruderArgs {
    /// Run the bundled example NAME instead of a script file; the arguments then start at REQUEST.
    #[arg(long, value_name = "NAME")]
    example: Option<String>,
    /// SCRIPT (a Rhai file; omitted with --example), REQUEST (raw HTTP/1 request file; needs ENDPOINT), ENDPOINT (e.g. https://example.com:443), BASE_INPUT (target.base_input).
    #[arg(value_name = "ARGS")]
    args: Vec<String>,
    /// Print table rows as JSON lines instead of the text table.
    #[arg(long)]
    json: bool,
    /// Also store every table.add'ed exchange in the --data capture store.
    #[arg(long)]
    record: bool,
}

type CliResult = Result<(), Box<dyn std::error::Error>>;

impl IntruderArgs {
    /// Whether the run records into the capture store (and so needs `--data`).
    pub(crate) fn records(&self) -> bool {
        self.record
    }
}

pub(crate) async fn run(data: &Path, args: IntruderArgs) -> CliResult {
    let mut positionals = args.args.into_iter();
    let script = match &args.example {
        Some(name) => kage_intruder::example(name)?.to_owned(),
        None => {
            let path = positionals
                .next()
                .ok_or("a SCRIPT file or --example NAME is required")?;
            std::fs::read_to_string(&path).map_err(|e| format!("read script {path}: {e}"))?
        }
    };
    let rest: Vec<String> = positionals.collect();
    if rest.len() > 3 {
        return Err("too many arguments".into());
    }
    let mut rest = rest.into_iter();
    let request_path = rest.next();
    let endpoint = rest.next();
    let base_input = rest.next().unwrap_or_default();
    let request = match (&request_path, &endpoint) {
        (Some(_), None) => return Err("REQUEST needs ENDPOINT".into()),
        (Some(path), Some(_)) => {
            std::fs::read(path).map_err(|e| format!("read request {path}: {e}"))?
        }
        (None, _) => Vec::new(),
    };
    let traffic = if args.record {
        Some(Traffic::open(data, TrafficOptions::new("127.0.0.1:0"))?)
    } else {
        None
    };
    let on_table_add = traffic.clone().map(|tr| -> TableSink {
        Arc::new(move |row: &TableRow| {
            let Some(ex) = row.to_external() else { return };
            if let Err(err) = tr.record_external(ex) {
                eprintln!("kage: record: {err}");
            }
        })
    });
    let cfg = RunConfig {
        script,
        request,
        endpoint: endpoint.unwrap_or_default(),
        base_input,
        on_table_add,
        ..RunConfig::default()
    };
    let rt = tokio::runtime::Handle::current();
    let outcome = tokio::task::spawn_blocking(move || kage_intruder::run(cfg, rt)).await?;
    if let Some(tr) = &traffic {
        tr.close()?;
    }
    let outcome = outcome?;
    print_rows(&outcome.rows, args.json)?;
    match outcome.script_error {
        Some(err) => Err(err.into()),
        None => Ok(()),
    }
}

fn print_rows(rows: &[TableRow], json: bool) -> CliResult {
    if json {
        for row in rows {
            println!("{}", serde_json::to_string(row)?);
        }
        return Ok(());
    }
    println!("ID | Word | Status | Wordcount | Length | TTFB | TTLB");
    for (i, row) in rows.iter().enumerate() {
        println!(
            "{} | {} | {} | {} | {} | {} | {}",
            i + 1,
            row.words.join("/"),
            row.status,
            row.word_count,
            row.length,
            row.ttfb_us,
            row.ttlb_us
        );
    }
    Ok(())
}
