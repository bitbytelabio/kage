//! `kage intruder`: run a Turbo Intruder-style Rhai attack script.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use kage_capture::{ExternalExchange, Traffic, TrafficOptions};
use kage_intruder::{RunConfig, TableRow, TableSink, split_message};

#[derive(clap::Args)]
pub(crate) struct IntruderArgs {
    /// Rhai script defining queue_requests(target, wordlists) and handle_response(req, interesting).
    script: PathBuf,
    /// Base request file (raw HTTP/1 request); needs ENDPOINT.
    #[arg(requires = "endpoint")]
    request: Option<PathBuf>,
    /// Target endpoint, e.g. https://example.com:443.
    endpoint: Option<String>,
    /// Value of target.base_input.
    #[arg(default_value = "")]
    base_input: String,
    /// Print table rows as JSON lines instead of the text table.
    #[arg(long)]
    json: bool,
    /// Also store every table.add'ed exchange in the --data capture store.
    #[arg(long)]
    record: bool,
}

type CliResult = Result<(), Box<dyn std::error::Error>>;

fn headers(fields: &[(&[u8], &[u8])]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (name, value) in fields {
        let name = String::from_utf8_lossy(name).to_ascii_lowercase();
        if name.is_empty() || name.starts_with(':') {
            continue;
        }
        map.insert(name, String::from_utf8_lossy(value).into_owned());
    }
    map
}

/// Turns a successful table row into an exchange for the capture store.
fn exchange(row: &TableRow) -> Option<ExternalExchange> {
    let request: Vec<u8> = row.request.chars().map(|c| c as u8).collect();
    let response: Vec<u8> = row.response.as_ref()?.chars().map(|c| c as u8).collect();
    let (start, req_headers, req_body) = split_message(&request)?;
    let start = String::from_utf8_lossy(start);
    let mut tokens = start.split(' ');
    let method = tokens.next().unwrap_or_default().to_owned();
    let target = tokens.next().unwrap_or("/");
    let url = if target.starts_with("http") {
        target.to_owned()
    } else {
        format!("{}{target}", row.endpoint)
    };
    let (resp_headers, resp_body) = match split_message(&response) {
        Some((_, h, body)) => (headers(&h), &response[body..]),
        None => (BTreeMap::new(), &response[response.len()..]),
    };
    Some(ExternalExchange {
        method,
        url,
        status: i32::try_from(row.status).unwrap_or(0),
        request_headers: headers(&req_headers),
        request_body: String::from_utf8_lossy(&request[req_body..]).into_owned(),
        response_headers: resp_headers,
        response_body: String::from_utf8_lossy(resp_body).into_owned(),
    })
}

pub(crate) async fn run(data: &Path, args: IntruderArgs) -> CliResult {
    let script = std::fs::read_to_string(&args.script)
        .map_err(|e| format!("read script {}: {e}", args.script.display()))?;
    let request = match &args.request {
        Some(path) => {
            std::fs::read(path).map_err(|e| format!("read request {}: {e}", path.display()))?
        }
        None => Vec::new(),
    };
    let traffic = if args.record {
        Some(Traffic::open(data, TrafficOptions::new("127.0.0.1:0"))?)
    } else {
        None
    };
    let on_table_add = traffic.clone().map(|tr| -> TableSink {
        Arc::new(move |row: &TableRow| {
            if row.error.is_some() {
                return;
            }
            let Some(ex) = exchange(row) else { return };
            if let Err(err) = tr.record_external(ex) {
                eprintln!("kage: record: {err}");
            }
        })
    });
    let cfg = RunConfig {
        script,
        request,
        endpoint: args.endpoint.unwrap_or_default(),
        base_input: args.base_input,
        on_table_add,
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
