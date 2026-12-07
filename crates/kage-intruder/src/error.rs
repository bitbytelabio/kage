use rhai::ParseError;

/// Why [`run`](crate::run) could not run a script to the end.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("compile error: {message} (line {line}, column {column})")]
    Compile {
        message: String,
        line: usize,
        column: usize,
    },
    #[error("{0}")]
    MissingFunction(&'static str),
    /// A top-level statement or `decorators()` failed.
    #[error("{0}")]
    Script(String),
    #[error("{0}")]
    Endpoint(String),
    /// A `RunConfig::extra_wordlists` name is invalid or taken.
    #[error("wordlist: {0}")]
    Wordlist(String),
}

impl From<ParseError> for Error {
    fn from(err: ParseError) -> Self {
        let pos = err.position();
        Error::Compile {
            message: err.err_type().to_string(),
            line: pos.line().unwrap_or(0),
            column: pos.position().unwrap_or(0),
        }
    }
}
