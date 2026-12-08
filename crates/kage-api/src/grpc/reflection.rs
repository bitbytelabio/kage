//! gRPC server reflection client (`grpc.reflection.v1`, falling back to `v1alpha`).

use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

use prost::Message;
use prost_reflect::DescriptorPool;
use prost_types::FileDescriptorProto;

use super::{CallResult, Wire, call, status_name};
use crate::http::Connection;

const V1: &str = "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo";
const V1ALPHA: &str = "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo";
const MAX_FILES: usize = 64;
/// Reflection calls kept for recording; a hostile server cannot grow this without bound.
const MAX_KEPT_CALLS: usize = 64;

#[derive(Clone, PartialEq, Message)]
struct ServerReflectionRequest {
    #[prost(string, tag = "1")]
    host: String,
    #[prost(oneof = "MessageRequest", tags = "3, 4, 7")]
    message_request: Option<MessageRequest>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
enum MessageRequest {
    #[prost(string, tag = "3")]
    FileByFilename(String),
    #[prost(string, tag = "4")]
    FileContainingSymbol(String),
    #[prost(string, tag = "7")]
    ListServices(String),
}

#[derive(Clone, PartialEq, Message)]
struct ServerReflectionResponse {
    #[prost(oneof = "MessageResponse", tags = "4, 6, 7")]
    message_response: Option<MessageResponse>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
#[allow(clippy::enum_variant_names)]
enum MessageResponse {
    #[prost(message, tag = "4")]
    FileDescriptorResponse(FileDescriptorResponse),
    #[prost(message, tag = "6")]
    ListServicesResponse(ListServiceResponse),
    #[prost(message, tag = "7")]
    ErrorResponse(ErrorResponse),
}

#[derive(Clone, PartialEq, Message)]
struct FileDescriptorResponse {
    #[prost(bytes = "vec", repeated, tag = "1")]
    file_descriptor_proto: Vec<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
struct ListServiceResponse {
    #[prost(message, repeated, tag = "1")]
    service: Vec<ServiceResponse>,
}

#[derive(Clone, PartialEq, Message)]
struct ServiceResponse {
    #[prost(string, tag = "1")]
    name: String,
}

#[derive(Clone, PartialEq, Message)]
struct ErrorResponse {
    #[prost(int32, tag = "1")]
    error_code: i32,
    #[prost(string, tag = "2")]
    error_message: String,
}

/// Reflection session against one endpoint; every HTTP exchange it made is kept in `calls`.
pub struct Reflector {
    base_url: String,
    wire: Wire,
    metadata: Vec<(String, String)>,
    timeout: Duration,
    /// Reflection path that answered; `None` until the first call.
    path: Option<&'static str>,
    pub calls: Vec<CallResult>,
}

impl Reflector {
    pub fn new(
        base_url: &str,
        wire: Wire,
        metadata: &[(String, String)],
        timeout: Duration,
    ) -> Self {
        Self {
            base_url: base_url.to_owned(),
            wire,
            metadata: metadata.to_vec(),
            timeout,
            path: None,
            calls: Vec::new(),
        }
    }

    /// One request on its own (half-closed) stream; tries v1, then v1alpha on UNIMPLEMENTED.
    async fn ask(
        &mut self,
        conn: &mut Connection,
        req: MessageRequest,
    ) -> Result<MessageResponse, String> {
        let body = ServerReflectionRequest {
            host: String::new(),
            message_request: Some(req),
        }
        .encode_to_vec();
        let paths = match self.path {
            Some(p) => vec![p],
            None => vec![V1, V1ALPHA],
        };
        for path in paths {
            let res = call(
                conn,
                &self.base_url,
                self.wire,
                path,
                &self.metadata,
                std::slice::from_ref(&body),
                self.timeout,
            )
            .await?;
            let outcome = match res.grpc_status {
                Some(0) => {
                    self.path = Some(path);
                    Some(parse_response(res.messages.first()))
                }
                Some(12) => None,
                other => {
                    let code = other.unwrap_or(2);
                    let detail = res
                        .decode_error
                        .as_ref()
                        .map(|e| format!(" ({e})"))
                        .unwrap_or_default();
                    Some(Err(format!(
                        "reflection call failed: grpc-status {code} {} {}{detail}",
                        status_name(code),
                        res.grpc_message
                    )))
                }
            };
            if self.calls.len() < MAX_KEPT_CALLS {
                self.calls.push(res);
            }
            if let Some(outcome) = outcome {
                return outcome;
            }
        }
        Err("server reflection is not available (UNIMPLEMENTED)".into())
    }

    /// Full names of the services the server lists.
    pub async fn list_services(&mut self, conn: &mut Connection) -> Result<Vec<String>, String> {
        match self
            .ask(conn, MessageRequest::ListServices(String::new()))
            .await?
        {
            MessageResponse::ListServicesResponse(l) => {
                Ok(l.service.into_iter().map(|s| s.name).collect())
            }
            _ => Err("unexpected reflection response to list_services".into()),
        }
    }

    /// Builds a pool holding the files that define `symbols` and all their dependencies.
    pub async fn pool_for_symbols(
        &mut self,
        conn: &mut Connection,
        symbols: &[String],
    ) -> Result<DescriptorPool, String> {
        let mut files: BTreeMap<String, FileDescriptorProto> = BTreeMap::new();
        for sym in symbols {
            let resp = self
                .ask(conn, MessageRequest::FileContainingSymbol(sym.clone()))
                .await?;
            add_files(&mut files, resp)?;
        }
        let global = DescriptorPool::global();
        let mut asked = HashSet::new();
        loop {
            let missing: Vec<String> = files
                .values()
                .flat_map(|f| f.dependency.iter())
                .filter(|d| !files.contains_key(*d))
                .cloned()
                .collect();
            let Some(dep) = missing.into_iter().find(|d| !asked.contains(d)) else {
                break;
            };
            if asked.len() > MAX_FILES {
                return Err("too many descriptor requests".into());
            }
            asked.insert(dep.clone());
            if let Some(f) = global
                .get_file_by_name(&dep)
                .filter(|_| dep.starts_with("google/protobuf/"))
            {
                files.insert(dep, f.file_descriptor_proto().clone());
                continue;
            }
            let resp = self.ask(conn, MessageRequest::FileByFilename(dep)).await?;
            add_files(&mut files, resp)?;
        }
        build_pool(files.into_values().collect())
    }
}

fn parse_response(msg: Option<&Vec<u8>>) -> Result<MessageResponse, String> {
    let msg = msg.ok_or("reflection returned no message")?;
    let resp = ServerReflectionResponse::decode(msg.as_slice())
        .map_err(|e| format!("invalid reflection response: {e}"))?;
    match resp.message_response {
        Some(MessageResponse::ErrorResponse(e)) => Err(format!(
            "reflection error {}: {}",
            e.error_code, e.error_message
        )),
        Some(r) => Ok(r),
        None => Err("empty reflection response".into()),
    }
}

fn add_files(
    files: &mut BTreeMap<String, FileDescriptorProto>,
    resp: MessageResponse,
) -> Result<(), String> {
    let MessageResponse::FileDescriptorResponse(fd) = resp else {
        return Err("unexpected reflection response (expected file descriptors)".into());
    };
    for raw in fd.file_descriptor_proto {
        let f = FileDescriptorProto::decode(raw.as_slice())
            .map_err(|e| format!("invalid FileDescriptorProto: {e}"))?;
        files.entry(f.name().to_owned()).or_insert(f);
        if files.len() > MAX_FILES {
            return Err("too many descriptor files".into());
        }
    }
    Ok(())
}

/// Builds a pool from `files` in dependency order; missing `google/protobuf/*` files come from
/// the well-known types bundled with prost-reflect.
pub fn build_pool(files: Vec<FileDescriptorProto>) -> Result<DescriptorPool, String> {
    let by_name: BTreeMap<String, FileDescriptorProto> = files
        .into_iter()
        .map(|f| (f.name().to_owned(), f))
        .collect();
    let global = DescriptorPool::global();
    // Depth-first topological order.
    let mut ordered = Vec::with_capacity(by_name.len());
    let mut done = HashSet::new();
    let names: Vec<String> = by_name.keys().cloned().collect();
    for name in names {
        visit(&name, &by_name, &global, &mut done, &mut ordered, 0)?;
    }
    let mut pool = DescriptorPool::new();
    pool.add_file_descriptor_protos(ordered)
        .map_err(|e| format!("invalid descriptors: {e}"))?;
    Ok(pool)
}

fn visit(
    name: &str,
    by_name: &BTreeMap<String, FileDescriptorProto>,
    global: &DescriptorPool,
    done: &mut HashSet<String>,
    ordered: &mut Vec<FileDescriptorProto>,
    depth: usize,
) -> Result<(), String> {
    if done.contains(name) {
        return Ok(());
    }
    if depth > MAX_FILES {
        return Err("descriptor dependency cycle".into());
    }
    let file = match by_name.get(name) {
        Some(f) => f.clone(),
        None if name.starts_with("google/protobuf/") => global
            .get_file_by_name(name)
            .map(|f| f.file_descriptor_proto().clone())
            .ok_or_else(|| format!("missing dependency {name}"))?,
        None => return Err(format!("missing dependency {name}")),
    };
    for dep in &file.dependency {
        visit(dep, by_name, global, done, ordered, depth + 1)?;
    }
    done.insert(name.to_owned());
    ordered.push(file);
    Ok(())
}
