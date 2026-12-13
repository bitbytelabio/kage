//! API clients for pentesting schema-driven and binary APIs.
//!
//! - [`http`]: a small HTTP/1.1 and HTTP/2 client that keeps trailers and binary bodies.
//! - [`grpc`]: gRPC, gRPC-Web and Connect calls, server reflection, descriptor-set schemas,
//!   decoded views of recorded gRPC, protobuf and msgpack bodies.
//! - [`graphql`]: request building, introspection, engine fingerprinting and
//!   suggestion-based schema recovery.
#![forbid(unsafe_code)]

pub mod graphql;
pub mod grpc;
pub mod http;
