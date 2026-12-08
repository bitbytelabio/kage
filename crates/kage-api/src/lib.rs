//! API clients for pentesting schema-driven and binary APIs.
//!
//! - [`http`]: a small HTTP/1.1 and HTTP/2 client that keeps trailers and binary bodies.
//! - [`protobuf`]: a schema-less protobuf codec over a JSON grammar keyed by field number.
//! - [`grpc`]: gRPC, gRPC-Web and Connect calls, server reflection, descriptor-set schemas.
//! - [`graphql`]: request building, introspection, engine fingerprinting and
//!   suggestion-based schema recovery.
#![forbid(unsafe_code)]

pub mod graphql;
pub mod grpc;
pub mod http;
pub mod protobuf;
