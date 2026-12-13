//! gRPC client against a real tonic server (reflection v1/v1alpha behind tonic-web).

use std::net::SocketAddr;
use std::time::Duration;

use kage_api::grpc::frame::Compression;
use kage_api::grpc::reflection::{Reflector, reflection_symbol};
use kage_api::grpc::{Wire, call, schema};
use kage_api::http::{ClientConfig, Connection};
use kage_hook::protobuf;
use serde_json::json;
use tonic::transport::Server;
use tonic::transport::server::TcpIncoming;

const TIMEOUT: Duration = Duration::from_secs(10);
const METHOD: &str = "grpc.reflection.v1.ServerReflection/ServerReflectionInfo";

async fn start_server() -> SocketAddr {
    let v1 = tonic_reflection::server::Builder::configure()
        .register_encoded_file_descriptor_set(tonic_reflection::pb::v1::FILE_DESCRIPTOR_SET)
        .build_v1()
        .expect("build v1 reflection");
    let v1alpha = tonic_reflection::server::Builder::configure()
        .register_encoded_file_descriptor_set(tonic_reflection::pb::v1::FILE_DESCRIPTOR_SET)
        .build_v1alpha()
        .expect("build v1alpha reflection");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        Server::builder()
            .accept_http1(true)
            .layer(tonic_web::GrpcWebLayer::new())
            .add_service(v1)
            .add_service(v1alpha)
            .serve_with_incoming(TcpIncoming::from(listener))
            .await
            .expect("tonic server");
    });
    addr
}

async fn connect(addr: SocketAddr, wire: Wire) -> (String, Connection) {
    let base = format!("http://{addr}");
    let cfg = ClientConfig {
        timeout: TIMEOUT,
        ..ClientConfig::default()
    };
    let conn = Connection::open(&cfg, &base, wire.http_version())
        .await
        .expect("connect");
    (base, conn)
}

#[tokio::test]
async fn reflection_list_describe_and_calls() {
    let addr = start_server().await;
    let (base, mut conn) = connect(addr, Wire::Grpc).await;

    // (a) list
    let mut refl = Reflector::new(&base, Wire::Grpc, &[], TIMEOUT);
    let services = refl.list_services(&mut conn).await.expect("list services");
    assert!(
        services
            .iter()
            .any(|s| s == "grpc.reflection.v1.ServerReflection"),
        "{services:?}"
    );

    // (b) describe
    let pool = refl
        .pool_for_symbols(
            &mut conn,
            &["grpc.reflection.v1.ServerReflection".to_owned()],
        )
        .await
        .expect("pool");
    let proto = schema::render(&pool, "grpc.reflection.v1.ServerReflection").expect("render");
    assert!(
        proto.contains("rpc ServerReflectionInfo(stream "),
        "{proto}"
    );
    assert!(
        proto.contains("message grpc.reflection.v1.ServerReflectionRequest {"),
        "{proto}"
    );

    // (b2) a `pkg.Svc/Method` symbol resolves through its service and renders that method
    let method_pool = refl
        .pool_for_symbols(&mut conn, &[reflection_symbol(METHOD).to_owned()])
        .await
        .expect("method pool");
    let proto = schema::render(&method_pool, METHOD).expect("render method");
    assert!(
        proto.contains("rpc ServerReflectionInfo(stream "),
        "{proto}"
    );

    // (c) schema call
    let method = schema::method(&pool, METHOD).expect("method");
    let req = schema::encode_json(
        &pool,
        method.input().full_name(),
        &json!({"listServices": ""}),
    )
    .expect("encode");
    let res = call(
        &mut conn,
        &base,
        Wire::Grpc,
        METHOD,
        &[],
        &[req],
        TIMEOUT,
        Compression::Identity,
    )
    .await
    .expect("call");
    assert_eq!(res.grpc_status, Some(0), "{res:?}");
    let decoded =
        schema::decode_json(&pool, method.output().full_name(), &res.messages[0]).expect("decode");
    let names: Vec<&str> = decoded["listServicesResponse"]["service"]
        .as_array()
        .expect("service list")
        .iter()
        .filter_map(|s| s["name"].as_str())
        .collect();
    assert_eq!(names, services, "{decoded}");

    // (d) raw call
    let raw = protobuf::encode(&json!({"7": ""})).expect("raw encode");
    let res = call(
        &mut conn,
        &base,
        Wire::Grpc,
        METHOD,
        &[],
        std::slice::from_ref(&raw),
        TIMEOUT,
        Compression::Identity,
    )
    .await
    .expect("raw call");
    let decoded = protobuf::decode(&res.messages[0]).expect("raw decode");
    assert!(decoded.get("6").is_some(), "{decoded}");

    // (f) unknown method
    let res = call(
        &mut conn,
        &base,
        Wire::Grpc,
        "/no.Such/Method",
        &[],
        std::slice::from_ref(&raw),
        TIMEOUT,
        Compression::Identity,
    )
    .await
    .expect("unknown call");
    assert_eq!(res.grpc_status, Some(12), "{res:?}");

    // (e) gRPC-Web and gRPC-Web-text
    for wire in [Wire::GrpcWeb, Wire::GrpcWebText] {
        let (base, mut conn) = connect(addr, wire).await;
        let res = call(
            &mut conn,
            &base,
            wire,
            METHOD,
            &[],
            std::slice::from_ref(&raw),
            TIMEOUT,
            Compression::Identity,
        )
        .await
        .expect("grpc-web call");
        assert_eq!(res.grpc_status, Some(0), "{wire:?}: {res:?}");
        let decoded = protobuf::decode(&res.messages[0]).expect("decode");
        assert!(decoded.get("6").is_some(), "{wire:?}: {decoded}");
        assert!(
            res.trailers
                .iter()
                .any(|(k, v)| k == "grpc-status" && v == "0"),
            "{wire:?}: {:?}",
            res.trailers
        );
    }
}

#[tokio::test]
async fn reflection_gate_runs_once_per_rpc() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let addr = start_server().await;
    let (base, mut conn) = connect(addr, Wire::Grpc).await;
    let count = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&count);
    let mut refl = Reflector::new(&base, Wire::Grpc, &[], TIMEOUT).on_call(Box::new(move || {
        c.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }));
    let services = refl.list_services(&mut conn).await.expect("list services");
    refl.pool_for_symbols(&mut conn, &services[..1])
        .await
        .expect("describe");
    let n = count.load(Ordering::SeqCst);
    assert_eq!(n, refl.calls.len());
    assert!(n >= 2, "{n}");

    // A failing gate stops the session before any RPC.
    let mut refl = Reflector::new(&base, Wire::Grpc, &[], TIMEOUT)
        .on_call(Box::new(|| Box::pin(async { Err("stop".to_owned()) })));
    let err = refl.list_services(&mut conn).await.expect_err("gated");
    assert!(err.contains("stop"), "{err}");
    assert!(refl.calls.is_empty());
}

#[tokio::test]
async fn call_json_encodes_with_reflection_and_decodes_replies() {
    let addr = start_server().await;
    let (base, mut conn) = connect(addr, Wire::Grpc).await;
    let mut refl = Reflector::new(&base, Wire::Grpc, &[], TIMEOUT);
    let pool = refl
        .pool_for_symbols(&mut conn, &[reflection_symbol(METHOD).to_owned()])
        .await
        .expect("reflection");
    let done = kage_api::grpc::call_json(
        &mut conn,
        &base,
        Wire::Grpc,
        METHOD,
        &[],
        TIMEOUT,
        Some(&pool),
        &json!({"listServices": ""}),
        Compression::Identity,
    )
    .await
    .expect("call");
    assert_eq!(done.view["grpc_status"], 0, "{}", done.view);
    let services = done.view["messages"][0].to_string();
    assert!(
        services.contains("grpc.reflection.v1.ServerReflection"),
        "{services}"
    );
    assert!(!done.result.request.body.is_empty() && !done.result.response_body.is_empty());
    // Schema-less: field 7 is list_services.
    let raw = kage_api::grpc::call_json(
        &mut conn,
        &base,
        Wire::Grpc,
        METHOD,
        &[],
        TIMEOUT,
        None,
        &json!({"7": ""}),
        Compression::Identity,
    )
    .await
    .expect("raw call");
    assert_eq!(raw.view["grpc_status"], 0, "{}", raw.view);
}

#[tokio::test]
async fn compressed_calls_round_trip() {
    use tonic::codec::CompressionEncoding;
    let v1 = tonic_reflection::server::Builder::configure()
        .register_encoded_file_descriptor_set(tonic_reflection::pb::v1::FILE_DESCRIPTOR_SET)
        .build_v1()
        .expect("build v1 reflection")
        .send_compressed(CompressionEncoding::Gzip)
        .accept_compressed(CompressionEncoding::Gzip);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        Server::builder()
            .add_service(v1)
            .serve_with_incoming(TcpIncoming::from(listener))
            .await
            .expect("tonic server");
    });
    let (base, mut conn) = connect(addr, Wire::Grpc).await;
    let mut refl = Reflector::new(&base, Wire::Grpc, &[], TIMEOUT);
    let pool = refl
        .pool_for_symbols(&mut conn, &[reflection_symbol(METHOD).to_owned()])
        .await
        .expect("reflection over a compressing server");
    let done = kage_api::grpc::call_json(
        &mut conn,
        &base,
        Wire::Grpc,
        METHOD,
        &[],
        TIMEOUT,
        Some(&pool),
        &json!({"listServices": ""}),
        Compression::Gzip,
    )
    .await
    .expect("compressed call");
    assert!(
        done.result
            .request
            .headers
            .iter()
            .any(|(k, v)| k == "grpc-encoding" && v == "gzip"),
        "{:?}",
        done.result.request.headers
    );
    assert_eq!(
        done.result.request.body[0], 1,
        "request frame is compressed"
    );
    assert_eq!(
        kage_api::grpc::first(&done.result.headers, "grpc-encoding"),
        Some("gzip"),
        "the server answers compressed"
    );
    assert_eq!(done.result.decode_error, None);
    assert_eq!(done.view["grpc_status"], 0, "{}", done.view);
    assert!(
        done.view["messages"][0]
            .to_string()
            .contains("grpc.reflection.v1.ServerReflection"),
        "{}",
        done.view
    );
}

#[test]
fn service_list_reads_a_descriptor_set_offline() {
    let pool = schema::pool_from_file(tonic_reflection::pb::v1::FILE_DESCRIPTOR_SET)
        .expect("descriptor set");
    let services = schema::service_list(&pool, 50);
    let (_, methods) = services
        .iter()
        .find(|(name, _)| name == "grpc.reflection.v1.ServerReflection")
        .expect("the reflection service is listed");
    assert_eq!(
        methods,
        &["grpc.reflection.v1.ServerReflection/ServerReflectionInfo"]
    );
}
