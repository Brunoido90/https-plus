use crate::{
    config::{self, Config},
    policy::{self, Body, PolicyReport, Rejection},
};
use anyhow::{Context, Result};
use bytes::Bytes;
use http::{
    header::{self, HeaderValue},
    Method, Request, Response, StatusCode, Version,
};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::Incoming, client::conn::http1 as client_http1, server::conn::http1 as server_http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{convert::Infallible, sync::Arc};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

pub async fn serve(cfg: Config, tls: Arc<rustls::ServerConfig>) -> Result<()> {
    let listener = TcpListener::bind(cfg.bind).await.context("bind listener")?;
    let limit = Arc::new(Semaphore::new(cfg.max_connections));
    let acceptor = TlsAcceptor::from(tls);
    let cfg = Arc::new(cfg);
    let mut tasks = JoinSet::new();
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    tracing::info!(bind = %cfg.bind, profile = ?cfg.profile, "HTTPS Plus listening");

    loop {
        tokio::select! {
            biased;
            result = &mut shutdown => { result?; break; }
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if result.is_err() { tracing::warn!("connection task failed"); }
            }
            result = listener.accept() => {
                match result {
                    Ok((stream, _)) => {
                        // Do not queue unbounded pending handshakes.
                        let Ok(permit) = limit.clone().try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let acceptor = acceptor.clone();
                        let config = cfg.clone();
                        tasks.spawn(async move {
                            let _permit = permit;
                            let _ = timeout(config::CONNECTION_TIMEOUT, connection(stream, acceptor, config)).await;
                        });
                    }
                    Err(err) => {
                        tracing::warn!(kind = ?err.kind(), "accept failed");
                        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                    }
                }
            }
        }
    }
    drop(listener);
    tracing::info!("stopping listener; draining active connections");
    if timeout(config::CONNECTION_TIMEOUT, async {
        while tasks.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    Ok(())
}

async fn shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut terminate = signal(SignalKind::terminate()).context("install SIGTERM handler")?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result.context("install/wait for CTRL-C"),
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c()
            .await
            .context("install/wait for CTRL-C")
    }
}

async fn connection(stream: TcpStream, acceptor: TlsAcceptor, cfg: Arc<Config>) {
    let Ok(Ok(tls)) = timeout(config::HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await else {
        return; // No certificate, URI, or peer identity is logged.
    };
    let service = service_fn(move |req| {
        let cfg = cfg.clone();
        async move {
            let mut response = handle(req, &cfg).await.unwrap_or_else(Rejection::response);
            policy::secure_response(&mut response, &cfg);
            tracing::info!(status = response.status().as_u16(), "request completed");
            Ok::<_, Infallible>(response)
        }
    });
    let mut builder = server_http1::Builder::new();
    builder
        .keep_alive(false)
        .timer(TokioTimer::new())
        .header_read_timeout(config::HEADER_TIMEOUT)
        .max_buf_size(config::HEADER_BUFFER_BYTES)
        .max_headers(64);
    let _ = builder.serve_connection(TokioIo::new(tls), service).await;
}

async fn handle(req: Request<Incoming>, cfg: &Config) -> Result<Response<Body>, Rejection> {
    policy::validate_request(&req, &cfg.authority)?;
    let (mut parts, incoming) = req.into_parts();

    // Validate header syntax even on locally served routes.
    policy::sanitize(&mut parts.headers, false)?;
    let collected = timeout(
        config::BODY_TIMEOUT,
        Limited::new(incoming, cfg.max_request_bytes).collect(),
    )
    .await
    .map_err(|_| Rejection::Timeout)?
    .map_err(|err| {
        if err.is::<http_body_util::LengthLimitError>() {
            Rejection::TooLarge
        } else {
            Rejection::BadRequest
        }
    })?;
    if collected.trailers().is_some() {
        return Err(Rejection::BadRequest);
    }
    let body = collected.to_bytes();
    if (parts.method == Method::GET || parts.method == Method::HEAD) && !body.is_empty() {
        return Err(Rejection::BadRequest);
    }

    let local = matches!(parts.uri.path(), policy::POLICY_PATH | policy::HEALTH_PATH)
        || (cfg.upstream.is_none() && parts.uri.path() == "/");
    if local {
        if parts.method != Method::GET && parts.method != Method::HEAD {
            let mut response = Rejection::Method.response();
            response
                .headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
            return Ok(response);
        }
        if parts.uri.path() == policy::HEALTH_PATH {
            return Ok(policy::json(
                StatusCode::OK,
                serde_json::json!({"status":"ok"}),
            ));
        }
        return Ok(policy::json(
            StatusCode::OK,
            serde_json::to_value(PolicyReport::from(cfg)).map_err(|_| Rejection::BadRequest)?,
        ));
    }

    let upstream = cfg.upstream.ok_or(Rejection::NotFound)?;
    parts.version = Version::HTTP_11;
    parts.headers.insert(
        header::HOST,
        HeaderValue::from_str(&upstream.to_string()).map_err(|_| Rejection::BadRequest)?,
    );
    parts
        .headers
        .insert("x-forwarded-proto", HeaderValue::from_static("https"));
    parts.headers.insert(
        "x-forwarded-host",
        HeaderValue::from_str(&cfg.authority).map_err(|_| Rejection::BadRequest)?,
    );
    parts
        .headers
        .insert(header::VIA, HeaderValue::from_static("1.1 https-plus"));
    parts
        .headers
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    let request = Request::from_parts(parts, Full::new(body));
    let started = std::time::Instant::now();
    let result = timeout(
        config::UPSTREAM_TIMEOUT,
        forward(upstream, request, cfg.max_response_bytes),
    )
    .await
    .unwrap_or(Err(Rejection::UpstreamTimeout));
    let elapsed_ms = started.elapsed().as_millis() as u64;
    match &result {
        Ok(response) => {
            tracing::info!(
                outcome = "response",
                status = response.status().as_u16(),
                elapsed_ms,
                "upstream request completed"
            );
        }
        Err(Rejection::UpstreamTimeout) => {
            tracing::warn!(outcome = "timeout", elapsed_ms, "upstream request failed");
        }
        Err(_) => {
            tracing::warn!(
                outcome = "unavailable_or_invalid",
                elapsed_ms,
                "upstream request failed"
            );
        }
    }
    result
}

// Own the connection driver and abort it if the caller is timed out or cancelled.
struct Driver(tokio::task::JoinHandle<()>);
impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn forward(
    upstream: std::net::SocketAddr,
    request: Request<Full<Bytes>>,
    max_bytes: usize,
) -> Result<Response<Body>, Rejection> {
    let stream = TcpStream::connect(upstream)
        .await
        .map_err(|_| Rejection::Upstream)?;
    let mut builder = client_http1::Builder::new();
    builder
        .max_buf_size(config::HEADER_BUFFER_BYTES)
        .max_headers(64);
    let (mut sender, conn) = builder
        .handshake(TokioIo::new(stream))
        .await
        .map_err(|_| Rejection::Upstream)?;
    let _driver = Driver(tokio::spawn(async move {
        let _ = conn.await;
    }));
    let is_head = request.method() == Method::HEAD;
    let response = sender
        .send_request(request)
        .await
        .map_err(|_| Rejection::Upstream)?;
    let (mut parts, incoming) = response.into_parts();
    if parts.status.is_informational()
        || parts.headers.contains_key(header::UPGRADE)
        || parts.headers.contains_key(header::TRAILER)
    {
        return Err(Rejection::Upstream);
    }
    let collected = Limited::new(incoming, max_bytes)
        .collect()
        .await
        .map_err(|_| Rejection::Upstream)?;
    if collected.trailers().is_some() {
        return Err(Rejection::Upstream);
    }
    let preserve_length = (is_head && parts.status != StatusCode::NO_CONTENT)
        || parts.status == StatusCode::NOT_MODIFIED;
    policy::sanitize(&mut parts.headers, preserve_length).map_err(|_| Rejection::Upstream)?;
    parts
        .headers
        .insert(header::VIA, HeaderValue::from_static("1.1 https-plus"));
    parts.version = Version::HTTP_11;
    Ok(Response::from_parts(parts, Full::new(collected.to_bytes())))
}
