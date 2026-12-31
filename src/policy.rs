use crate::config::{Config, Profile};
use bytes::Bytes;
use http::{
    header::{self, HeaderName, HeaderValue},
    HeaderMap, Request, Response, StatusCode, Version,
};
use http_body_util::Full;
use serde::Serialize;

pub const POLICY_PATH: &str = "/_https_plus/policy";
pub const HEALTH_PATH: &str = "/_https_plus/health";
pub type Body = Full<Bytes>;

#[derive(Serialize)]
pub struct PolicyReport {
    pub implementation: &'static str,
    pub profile_version: &'static str,
    pub profile: Profile,
    pub tls: &'static str,
    pub http: &'static str,
    pub early_data: bool,
    pub session_tickets: bool,
    pub client_certificate_required: bool,
}

impl PolicyReport {
    pub fn from(cfg: &Config) -> Self {
        Self {
            implementation: "https-plus",
            profile_version: "0.1",
            profile: cfg.profile,
            tls: "TLS 1.3 only",
            http: "HTTP/1.1",
            early_data: false,
            session_tickets: false,
            client_certificate_required: cfg.profile == Profile::Mutual,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Rejection {
    BadRequest,
    Host,
    Method,
    Expectation,
    TooLarge,
    Timeout,
    Upstream,
    UpstreamTimeout,
    NotFound,
}
impl Rejection {
    pub fn response(self) -> Response<Body> {
        let (status, message) = match self {
            Self::BadRequest => (StatusCode::BAD_REQUEST, "invalid request"),
            Self::Host => (StatusCode::MISDIRECTED_REQUEST, "unrecognized authority"),
            Self::Method => (StatusCode::METHOD_NOT_ALLOWED, "method not supported"),
            Self::Expectation => (StatusCode::EXPECTATION_FAILED, "expectation not supported"),
            Self::TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "request body too large"),
            Self::Timeout => (StatusCode::REQUEST_TIMEOUT, "request body timeout"),
            Self::Upstream => (StatusCode::BAD_GATEWAY, "upstream unavailable or invalid"),
            Self::UpstreamTimeout => (StatusCode::GATEWAY_TIMEOUT, "upstream timeout"),
            Self::NotFound => (StatusCode::NOT_FOUND, "not found"),
        };
        let mut response = json(status, serde_json::json!({"error": message}));
        if matches!(self, Self::Method) {
            response.headers_mut().insert(
                header::ALLOW,
                HeaderValue::from_static("GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS"),
            );
        }
        response
    }
}

pub fn json(status: StatusCode, value: serde_json::Value) -> Response<Body> {
    let mut response = Response::new(Full::new(Bytes::from(value.to_string())));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

pub fn validate_request<B>(request: &Request<B>, authority: &str) -> Result<(), Rejection> {
    if request.version() != Version::HTTP_11
        || request.uri().scheme().is_some()
        || request.uri().authority().is_some()
        || !request.uri().path().starts_with('/')
        || request.uri().path().starts_with("//")
    {
        return Err(Rejection::BadRequest);
    }
    let host_values = request.headers().get_all(header::HOST);
    let mut hosts = host_values.iter();
    let host = hosts
        .next()
        .and_then(|v| v.to_str().ok())
        .ok_or(Rejection::Host)?;
    if hosts.next().is_some() || !host.eq_ignore_ascii_case(authority) {
        return Err(Rejection::Host);
    }
    if !matches!(
        request.method().as_str(),
        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
    ) || request.headers().contains_key(header::UPGRADE)
    {
        return Err(Rejection::Method);
    }
    if request.headers().contains_key(header::EXPECT) {
        return Err(Rejection::Expectation);
    }
    if request.headers().contains_key(header::TRAILER)
        || request
            .headers()
            .get_all(header::CONTENT_LENGTH)
            .iter()
            .count()
            > 1
        || (request.headers().contains_key(header::TRANSFER_ENCODING)
            && request.headers().contains_key(header::CONTENT_LENGTH))
    {
        return Err(Rejection::BadRequest);
    }
    Ok(())
}

// RFC 9110: remove both fixed hop-by-hop fields and those named by Connection.
// A malformed Connection field is rejected, not silently passed on.
pub fn sanitize(
    headers: &mut HeaderMap,
    preserve_representation_length: bool,
) -> Result<(), Rejection> {
    let mut nominated = Vec::new();
    for value in headers.get_all(header::CONNECTION).iter() {
        for token in value
            .to_str()
            .map_err(|_| Rejection::BadRequest)?
            .split(',')
        {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            nominated
                .push(HeaderName::from_bytes(token.as_bytes()).map_err(|_| Rejection::BadRequest)?);
        }
    }
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "forwarded",
        "via",
    ] {
        headers.remove(name);
    }
    // HEAD and 304 may carry the size of the representation rather than a
    // message body. Do not restore values removed by Connection nomination.
    if preserve_representation_length {
        let lengths = headers.get_all(header::CONTENT_LENGTH);
        let mut values = lengths.iter();
        if let Some(value) = values.next() {
            let raw = value.to_str().map_err(|_| Rejection::BadRequest)?;
            if raw.is_empty()
                || !raw.bytes().all(|b| b.is_ascii_digit())
                || raw.parse::<u64>().is_err()
                || values.next().is_some()
            {
                return Err(Rejection::BadRequest);
            }
        }
    } else {
        headers.remove(header::CONTENT_LENGTH);
    }
    let spoofed: Vec<_> = headers
        .keys()
        .filter(|name| {
            name.as_str().starts_with("x-forwarded-")
                || name.as_str().starts_with("x-https-plus-")
                || name.as_str() == "x-real-ip"
        })
        .cloned()
        .collect();
    for name in spoofed {
        headers.remove(name);
    }
    Ok(())
}

pub fn secure_response(response: &mut Response<Body>, cfg: &Config) {
    let headers = response.headers_mut();
    // Validated numerical value; fail closed is unnecessary because it cannot be invalid.
    let hsts = format!("max-age={}", cfg.hsts_max_age_seconds);
    if let Ok(value) = HeaderValue::from_str(&hsts) {
        headers.insert(header::STRICT_TRANSPORT_SECURITY, value);
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert(
        "x-https-plus-profile",
        HeaderValue::from_static(match cfg.profile {
            Profile::Public => "0.1; public",
            Profile::Mutual => "0.1; mutual",
        }),
    );
    headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
    headers.remove(header::SERVER);
}

#[cfg(test)]
mod tests {
    use super::*;
    fn req(uri: &str, host: &str) -> Request<()> {
        Request::builder()
            .uri(uri)
            .header(header::HOST, host)
            .body(())
            .unwrap()
    }
    #[test]
    fn rejects_foreign_and_absolute_targets() {
        assert!(validate_request(&req("/a?q=1", "LOCALHOST:8443"), "localhost:8443").is_ok());
        assert!(validate_request(&req("/a", "elsewhere"), "localhost:8443").is_err());
        assert!(validate_request(
            &req("http://localhost:8443/a", "localhost:8443"),
            "localhost:8443"
        )
        .is_err());
        assert!(validate_request(&req("//other/a", "localhost:8443"), "localhost:8443").is_err());
    }
    #[test]
    fn rejects_duplicate_host_expect_and_tunneling() {
        let mut request = req("/a", "localhost:8443");
        request
            .headers_mut()
            .append(header::HOST, HeaderValue::from_static("localhost:8443"));
        assert!(validate_request(&request, "localhost:8443").is_err());
        let mut request = req("/a", "localhost:8443");
        request
            .headers_mut()
            .insert(header::EXPECT, HeaderValue::from_static("100-continue"));
        assert!(matches!(
            validate_request(&request, "localhost:8443"),
            Err(Rejection::Expectation)
        ));
        let request = Request::builder()
            .method("CONNECT")
            .uri("other.example:443")
            .header(header::HOST, "localhost:8443")
            .body(())
            .unwrap();
        assert!(validate_request(&request, "localhost:8443").is_err());
    }

    #[test]
    fn strips_nominated_and_spoofed_fields() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONNECTION,
            HeaderValue::from_static("keep-alive, x-private"),
        );
        for name in [
            "x-private",
            "x-forwarded-for",
            "forwarded",
            "x-https-plus-identity",
            "content-length",
            "x-real-ip",
            "proxy",
        ] {
            headers.insert(name, HeaderValue::from_static("untrusted"));
        }
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer example"),
        );
        sanitize(&mut headers, false).unwrap();
        assert_eq!(headers.len(), 1);
        assert!(headers.contains_key(header::AUTHORIZATION));
    }
    #[test]
    fn preserves_head_representation_length_only_if_not_nominated() {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("42"));
        sanitize(&mut headers, true).unwrap();
        assert_eq!(headers[header::CONTENT_LENGTH], "42");
        headers.insert(
            header::CONNECTION,
            HeaderValue::from_static("content-length"),
        );
        sanitize(&mut headers, true).unwrap();
        assert!(!headers.contains_key(header::CONTENT_LENGTH));
    }

    #[test]
    fn rejects_invalid_connection_token() {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONNECTION, HeaderValue::from_static("bad token"));
        assert!(sanitize(&mut headers, false).is_err());
    }
}
