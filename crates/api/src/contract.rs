use axum::{
    Router,
    body::Body,
    extract::{MatchedPath, Request},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::{Next, from_fn},
    response::Response,
};
use http_body_util::{BodyExt, Limited};
use serde_json::{Value, json};
use std::time::Duration;
use tower::ServiceBuilder;
use tower_http::{
    request_id::{MakeRequestId, PropagateRequestIdLayer, RequestId, SetRequestIdLayer},
    sensitive_headers::{SetSensitiveRequestHeadersLayer, SetSensitiveResponseHeadersLayer},
    trace::TraceLayer,
};

#[derive(Clone, Copy)]
struct NewRequestId;

impl MakeRequestId for NewRequestId {
    fn make_request_id<B>(&mut self, _: &axum::http::Request<B>) -> Option<RequestId> {
        let value = uuid::Uuid::new_v4().simple().to_string();
        Some(RequestId::new(
            value.parse().expect("UUID is a header value"),
        ))
    }
}

pub(crate) fn with_request_diagnostics<S: Clone + Send + Sync + 'static>(
    router: Router<S>,
) -> Router<S> {
    router.layer(
        ServiceBuilder::new()
            .layer(from_fn(remove_client_request_id))
            .layer(SetSensitiveRequestHeadersLayer::new([
                header::AUTHORIZATION,
                header::COOKIE,
            ]))
            .layer(SetRequestIdLayer::x_request_id(NewRequestId))
            .layer(
                TraceLayer::new_for_http()
                    .make_span_with(|request: &Request| {
                        let route = request.extensions().get::<MatchedPath>()
                            .map_or("unmatched", MatchedPath::as_str);
                        tracing::info_span!(target: "http_contract", "http_request",
                            request_id = request.headers()["x-request-id"].to_str().unwrap_or_default(),
                            method = %request.method(), route)
                    })
                    .on_request(())
                    .on_failure(())
                    .on_response(|response: &Response, elapsed: Duration, _: &tracing::Span| {
                        tracing::info!(target: "http_contract",
                            request_id = response.headers()["x-request-id"].to_str().unwrap_or_default(),
                            status = response.status().as_u16(),
                            duration_ms = elapsed.as_millis() as u64);
                    }),
            )
            .layer(PropagateRequestIdLayer::x_request_id())
            .layer(SetSensitiveResponseHeadersLayer::new([header::SET_COOKIE]))
            .layer(from_fn(format_errors)),
    )
}

async fn remove_client_request_id(mut request: Request, next: Next) -> Response {
    request.headers_mut().remove("x-request-id");
    next.run(request).await
}

async fn format_errors(request: Request, next: Next) -> Response {
    let head = request.method() == Method::HEAD;
    let id = request.headers()["x-request-id"].clone();
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert("x-request-id", id.clone());
    let exposed = headers
        .get(header::ACCESS_CONTROL_EXPOSE_HEADERS)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if !exposed
        .split(',')
        .any(|name| name.trim().eq_ignore_ascii_case("x-request-id"))
    {
        let names = if exposed.is_empty() {
            "x-request-id".to_owned()
        } else {
            format!("{exposed}, x-request-id")
        };
        if let Ok(value) = names.parse() {
            headers.insert(header::ACCESS_CONTROL_EXPOSE_HEADERS, value);
        }
    }

    if !response.status().is_client_error() && !response.status().is_server_error() {
        return response;
    }
    let (mut parts, mut source) = response.into_parts();
    let value = tokio::time::timeout(
        Duration::from_secs(2),
        Limited::new(&mut source, 64 * 1024).collect(),
    )
    .await
    .ok()
    .and_then(std::result::Result::ok)
    .and_then(|body| serde_json::from_slice::<Value>(&body.to_bytes()).ok())
    .unwrap_or(Value::Null);
    let error = error_body(
        value,
        parts.status,
        id.to_str().expect("generated request ID is ASCII"),
    );
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.remove(header::CONTENT_ENCODING);
    parts.headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    let body = if head {
        Body::empty()
    } else {
        Body::from(error.to_string())
    };
    crate::response::retain(Response::from_parts(parts, body), source)
}

fn error_body(value: Value, status: StatusCode, id: &str) -> Value {
    let mut body = value.as_object().cloned().unwrap_or_default();
    let original = body.remove("error").unwrap_or(Value::Null);
    let mut error = original.as_object().cloned().unwrap_or_default();
    let own_code = error.get("code").and_then(error_code);
    let own_message = error.get("message").and_then(Value::as_str);
    let reason = status.canonical_reason().unwrap_or("Request failed");
    let message = if status.is_server_error() && (own_code.is_none() || own_message.is_none()) {
        reason
    } else {
        own_message
            .or_else(|| body.get("message").and_then(Value::as_str))
            .or_else(|| body.get("error_message").and_then(Value::as_str))
            .or_else(|| {
                original
                    .as_str()
                    .filter(|_| error_code(&original).is_none())
            })
            .unwrap_or(reason)
    };
    let code = own_code
        .or_else(|| error_code(&original))
        .or_else(|| body.get("code").and_then(error_code))
        .unwrap_or_else(|| default_code(status));
    let mut end = message.len().min(1024);
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    let message = json!(&message[..end]);
    let code = json!(code);
    error.insert("message".into(), message);
    error.insert("code".into(), code);
    error.insert("request_id".into(), json!(id));
    for field in ["code", "message", "error_message", "request_id"] {
        body.remove(field);
    }
    body.insert("error".into(), Value::Object(error));
    Value::Object(body)
}

fn error_code(value: &Value) -> Option<&str> {
    value.as_str().filter(|text| {
        !text.is_empty()
            && text.len() <= 64
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
    })
}

fn default_code(status: StatusCode) -> &'static str {
    match status.as_u16() {
        400 | 422 => "invalid_input",
        401 => "unauthenticated",
        403 => "forbidden",
        404 => "not_found",
        405 => "method_not_allowed",
        409 => "conflict",
        413 => "payload_too_large",
        415 => "unsupported_media_type",
        429 => "rate_limited",
        500 => "internal_error",
        502 => "bad_gateway",
        503 => "service_unavailable",
        504 => "deadline_exceeded",
        _ => "http_error",
    }
}
