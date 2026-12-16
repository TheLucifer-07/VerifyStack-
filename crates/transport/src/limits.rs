use std::time::Duration;

/// Authoritative SDE default TCP connection timeout (2 seconds).
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Authoritative SDE default per-request HTTP timeout (5 seconds).
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Authoritative SDE default total verification execution deadline (45 seconds).
pub const DEFAULT_RUN_DEADLINE: Duration = Duration::from_secs(45);

/// Authoritative SDE maximum accepted HTTP response body bytes (64 KiB).
pub const MAX_RESPONSE_BODY_BYTES: usize = 64 * 1024;

/// Authoritative SDE HTTP response header budget (16 KiB).
pub const MAX_RESPONSE_HEADER_BYTES: usize = 16 * 1024;

/// Maximum response header count enforced at HTTP/1.1 parser level.
pub const MAX_RESPONSE_HEADER_COUNT: usize = 64;

/// Authoritative SDE maximum parsed JSON nesting depth (32 levels).
pub const MAX_RESPONSE_JSON_DEPTH: usize = vs_core::MAX_JSON_DEPTH;

/// Authoritative SDE maximum request-target bytes (512 bytes).
pub const MAX_REQUEST_TARGET_BYTES: usize = vs_core::MAX_PATH_BYTES;

/// Documents exact pre-parse header budget capabilities of the pinned Reqwest/Hyper transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderBudgetSupport {
    /// HTTP/2 enforces `MAX_RESPONSE_HEADER_BYTES` (16 KiB) at framing level via `http2_max_header_list_size`.
    /// HTTP/1.1 enforces `MAX_RESPONSE_HEADER_COUNT` pre-parse and `MAX_RESPONSE_HEADER_BYTES` post-parse
    /// because `reqwest 0.13.5` / `hyper-util 0.1.22` do not expose `hyper::client::conn::http1::Builder::max_header_size`.
    Http2WireAndHttp1PostParse,
}

/// Validated timeout and size budgets shared across context and probe operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionLimits {
    /// TCP connection timeout per dial attempt.
    pub connect_timeout: Duration,
    /// Per-HTTP-request execution and body-streaming timeout.
    pub probe_timeout: Duration,
    /// Total monotonic run deadline shared across context and probe operations.
    pub run_deadline: Duration,
    /// Maximum consumed response body bytes.
    pub max_body_bytes: usize,
    /// Maximum response header bytes.
    pub max_header_bytes: usize,
    /// Maximum HTTP/1.1 header count.
    pub max_header_count: usize,
    /// Maximum request-target path bytes.
    pub max_request_target_bytes: usize,
}

impl Default for ExecutionLimits {
    fn default() -> Self {
        Self {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            probe_timeout: DEFAULT_PROBE_TIMEOUT,
            run_deadline: DEFAULT_RUN_DEADLINE,
            max_body_bytes: MAX_RESPONSE_BODY_BYTES,
            max_header_bytes: MAX_RESPONSE_HEADER_BYTES,
            max_header_count: MAX_RESPONSE_HEADER_COUNT,
            max_request_target_bytes: MAX_REQUEST_TARGET_BYTES,
        }
    }
}

impl ExecutionLimits {
    /// Returns whether all timeout durations and byte bounds are strictly positive and consistent.
    pub fn is_valid(&self) -> bool {
        !self.connect_timeout.is_zero()
            && !self.probe_timeout.is_zero()
            && !self.run_deadline.is_zero()
            && self.max_body_bytes > 0
            && self.max_body_bytes <= MAX_RESPONSE_BODY_BYTES
            && self.max_header_bytes > 0
            && self.max_header_bytes <= MAX_RESPONSE_HEADER_BYTES
            && self.max_header_count > 0
            && self.max_header_count <= MAX_RESPONSE_HEADER_COUNT
            && self.max_request_target_bytes > 0
            && self.max_request_target_bytes <= MAX_REQUEST_TARGET_BYTES
    }

    /// Reports the verified header-budget capability of the centralized transport.
    pub fn header_budget_support(&self) -> HeaderBudgetSupport {
        HeaderBudgetSupport::Http2WireAndHttp1PostParse
    }
}
