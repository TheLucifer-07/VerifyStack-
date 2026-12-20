const prefix = "/verify-api";
export const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const SHA256_RE = /^[0-9a-f]{64}$/i;
export const TERMINAL_STATES = new Set(["PASS", "FAIL", "INCONCLUSIVE", "ERROR"]);

let unauthorizedHandler = null;

export function setUnauthorizedHandler(fn) {
  unauthorizedHandler = typeof fn === "function" ? fn : null;
}

export class ApiClientError extends Error {
  constructor(message, { status = 0, code = "API_ERROR", retryAfter = null, requestId = null } = {}) {
    super(message);
    this.name = "ApiClientError";
    this.status = status;
    this.code = code;
    this.retryAfter = retryAfter;
    this.requestId = requestId;
  }
}

function isObject(v) {
  return Boolean(v) && typeof v === "object" && !Array.isArray(v);
}

function extractItems(data, contractName) {
  if (Array.isArray(data)) return { items: data, next_cursor: null };
  if (isObject(data) && Array.isArray(data.items)) {
    return { items: data.items, next_cursor: data.next_cursor ?? null };
  }
  throw new ApiClientError(`${contractName} did not match the API contract.`, {
    code: "CONTRACT_ERROR",
  });
}

function validateTokenShape(token) {
  if (typeof token !== "string" || !token.trim()) {
    throw new ApiClientError("Authentication token is required.", {
      status: 401,
      code: "TOKEN_REQUIRED",
    });
  }
  const trimmed = token.trim();
  if (/[\s\u0000-\u001f\u007f]/.test(trimmed)) {
    throw new ApiClientError("Access token contains invalid whitespace or control characters.", {
      status: 401,
      code: "AUTH_MALFORMED",
    });
  }
  if (trimmed.startsWith("synthetic-local-") || trimmed.startsWith("vs_run_")) {
    throw new ApiClientError(
      "Target actor tokens and runner tokens cannot authenticate to the VerifyStack control API.",
      { status: 401, code: "AUTH_WRONG_TOKEN_USE" },
    );
  }
  return trimmed;
}

function parseRetryAfter(header) {
  if (!header) return null;
  const secs = Number(header);
  if (Number.isFinite(secs) && secs >= 0) return Math.min(secs, 60);
  const dateMs = Date.parse(header);
  if (Number.isFinite(dateMs)) {
    return Math.max(1, Math.min(60, Math.ceil((dateMs - Date.now()) / 1000)));
  }
  return null;
}

async function request(path, { method = "GET", token = "", body, headers = {}, signal, timeoutMs = 30000, notifyUnauthorized = true } = {}) {
  if (typeof navigator !== "undefined" && navigator.onLine === false) {
    throw new ApiClientError("You are offline. Reconnect to reach the verification API.", {
      status: 0,
      code: "OFFLINE",
    });
  }

  const reqHeaders = { Accept: "application/json", ...headers };
  if (token) {
    reqHeaders.Authorization = "Bearer " + validateTokenShape(token);
  }
  let serializedBody;
  if (body !== undefined) {
    reqHeaders["Content-Type"] = "application/json";
    serializedBody = JSON.stringify(body);
  }

  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  const combinedSignal = signal ? AbortSignal.any([signal, timeoutSignal]) : timeoutSignal;

  let response;
  try {
    response = await fetch(prefix + path, {
      method,
      headers: reqHeaders,
      body: serializedBody,
      credentials: "omit",
      cache: "no-store",
      redirect: "error",
      signal: combinedSignal,
    });
  } catch (err) {
    if (signal?.aborted) throw err;
    if (timeoutSignal.aborted || err?.name === "TimeoutError") {
      throw new ApiClientError("The verification API request timed out.", {
        status: 0,
        code: "TIMEOUT",
      });
    }
    throw new ApiClientError("The verification API could not be reached.", {
      status: 0,
      code: "NETWORK_ERROR",
    });
  }

  const contentType = response.headers.get("content-type") || "";
  const hasJson = contentType.includes("application/json");
  let parsed = null;
  if (hasJson) {
    try {
      parsed = await response.json();
    } catch {
      if (response.ok) {
        throw new ApiClientError("The verification API returned malformed JSON.", {
          status: response.status,
          code: "CONTRACT_ERROR",
        });
      }
    }
  }

  if (!response.ok) {
    const errCode = isObject(parsed) && typeof parsed.code === "string" ? parsed.code : "";
    const errMsg = isObject(parsed) && typeof parsed.message === "string" ? parsed.message : "";
    const requestId = isObject(parsed) && typeof parsed.request_id === "string" ? parsed.request_id : null;

    if (response.status === 401) {
      const msg = errMsg || "Your session expired or access token was rejected. Sign in again.";
      if (notifyUnauthorized && unauthorizedHandler) {
        unauthorizedHandler(msg);
      }
      throw new ApiClientError(msg, { status: 401, code: errCode || "UNAUTHORIZED", requestId });
    }
    if (response.status === 403) {
      throw new ApiClientError(
        errMsg || "Permission denied: your account cannot perform this action or access this project.",
        { status: 403, code: errCode || "FORBIDDEN", requestId },
      );
    }
    if (response.status === 404) {
      throw new ApiClientError(
        errMsg || "The requested project, run, or resource was not found.",
        { status: 404, code: errCode || "NOT_FOUND", requestId },
      );
    }
    if (response.status === 409) {
      throw new ApiClientError(
        errMsg || "Conflict: this idempotency key was already used with different parameters.",
        { status: 409, code: errCode || "CONFLICT", requestId },
      );
    }
    if (response.status === 422) {
      throw new ApiClientError(
        errMsg || "Validation failed: payload did not satisfy the API or rule schema contract.",
        { status: 422, code: errCode || "UNPROCESSABLE_ENTITY", requestId },
      );
    }
    if (response.status === 429) {
      const retryAfter = parseRetryAfter(response.headers.get("retry-after"));
      throw new ApiClientError(
        errMsg || "Rate limit or queue quota reached. Wait briefly before retrying.",
        { status: 429, code: errCode || "RATE_LIMITED", retryAfter, requestId },
      );
    }
    if (response.status === 503) {
      throw new ApiClientError(
        errMsg || "The verification service is temporarily unavailable.",
        { status: 503, code: errCode || "SERVICE_UNAVAILABLE", requestId },
      );
    }
    throw new ApiClientError(
      errMsg || `The verification API returned an error (${response.status}).`,
      { status: response.status, code: errCode || "API_ERROR", requestId },
    );
  }

  if (!hasJson || parsed === null) {
    throw new ApiClientError("The verification API proxy is missing or returned an unexpected response.", {
      status: response.status,
      code: "CONTRACT_ERROR",
    });
  }

  return parsed;
}

function assertProjectId(projectId) {
  if (!UUID_RE.test(projectId ?? "")) {
    throw new ApiClientError("Select a valid authorized project UUID.", {
      code: "INVALID_PROJECT_ID",
    });
  }
}

function assertUuid(id, label = "ID") {
  if (!UUID_RE.test(id ?? "")) {
    throw new ApiClientError(`Invalid ${label} UUID.`, {
      code: "INVALID_UUID",
    });
  }
}

function normalizeProject(item) {
  if (!isObject(item)) {
    throw new ApiClientError("Project entry did not match the API contract.", { code: "CONTRACT_ERROR" });
  }
  const projectId = item.project_id || item.id;
  assertUuid(projectId, "project");
  return {
    project_id: projectId,
    org_id: item.org_id || "",
    slug: item.slug || item.name || projectId,
    name: item.name || item.slug || projectId,
    status: item.status || "active",
    created_at: item.created_at || "",
  };
}

function normalizeRun(item) {
  if (!isObject(item) || !UUID_RE.test(item.run_id ?? "")) {
    throw new ApiClientError("Run record did not match the API contract.", { code: "CONTRACT_ERROR" });
  }
  const state = item.state || item.outcome || "QUEUED";
  const terminal = TERMINAL_STATES.has(state);
  return {
    ...item,
    run_id: item.run_id,
    org_id: item.org_id || "",
    project_id: item.project_id || "",
    rule_version_id: item.rule_version_id || "",
    target_version_id: item.target_version_id || "",
    deployment_id: item.deployment_id || "",
    state,
    outcome: item.outcome || (terminal ? state : state),
    reason: item.reason || item.terminal_reason || state,
    rule_key: item.rule_key || item.rule_title || (item.rule_version_id ? item.rule_version_id.slice(0, 8) : "Rule"),
    release: item.release || item.deployment_revision || (item.deployment_id ? item.deployment_id.slice(0, 8) : "—"),
    rule_sha256: item.rule_sha256 || "",
    source: item.source || "hosted",
    runner: item.worker_id || item.runner_id || (state === "QUEUED" ? "Queued" : "Hosted"),
    started_at: item.started_at || item.claimed_at || item.created_at || "",
    completed_at: item.completed_at || item.terminal_at || "",
    cedar_policy_id: item.cedar_policy_id || null,
  };
}

function normalizeRule(item) {
  if (!isObject(item)) {
    throw new ApiClientError("Rule record did not match the API contract.", { code: "CONTRACT_ERROR" });
  }
  const ruleJson = isObject(item.rule_json) ? item.rule_json : item;
  const ruleKey = item.rule_key || ruleJson.rule_key;
  if (typeof ruleKey !== "string" || !ruleKey) {
    throw new ApiClientError("Rule record missing rule_key.", { code: "CONTRACT_ERROR" });
  }
  const versionId =
    item.rule_version_id ||
    item.latest_version_id ||
    item.active_version_id ||
    item.version_id ||
    item.id ||
    "";
  return {
    ...ruleJson,
    ...item,
    rule_id: item.rule_id || item.id || versionId,
    rule_version_id: versionId,
    rule_key: ruleKey,
    title: item.title || ruleKey,
    version: item.version ?? 1,
    sha256: item.sha256 || item.rule_sha256 || "",
    approved:
      typeof item.approved === "boolean"
        ? item.approved
        : item.approved_at || item.approval_ref || item.is_approved
          ? true
          : null,
    kind: item.kind || ruleJson.kind || "tenant_isolation_get",
    owner_path: item.owner_path || ruleJson.owner_path || "",
    challenger_path: item.challenger_path || ruleJson.challenger_path || "",
    rule_json: ruleJson,
  };
}

function normalizeTarget(item) {
  if (!isObject(item)) {
    throw new ApiClientError("Target record did not match the API contract.", { code: "CONTRACT_ERROR" });
  }
  const id = item.target_version_id || item.id;
  assertUuid(id, "target_version");
  return {
    ...item,
    target_version_id: id,
    target_key: item.target_key || item.key || item.origin || id,
    version: item.version ?? 1,
    profile: item.profile || "local",
    origin: item.origin || "",
    approved: typeof item.approved === "boolean" ? item.approved : !item.revoked_at,
    hash: item.hash || "",
  };
}

function normalizeActor(item) {
  if (!isObject(item)) {
    throw new ApiClientError("Actor record did not match the API contract.", { code: "CONTRACT_ERROR" });
  }
  const id = item.actor_version_id || item.id;
  assertUuid(id, "actor_version");
  return {
    ...item,
    actor_version_id: id,
    alias: item.alias || item.name || id.slice(0, 8),
    version: item.version ?? 1,
    provider: item.provider || "local_synthetic",
    expected_subject: item.expected_subject || "",
    expected_tenant: item.expected_tenant || "",
    status: item.status || "active",
  };
}

function normalizeDeployment(item) {
  if (!isObject(item)) {
    throw new ApiClientError("Deployment record did not match the API contract.", { code: "CONTRACT_ERROR" });
  }
  const id = item.deployment_id || item.id;
  assertUuid(id, "deployment");
  return {
    ...item,
    deployment_id: id,
    revision: item.revision || item.version || id.slice(0, 8),
    artifact_digest: item.artifact_digest || "",
    target_version_id: item.target_version_id || "",
    source: item.source || "ci",
    provenance_status: item.provenance_status || "verified",
    created_at: item.created_at || "",
  };
}

function normalizeRunner(item) {
  if (Array.isArray(item) && item.length >= 3) return item;
  if (!isObject(item)) {
    throw new ApiClientError("Runner record did not match the API contract.", { code: "CONTRACT_ERROR" });
  }
  const id = item.runner_id || item.id;
  if (typeof id !== "string" || !id) {
    throw new ApiClientError("Runner record missing runner_id.", { code: "CONTRACT_ERROR" });
  }
  const rawState = String(item.status || item.state || "idle").toLowerCase();
  const label =
    rawState === "healthy" || rawState === "active" || rawState === "online" || rawState === "running"
      ? "Healthy"
      : rawState === "offline" || rawState === "revoked" || rawState === "stale"
        ? "Offline"
        : "Idle";
  const lastSeen = item.last_heartbeat_at || item.last_seen_at || item.heartbeat_at || item.created_at || "";
  const lease = item.assigned_run_id || item.active_run_id || item.current_lease || "None";
  return {
    runner_id: id,
    state: label,
    raw_state: rawState,
    last_heartbeat_at: lastSeen,
    lease,
    target_version_id: item.target_version_id || "",
  };
}

function normalizeCedarPolicy(item) {
  if (!isObject(item)) {
    throw new ApiClientError("Cedar policy record did not match the API contract.", { code: "CONTRACT_ERROR" });
  }
  const id = item.cedar_policy_id || item.id;
  assertUuid(id, "cedar_policy");
  return {
    ...item,
    cedar_policy_id: id,
    policy_key: item.policy_key || id.slice(0, 8),
    version: item.version ?? 1,
    policy_text: item.policy_text || "",
    schema_json: item.schema_json || {},
    sha256: item.sha256 || "",
    created_at: item.created_at || "",
  };
}

function normalizeEvidenceRecord(item) {
  if (!isObject(item)) {
    throw new ApiClientError("Evidence record did not match the API contract.", { code: "CONTRACT_ERROR" });
  }
  const evJson = isObject(item.evidence_json) ? item.evidence_json : null;
  const runId = item.run_id || evJson?.run_id;
  assertUuid(runId, "run");
  if (item.evidence_hash && !SHA256_RE.test(item.evidence_hash)) {
    throw new ApiClientError("Evidence record has malformed SHA-256 digest.", { code: "CONTRACT_ERROR" });
  }
  return {
    ...item,
    run_id: runId,
    rule_key: item.rule_key || evJson?.rule_key || (evJson?.rule_sha256 ? evJson.rule_sha256.slice(0, 8) : "Rule"),
    rule_sha256: item.rule_sha256 || evJson?.rule_sha256 || "",
    release: item.release || item.deployment_revision || evJson?.deployment?.revision || "—",
    outcome: item.outcome || evJson?.outcome || "PASS",
    reason: item.reason || evJson?.reason || "",
    evidence_hash: item.evidence_hash || "",
    signing_status: item.signing_status || "unsigned",
    evidence_json: evJson || item,
    created_at: item.created_at || evJson?.completed_at || "",
  };
}

export async function createLocalSession(email, signal) {
  const payload = email && email.trim() ? { email: email.trim() } : {};
  const data = await request("/v1/auth/local-session", {
    method: "POST",
    body: payload,
    signal,
    notifyUnauthorized: false,
  });
  if (!isObject(data)) {
    throw new ApiClientError("Local session response did not match the API contract.", {
      code: "CONTRACT_ERROR",
    });
  }
  const token = data.access_token || data.token || data.session_token || data.bearer_token;
  const validated = validateTokenShape(token);
  return {
    token: validated,
    principal: isObject(data.principal) ? data.principal : null,
    projects: Array.isArray(data.projects) ? data.projects.map(normalizeProject) : null,
    org_id: data.org_id || data.active_org_id || "",
    expires_in: data.expires_in ?? null,
  };
}

export async function getMe(token, signal) {
  const data = await request("/v1/me", { token, signal, notifyUnauthorized: false });
  if (!isObject(data)) {
    throw new ApiClientError("/v1/me did not match the API contract.", { code: "CONTRACT_ERROR" });
  }
  const p = isObject(data.principal) ? data.principal : data;
  const subject = p.subject || p.sub || p.user_id || p.email;
  if (typeof subject !== "string" || !subject) {
    throw new ApiClientError("/v1/me response missing principal subject.", { code: "CONTRACT_ERROR" });
  }
  const projects = Array.isArray(data.projects)
    ? data.projects.map(normalizeProject)
    : Array.isArray(p.projects)
      ? p.projects.map(normalizeProject)
      : null;
  return {
    principal: {
      principal_type: p.principal_type || data.principal_type || "human",
      subject,
      email: p.email || data.email || "",
      display_name: p.display_name || p.name || p.email || subject,
      issuer: p.issuer || data.issuer || "",
      org_id: p.org_id || data.org_id || data.active_org_id || "",
    },
    active_org_id: data.active_org_id || data.org_id || p.org_id || "",
    active_project_id: data.active_project_id || data.project_id || "",
    projects,
  };
}

export async function listProjects(token, orgId, signal) {
  try {
    const data = await request("/v1/projects", { token, signal });
    return extractItems(data, "Project list").items.map(normalizeProject);
  } catch (err) {
    if (err instanceof ApiClientError && err.status === 404 && UUID_RE.test(orgId ?? "")) {
      const data = await request("/v1/orgs/" + orgId + "/projects", { token, signal });
      return extractItems(data, "Org project list").items.map(normalizeProject);
    }
    throw err;
  }
}

export async function getProjectSummary(token, projectId, signal) {
  assertProjectId(projectId);
  const data = await request("/v1/projects/" + projectId + "/summary", { token, signal });
  if (!isObject(data) || typeof data.total_runs !== "number") {
    throw new ApiClientError("Project summary did not match the API contract.", { code: "CONTRACT_ERROR" });
  }
  return {
    scope_id: data.scope_id || projectId,
    total_runs: data.total_runs ?? 0,
    pass_count: data.pass_count ?? 0,
    fail_count: data.fail_count ?? 0,
    inconclusive_count: data.inconclusive_count ?? 0,
    error_count: data.error_count ?? 0,
    queued_count: data.queued_count ?? 0,
    running_count: data.running_count ?? 0,
    last_run_at: data.last_run_at || null,
  };
}

export async function listProjectRules(token, projectId, signal) {
  assertProjectId(projectId);
  const data = await request("/v1/projects/" + projectId + "/rules", { token, signal });
  return extractItems(data, "Rules list").items.map(normalizeRule);
}

export async function createProjectRule(token, projectId, payload, signal) {
  assertProjectId(projectId);
  const data = await request("/v1/projects/" + projectId + "/rules", {
    method: "POST",
    token,
    body: payload,
    signal,
  });
  return normalizeRule(isObject(data?.rule) ? { ...data.rule, ...data } : data);
}

export async function listProjectTargets(token, projectId, signal) {
  assertProjectId(projectId);
  const data = await request("/v1/projects/" + projectId + "/targets", { token, signal });
  return extractItems(data, "Targets list").items.map(normalizeTarget);
}

export async function listProjectActors(token, projectId, signal) {
  assertProjectId(projectId);
  const data = await request("/v1/projects/" + projectId + "/actors", { token, signal });
  return extractItems(data, "Actors list").items.map(normalizeActor);
}

export async function listProjectRunners(token, projectId, signal) {
  assertProjectId(projectId);
  const data = await request("/v1/projects/" + projectId + "/runners", { token, signal });
  return extractItems(data, "Runners list").items.map(normalizeRunner);
}

export async function listProjectDeployments(token, projectId, signal) {
  assertProjectId(projectId);
  const data = await request("/v1/projects/" + projectId + "/deployments", { token, signal });
  return extractItems(data, "Deployments list").items.map(normalizeDeployment);
}

export async function getReleaseGuarantees(token, projectId, deploymentId, signal) {
  assertProjectId(projectId);
  assertUuid(deploymentId, "deployment");
  const data = await request(
    "/v1/projects/" + projectId + "/releases/" + deploymentId + "/guarantees",
    { token, signal },
  );
  if (!isObject(data)) {
    throw new ApiClientError("Release guarantees did not match the API contract.", {
      code: "CONTRACT_ERROR",
    });
  }
  const rawChecks =
    (Array.isArray(data.rules) && data.rules) ||
    (Array.isArray(data.guarantees) && data.guarantees) ||
    (Array.isArray(data.checks) && data.checks) ||
    (Array.isArray(data.items) && data.items) ||
    [];

  const blockingReasons = Array.isArray(data.blocking_reasons)
    ? data.blocking_reasons
    : Array.isArray(data.blockers)
      ? data.blockers
      : [];

  const isPromotable =
    data.promotable === true ||
    /^promotable$/i.test(String(data.status || "")) ||
    /^allow(ed)?$/i.test(String(data.gate_status || ""));

  // Fail-closed: empty mandatory rule set or explicit blocking reasons always blocks promotion.
  const status = isPromotable && rawChecks.length > 0 && blockingReasons.length === 0
    ? "Promotable"
    : "Blocked";

  const counts = [
    rawChecks.filter((c) => (c.outcome || c.state || c.status) === "PASS").length,
    rawChecks.filter((c) => (c.outcome || c.state || c.status) === "FAIL").length,
    rawChecks.filter((c) => (c.outcome || c.state || c.status) === "INCONCLUSIVE").length,
    rawChecks.filter((c) => (c.outcome || c.state || c.status) === "ERROR").length,
  ];

  const derivedReasons =
    blockingReasons.length > 0
      ? blockingReasons
      : rawChecks
          .filter((c) => (c.outcome || c.state || c.status) !== "PASS" || c.blocking_reason || c.blocker)
          .map((c) => c.blocking_reason || c.blocker || `${c.rule_key || "Rule"} · ${c.outcome || c.state || c.status || "MISSING"}`);

  const explanation =
    data.explanation ||
    derivedReasons.join("  /  ") ||
    (status === "Promotable"
      ? "Every mandatory rule passed in hosted verification within policy freshness."
      : "No mandatory rules satisfied release requirements.");

  return {
    ...data,
    deployment_id: data.deployment_id || deploymentId,
    revision: data.revision || data.deployment_revision || deploymentId.slice(0, 8),
    status,
    counts,
    explanation,
    blocking_reasons: derivedReasons,
    rules: rawChecks,
  };
}

export async function listProjectRuns(token, projectId, opts = {}, signal) {
  assertProjectId(projectId);
  const query = new URLSearchParams({ limit: String(opts.limit ?? 25) });
  if (opts.cursor) query.set("cursor", opts.cursor);
  if (opts.state && opts.state !== "All") query.set("state", opts.state);
  const data = await request("/v1/projects/" + projectId + "/runs?" + query, { token, signal });
  const page = extractItems(data, "Run list");
  return {
    items: page.items.map(normalizeRun),
    next_cursor: page.next_cursor,
  };
}

export async function createProjectRun(token, projectId, payload, signal) {
  assertProjectId(projectId);
  const idempotencyKey =
    payload.idempotency_key ||
    "ui-" + (typeof crypto?.randomUUID === "function" ? crypto.randomUUID() : Date.now().toString(36));
  const body = {
    org_id: payload.org_id,
    rule_version_id: payload.rule_version_id,
    target_version_id: payload.target_version_id,
    owner_actor_version_id: payload.owner_actor_version_id,
    challenger_actor_version_id: payload.challenger_actor_version_id,
    deployment_id: payload.deployment_id,
    idempotency_key: idempotencyKey,
  };
  if (payload.cedar_policy_id) {
    body.cedar_policy_id = payload.cedar_policy_id;
  }
  const data = await request("/v1/projects/" + projectId + "/runs", {
    method: "POST",
    token,
    body,
    headers: { "Idempotency-Key": idempotencyKey },
    signal,
  });
  return normalizeRun(data);
}

export async function getRunDetail(token, runId, signal) {
  assertUuid(runId, "verification run");
  const data = await request("/v1/runs/" + runId, { token, signal });
  if (!isObject(data) || !isObject(data.run) || data.run.run_id?.toLowerCase() !== runId.toLowerCase() || !Array.isArray(data.observations)) {
    throw new ApiClientError("The run detail did not match the API contract.", {
      code: "CONTRACT_ERROR",
    });
  }
  const run = normalizeRun(data.run);
  const result = isObject(data.result) ? normalizeEvidenceRecord(data.result) : null;
  const cedar =
    data.cedar_evaluation ||
    data.cedar_decision ||
    data.cedar ||
    data.policy_decision ||
    result?.evidence_json?.cedar ||
    null;

  const observations = data.observations.map((obs) => ({
    ...obs,
    status: obs.status ?? obs.transport_error ?? "ERR",
    complete: Boolean(obs.inspection_complete ?? obs.complete),
  }));

  return {
    run,
    result,
    observations,
    cedar,
  };
}

export async function getRunEvidence(token, runId, signal) {
  assertUuid(runId, "verification run");
  const data = await request("/v1/runs/" + runId + "/evidence", { token, signal });
  return normalizeEvidenceRecord(data);
}

export async function listProjectEvidence(token, projectId, signal) {
  assertProjectId(projectId);
  const data = await request("/v1/projects/" + projectId + "/evidence", { token, signal });
  return extractItems(data, "Project evidence").items.map(normalizeEvidenceRecord);
}

export async function listProjectCedarPolicies(token, projectId, signal) {
  assertProjectId(projectId);
  const data = await request("/v1/projects/" + projectId + "/cedar-policies", { token, signal });
  return extractItems(data, "Cedar policies").items.map(normalizeCedarPolicy);
}

export async function pollRunUntilTerminal(token, runId, { signal, onUpdate, timeoutMs = 180000 } = {}) {
  const deadline = Date.now() + timeoutMs;
  let delayMs = 1000;

  while (!signal?.aborted) {
    let detail;
    try {
      detail = await getRunDetail(token, runId, signal);
    } catch (err) {
      if (err instanceof ApiClientError && err.status === 429) {
        const remaining = deadline - Date.now();
        if (remaining <= 0) throw err;
        const waitMs = Math.min((err.retryAfter || 3) * 1000, remaining);
        await new Promise((resolve, reject) => {
          const timer = setTimeout(() => {
            signal?.removeEventListener("abort", onAbort);
            resolve();
          }, waitMs);
          function onAbort() {
            clearTimeout(timer);
            reject(new DOMException("Polling aborted", "AbortError"));
          }
          signal?.addEventListener("abort", onAbort, { once: true });
        });
        continue;
      }
      throw err;
    }
    if (onUpdate) onUpdate(detail);
    if (TERMINAL_STATES.has(detail.run.state)) {
      return detail;
    }

    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      throw new ApiClientError(
        "Verification polling reached the 180s deadline while run remained " + detail.run.state + ".",
        { code: "POLL_DEADLINE" },
      );
    }

    await new Promise((resolve, reject) => {
      const waitMs = Math.min(delayMs, remaining);
      const timer = setTimeout(() => {
        signal?.removeEventListener("abort", onAbort);
        resolve();
      }, waitMs);
      function onAbort() {
        clearTimeout(timer);
        reject(new DOMException("Polling aborted", "AbortError"));
      }
      signal?.addEventListener("abort", onAbort, { once: true });
    });

    delayMs = Math.min(4000, Math.round(delayMs * 1.4));
  }

  throw new DOMException("Polling aborted", "AbortError");
}

// Backwards-compatible aliases
export async function projectRuns(token, cursor, signal) {
  const project = import.meta.env.VITE_PROJECT_ID;
  return listProjectRuns(token, project, { cursor, limit: 25 }, signal);
}

export async function runDetail(token, id, signal) {
  return getRunDetail(token, id, signal);
}
