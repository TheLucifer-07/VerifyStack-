const prefix = "/verify-api";
const project = import.meta.env.VITE_PROJECT_ID;
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

async function request(path, token, signal) {
  let response;
  try {
    response = await fetch(prefix + path, {
      headers: { Accept: "application/json", Authorization: "Bearer " + token },
      credentials: "omit",
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.any([signal, AbortSignal.timeout(10000)]),
    });
  } catch {
    throw Error("The verification API could not be reached.");
  }
  if (response.status === 401) throw Error("Your access token was rejected or expired.");
  if (response.status === 403) throw Error("Your account cannot access these runs.");
  if (response.status === 404) throw Error("The requested run or project was not found.");
  if (!response.ok) throw Error("The verification API returned an error (" + response.status + ").");
  if (!response.headers.get("content-type")?.includes("application/json"))
    throw Error("The verification API proxy is missing or returned an unexpected response.");
  return response.json();
}

export async function projectRuns(token, cursor, signal) {
  if (!uuid.test(project ?? "")) throw Error("Set VITE_PROJECT_ID to your authorized project UUID.");
  const query = new URLSearchParams({ limit: "25" });
  if (cursor) query.set("cursor", cursor);
  const data = await request("/v1/projects/" + project + "/runs?" + query, token, signal);
  if (!Array.isArray(data?.items) || data.items.some((item) => !uuid.test(item?.run_id)))
    throw Error("The run list did not match the API contract.");
  return data;
}

export async function runDetail(token, id, signal) {
  if (!uuid.test(id)) throw Error("Invalid verification run ID.");
  const data = await request("/v1/runs/" + id, token, signal);
  if (data?.run?.run_id?.toLowerCase() !== id.toLowerCase() || !Array.isArray(data.observations))
    throw Error("The run detail did not match the API contract.");
  return data;
}
