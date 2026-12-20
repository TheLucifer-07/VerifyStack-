import { gate } from "./format";
export const mock = import.meta.env.VITE_USE_MOCK !== "false";
const base = import.meta.env.VITE_API_BASE_URL;

let cache;
async function workspace() {
  if (!mock)
    throw Error(
      base
        ? "Sign in required to load live verification workspace."
        : "Set VITE_API_BASE_URL for live mode.",
    );
  return (cache ??= import("./mock")
    .then((m) => m.samples())
    .catch((e) => {
      cache = null;
      throw e;
    }));
}
export const listRuns = async () => (await workspace()).runs;
export const getRun = async (id) =>
  (await listRuns()).find((r) => r.run_id === id);
export const listRules = async () => (await workspace()).rules;
export const getRule = async (id) =>
  (await listRules()).find((r) => r.rule_key === id);
export const listReleases = async () => (await workspace()).releases;
export const listRunners = async () => (await workspace()).runners;
export const getReleaseGate = async (release) =>
  gate(
    (await listRuns()).filter((r) => r.release === release),
    await listRules(),
  );
export const listEvidence = async () =>
  (await listRuns())
    .filter((r) => r.source === "hosted")
    .map(({ run_id, rule_sha256, outcome, reason, release }) => [
      release,
      { run_id, rule_sha256, outcome, reason },
    ]);
export async function signIn(valid) {
  if (!mock || !navigator.onLine)
    throw Error(
      "Sign-in unavailable. Check your connection and configuration.",
    );
  if (!valid)
    throw Error(
      "Invalid sample credentials. Enter an email and at least eight placeholder characters.",
    );
}
export async function dashboard() {
  const [runs, rules, releases, runners, evidence] = await Promise.all([
    listRuns(),
    listRules(),
    listReleases(),
    listRunners(),
    listEvidence(),
  ]);
  return { runs, rules, releases, runners, evidence };
}
