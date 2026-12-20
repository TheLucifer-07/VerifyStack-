import { useSyncExternalStore } from "react";
import {
  createLocalSession,
  getMe,
  listProjects,
  setUnauthorizedHandler,
  UUID_RE,
} from "./liveApi";

const ENV_PROJECT_ID = UUID_RE.test(import.meta.env.VITE_PROJECT_ID ?? "")
  ? import.meta.env.VITE_PROJECT_ID
  : "";

const INITIAL_STATE = Object.freeze({
  token: "",
  mode: "",
  principal: null,
  projects: [],
  activeProjectId: "",
  activeOrgId: "",
  authError: "",
  loadingProjects: false,
  projectsError: null,
});

// Session token and principal live strictly in memory (never localStorage/sessionStorage).
let state = INITIAL_STATE;
const listeners = new Set();

function emit() {
  for (const listener of listeners) listener();
}

function updateState(patch) {
  state = Object.freeze({ ...state, ...patch });
  emit();
}

setUnauthorizedHandler((message) => {
  if (!state.token) return;
  state = Object.freeze({
    ...INITIAL_STATE,
    authError: message || "Your session expired or was rejected. Sign in again.",
  });
  emit();
});

function pickActiveProject(projects, preferredId) {
  if (!projects.length) return ENV_PROJECT_ID || "";
  if (preferredId && projects.some((p) => p.project_id === preferredId)) {
    return preferredId;
  }
  if (ENV_PROJECT_ID && projects.some((p) => p.project_id === ENV_PROJECT_ID)) {
    return ENV_PROJECT_ID;
  }
  return projects[0].project_id;
}

async function resolveSession(token, mode, initialData, signal) {
  const me = await getMe(token, signal);
  let projects = Array.isArray(me.projects)
    ? me.projects
    : Array.isArray(initialData?.projects)
      ? initialData.projects
      : null;

  const orgId = me.active_org_id || initialData?.org_id || me.principal.org_id || "";

  if (!projects) {
    try {
      projects = await listProjects(token, orgId, signal);
    } catch (err) {
      if (err?.name === "AbortError") throw err;
      // If project list endpoint returns 404/403 but VITE_PROJECT_ID is configured, allow fallback entry
      if (ENV_PROJECT_ID) {
        projects = [
          {
            project_id: ENV_PROJECT_ID,
            org_id: orgId,
            slug: ENV_PROJECT_ID.slice(0, 8),
            name: "Authorized project",
            status: "active",
          },
        ];
      } else {
        throw err;
      }
    }
  }

  const activeProjectId = pickActiveProject(projects, me.active_project_id);
  const activeProject = projects.find((p) => p.project_id === activeProjectId) || null;

  updateState({
    token,
    mode,
    principal: me.principal,
    projects,
    activeProjectId,
    activeOrgId: activeProject?.org_id || orgId,
    authError: "",
    loadingProjects: false,
    projectsError: null,
  });
}

export async function signInLocal(email, signal) {
  const session = await createLocalSession(email, signal);
  await resolveSession(session.token, "local", session, signal);
  return state;
}

export async function signInWithToken(rawToken, signal) {
  const token = typeof rawToken === "string" ? rawToken.trim() : "";
  await resolveSession(token, "bearer", null, signal);
  return state;
}

export function signOut() {
  state = INITIAL_STATE;
  emit();
}

export function clearAuthError() {
  if (!state.authError) return;
  updateState({ authError: "" });
}

export function setActiveProjectId(projectId) {
  if (!UUID_RE.test(projectId ?? "")) return;
  const match = state.projects.find((p) => p.project_id === projectId);
  if (!match && projectId !== ENV_PROJECT_ID) return;
  updateState({
    activeProjectId: projectId,
    activeOrgId: match?.org_id || state.activeOrgId,
  });
}

export async function refreshProjects(signal) {
  if (!state.token) return;
  updateState({ loadingProjects: true, projectsError: null });
  try {
    const projects = await listProjects(state.token, state.activeOrgId, signal);
    const activeProjectId = pickActiveProject(projects, state.activeProjectId);
    const activeProject = projects.find((p) => p.project_id === activeProjectId) || null;
    updateState({
      projects,
      activeProjectId,
      activeOrgId: activeProject?.org_id || state.activeOrgId,
      loadingProjects: false,
      projectsError: null,
    });
  } catch (err) {
    if (err?.name === "AbortError") return;
    updateState({ loadingProjects: false, projectsError: err });
  }
}

export function getAuthSnapshot() {
  return state;
}

function subscribe(listener) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function useAuth() {
  const snap = useSyncExternalStore(subscribe, getAuthSnapshot, getAuthSnapshot);
  const activeProject =
    snap.projects.find((p) => p.project_id === snap.activeProjectId) || null;
  return {
    ...snap,
    activeProject,
    isAuthenticated: Boolean(snap.token),
  };
}
