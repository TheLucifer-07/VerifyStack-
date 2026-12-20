import { Menu, Search, ChevronDown, LogIn, LogOut } from "lucide-react";
import { useNavigate, Link } from "react-router-dom";
import { useEffect, useRef } from "react";
import { ThemeToggle } from "./ThemeToggle";
import { mock } from "../../lib/api";
import { setActiveProjectId, signOut, useAuth } from "../../lib/auth";

function initialsFor(label) {
  const clean = (label || "VS").trim();
  const parts = clean.split(/[\s@._-]+/).filter(Boolean);
  if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
  return clean.slice(0, 2).toUpperCase() || "VS";
}

export function TopBar({ open }) {
  const go = useNavigate(),
    input = useRef(null),
    menu = useRef(null);
  const auth = useAuth();

  useEffect(() => {
    function key(e) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        input.current?.focus();
      }
      if (e.key === "Escape" && menu.current) menu.current.open = false;
    }
    function outside(e) {
      if (menu.current && !menu.current.contains(e.target)) {
        menu.current.open = false;
      }
    }
    document.addEventListener("keydown", key);
    document.addEventListener("click", outside);
    return () => {
      document.removeEventListener("keydown", key);
      document.removeEventListener("click", outside);
    };
  }, []);

  const liveAuthed = !mock && auth.isAuthenticated;
  const principalLabel = liveAuthed
    ? auth.principal?.display_name || auth.principal?.subject || "Operator"
    : "VerifyStack";
  const subLabel = liveAuthed
    ? auth.activeProject?.name || auth.principal?.principal_type || "Workspace"
    : mock
      ? "Account"
      : "Signed out";

  return (
    <header>
      <button className="mobile" aria-label="Open navigation" onClick={open}>
        <Menu />
      </button>
      <form
        className="quick"
        onSubmit={(e) => {
          e.preventDefault();
          go("/runs?q=" + encodeURIComponent(input.current.value));
        }}
      >
        <Search size={17} />
        <input
          ref={input}
          aria-label="Search workspace"
          placeholder="Search verifications…"
        />
        <kbd>⌘ K</kbd>
      </form>
      {liveAuthed && auth.projects.length > 0 && (
        <select
          aria-label="Active project"
          value={auth.activeProjectId}
          onChange={(e) => setActiveProjectId(e.target.value)}
        >
          {auth.projects.map((p) => (
            <option key={p.project_id} value={p.project_id}>
              {p.name}
            </option>
          ))}
        </select>
      )}
      <ThemeToggle />
      <details ref={menu}>
        <summary aria-label="User menu">
          <span className="avatar">
            {liveAuthed ? initialsFor(principalLabel) : "VS"}
          </span>
          <span className="desktop identity">
            {principalLabel}
            <small>{subLabel}</small>
          </span>
          <ChevronDown className="desktop" size={15} />
        </summary>
        {liveAuthed ? (
          <div className="menu">
            <button
              type="button"
              onClick={() => {
                if (menu.current) menu.current.open = false;
                signOut();
                go("/sign-in");
              }}
            >
              <LogOut size={16} />
              Sign out
            </button>
          </div>
        ) : (
          <Link
            className="menu"
            to="/sign-in"
            onClick={() => {
              if (menu.current) menu.current.open = false;
            }}
          >
            <LogIn size={16} />
            Sign in
          </Link>
        )}
      </details>
    </header>
  );
}
