import {
  Mail,
  LockKeyhole,
  Eye,
  EyeOff,
  ArrowRight,
  KeyRound,
  LogOut,
  ShieldCheck,
} from "lucide-react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { ThemeToggle } from "../components/layout/ThemeToggle";
import { Button } from "../components/ui/Button";
import { FilterChips } from "../components/ui/FilterChips";
import { useEffect, useRef, useState } from "react";
import { signIn, mock } from "../lib/api";
import {
  clearAuthError,
  signInLocal,
  signInWithToken,
  signOut,
  useAuth,
} from "../lib/auth";

export default function SignIn() {
  const [loading, setLoading] = useState(false);
  const [error, report] = useState("");
  const [visible, toggle] = useState(false);
  const [method, setMethod] = useState("Local session");
  const [email, setEmail] = useState("");
  const [tokenInput, setTokenInput] = useState("");
  const abortRef = useRef(null);

  const go = useNavigate();
  const location = useLocation();
  const auth = useAuth();
  const destination = location.state?.from || "/";

  useEffect(() => {
    return () => abortRef.current?.abort();
  }, []);

  async function submitMock(e) {
    e.preventDefault();
    setLoading(true);
    report("");
    const form = e.currentTarget;
    try {
      await signIn(form.elements.password.value.length >= 8);
      go("/");
    } catch (err) {
      report(err.message);
    } finally {
      form.reset();
      setLoading(false);
    }
  }

  async function submitLive(e) {
    e.preventDefault();
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setLoading(true);
    report("");
    clearAuthError();

    try {
      if (method === "Local session") {
        await signInLocal(email, controller.signal);
      } else {
        await signInWithToken(tokenInput, controller.signal);
        setTokenInput("");
      }
      if (!controller.signal.aborted) {
        go(destination, { replace: true });
      }
    } catch (err) {
      if (!controller.signal.aborted && err?.name !== "AbortError") {
        report(err?.message || "Sign-in failed.");
      }
    } finally {
      if (!controller.signal.aborted) {
        setLoading(false);
      }
    }
  }

  if (mock) {
    return (
      <main className="access">
        <div className="mode">
          <ThemeToggle />
        </div>
        <form onSubmit={submitMock}>
          <div className="intro">
            <div className="seal">
              <ShieldCheck size={43} strokeWidth={1.7} />
            </div>
            <strong>VerifyStack</strong>
            <h1>Sign in</h1>Continue to your verification workspace
          </div>
          <div>
            <label htmlFor="email">Email</label>
            <div className="field">
              <Mail size={18} />
              <input
                id="email"
                placeholder="Sample email address"
                type="email"
                required
                autoComplete="off"
              />
            </div>
          </div>
          <div>
            <label htmlFor="password">Password</label>
            <div className="field">
              <LockKeyhole size={18} />
              <input
                id="password"
                placeholder="8+ sample characters"
                type={visible ? "text" : "password"}
                name="password"
                autoComplete="new-password"
                required
              />
              <button
                type="button"
                aria-label={visible ? "Hide password" : "Show password"}
                onClick={() => toggle(!visible)}
              >
                {visible ? <EyeOff size={18} /> : <Eye size={18} />}
              </button>
            </div>
          </div>
          {error && <div role="alert">{error}</div>}
          <div className="note">Demo only. Never enter real credentials.</div>
          <Button loading={loading}>
            Continue <ArrowRight size={18} />
          </Button>
          <div className="note">
            <Link to="/">Explore the sample dashboard</Link>
            <br />
            Secured sign-in via Cognito · Coming soon
          </div>
        </form>
      </main>
    );
  }

  if (auth.isAuthenticated) {
    return (
      <main className="access">
        <div className="mode">
          <ThemeToggle />
        </div>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            go(destination, { replace: true });
          }}
        >
          <div className="intro">
            <div className="seal">
              <ShieldCheck size={43} strokeWidth={1.7} />
            </div>
            <strong>VerifyStack</strong>
            <h1>Active session</h1>
            Signed in as{" "}
            {auth.principal?.display_name || auth.principal?.subject}
          </div>
          {auth.activeProject && (
            <div className="note">
              Active project: <strong>{auth.activeProject.name}</strong>
            </div>
          )}
          <Button type="submit">
            Open workspace <ArrowRight size={18} />
          </Button>
          <Button
            type="button"
            variant="ghost"
            onClick={() => {
              signOut();
              report("");
            }}
          >
            <LogOut size={16} /> Sign out
          </Button>
        </form>
      </main>
    );
  }

  const displayedError = error || auth.authError;

  return (
    <main className="access">
      <div className="mode">
        <ThemeToggle />
      </div>
      <form onSubmit={submitLive}>
        <div className="intro">
          <div className="seal">
            <ShieldCheck size={43} strokeWidth={1.7} />
          </div>
          <strong>VerifyStack</strong>
          <h1>Sign in</h1>Connect to the VerifyStack control API
        </div>

        <FilterChips
          items={["Local session", "Cognito / Bearer"]}
          value={method}
          onChange={(next) => {
            setMethod(next);
            report("");
          }}
        />

        {method === "Local session" ? (
          <div>
            <label htmlFor="local-email">Operator email (optional)</label>
            <div className="field">
              <Mail size={18} />
              <input
                id="local-email"
                placeholder="operator@verifystack.local"
                type="email"
                autoComplete="off"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
              />
            </div>
          </div>
        ) : (
          <div>
            <label htmlFor="bearer-token">Access token</label>
            <div className="field">
              <KeyRound size={18} />
              <input
                id="bearer-token"
                placeholder="Cognito JWT or scoped CI bearer token"
                type={visible ? "text" : "password"}
                autoComplete="off"
                spellCheck={false}
                required
                value={tokenInput}
                onChange={(e) => setTokenInput(e.target.value)}
              />
              <button
                type="button"
                aria-label={visible ? "Hide token" : "Show token"}
                onClick={() => toggle(!visible)}
              >
                {visible ? <EyeOff size={18} /> : <Eye size={18} />}
              </button>
            </div>
          </div>
        )}

        {displayedError && <div role="alert">{displayedError}</div>}

        <div className="note">
          {method === "Local session"
            ? "Requests a synthetic operator session from /v1/auth/local-session (APP_ENV=local only). Session token stays in memory."
            : "Validated against /v1/me. Session token is kept strictly in memory and cleared on reload or sign-out."}
        </div>

        <Button loading={loading} type="submit">
          Continue <ArrowRight size={18} />
        </Button>
      </form>
    </main>
  );
}
