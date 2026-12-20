import { Mail, LockKeyhole, Eye, EyeOff, ArrowRight } from "lucide-react";
import { Link } from "react-router-dom";
import { ThemeToggle } from "../components/layout/ThemeToggle";
import { Button } from "../components/ui/Button";
import { ShieldCheck } from "lucide-react";
import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { signIn, mock } from "../lib/api";
export default function SignIn() {
  const [loading, set] = useState(false),
    [error, report] = useState(""),
    go = useNavigate();
  async function submit(e) {
    e.preventDefault();
    set(true);
    report("");
    const form = e.currentTarget;
    try {
      await signIn(form.elements.password.value.length >= 8);
      go("/");
    } catch (err) {
      report(err.message);
    } finally {
      form.reset();
      set(false);
    }
  }

  const [visible, toggle] = useState(false);
  return (
    <main className="access">
      <div className="mode">
        <ThemeToggle />
      </div>
      <form onSubmit={submit}>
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
              disabled={!mock}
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
              disabled={!mock}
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
        <div className="note">
          {mock
            ? "Demo only. Never enter real credentials."
            : "Secured sign-in via Cognito · Coming soon"}
        </div>
        <Button loading={loading} disabled={!mock}>
          Continue <ArrowRight size={18} />
        </Button>
        {mock && (
          <div className="note">
            <Link to="/">Explore the sample dashboard</Link>
            <br />
            Secured sign-in via Cognito · Coming soon
          </div>
        )}
      </form>
    </main>
  );
}
