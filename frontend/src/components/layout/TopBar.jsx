import { Menu, Search, ChevronDown, LogIn } from "lucide-react";
import { useNavigate, Link } from "react-router-dom";
import { useEffect, useRef } from "react";
import { ThemeToggle } from "./ThemeToggle";
export function TopBar({ open }) {
  const go = useNavigate(),
    input = useRef(null),
    menu = useRef(null);
  useEffect(() => {
    function key(e) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        input.current.focus();
      }
      if (e.key === "Escape") menu.current.open = false;
    }
    function outside(e) {
      if (!menu.current.contains(e.target)) menu.current.open = false;
    }
    document.addEventListener("keydown", key);
    document.addEventListener("click", outside);
    return () => {
      document.removeEventListener("keydown", key);
      document.removeEventListener("click", outside);
    };
  }, []);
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
      <ThemeToggle />
      <details ref={menu}>
        <summary aria-label="User menu">
          <span className="avatar">VS</span>
          <span className="desktop identity">
            VerifyStack<small>Account</small>
          </span>
          <ChevronDown className="desktop" size={15} />
        </summary>
        <Link className="menu" to="/sign-in">
          <LogIn size={16} />
          Sign in
        </Link>
      </details>
    </header>
  );
}
