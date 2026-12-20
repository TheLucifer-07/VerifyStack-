import { ArrowLeft } from "lucide-react";
import { useLocation, useNavigate } from "react-router-dom";
import styles from "./PageHeader.module.css";

export function PageHeader({ title, subtitle, children }) {
  const navigate = useNavigate();
  const { pathname } = useLocation();

  function back() {
    // BrowserRouter indexes entries within the app. A direct link starts at zero.
    if (window.history.state?.idx > 0) {
      navigate(-1);
      return;
    }
    const parent = pathname.match(/^\/(runs|rules)\/[^/]+\/?$/);
    navigate(parent ? "/" + parent[1] : "/", { replace: true });
  }

  return (
    <div className="row heading">
      <div className={styles.title}>
        <button
          type="button"
          className={styles.back}
          onClick={back}
          aria-label="Back"
          title="Back"
        >
          <ArrowLeft size={20} aria-hidden="true" />
        </button>
        <div>
          <h1>{title}</h1>
          {subtitle}
        </div>
      </div>
      {children && <div className="row">{children}</div>}
    </div>
  );
}
