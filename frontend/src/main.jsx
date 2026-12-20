import { Drawer } from "./components/ui/Drawer";
import { mock } from "./lib/api";
import "@fontsource-variable/plus-jakarta-sans";
import "@fontsource-variable/jetbrains-mono";
import "./styles/tokens.css";
import "./styles/themes.css";
import "./styles/base.css";
import "./styles/polish.css";
import "./styles/soft.css";
import "./styles/emerald.css";
import "./styles/reference.css";
import "./styles/motion.css";
import "./styles/glass.css";
import css from "./styles/App.module.css";
import { createRoot } from "react-dom/client";
import { BrowserRouter, useLocation } from "react-router-dom";
import { useState } from "react";
import { Sidebar } from "./components/layout/Sidebar";
import { TopBar } from "./components/layout/TopBar";
import { Router } from "./routes";
function App() {
  const [open, show] = useState(false);
  const [small, set] = useState(false);
  const { pathname } = useLocation();
  if (pathname === "/sign-in") return <Router />;
  return (
    <div className={css.shell + " " + (small ? css.small : "")}>
      <Sidebar small={small} toggle={() => set(!small)} />
      <div>
        <TopBar open={() => show(true)} />
        {open && <Drawer close={() => show(false)} />}
        <main>
          {mock && pathname !== "/" && (
            <small className="mobile previewLabel">Sample workspace</small>
          )}
          <Router />
        </main>
      </div>
    </div>
  );
}
createRoot(document.querySelector("#root")).render(
  <BrowserRouter>
    <App />
  </BrowserRouter>,
);
