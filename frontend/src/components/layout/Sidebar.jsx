import { ActiveBackground } from "../ui/Motion";
import { NavLink, Link } from "react-router-dom";
import {
  ShieldCheck,
  House,
  Files,
  Layers,
  Server,
  FileCheck,
  PanelLeft,
} from "lucide-react";
export function Sidebar({ small, toggle, close }) {
  return (
    <aside>
      <div className="brand">
        <Layers size={28} />
        {!small && (
          <span>
            VerifyStack<em>Verify. Secure. Deploy.</em>
          </span>
        )}
      </div>
      <nav>
        {["Overview", "Runs", "Evidence", "Rules", "Releases", "Runners"].map(
          (name, i) => {
            const label =
              { Overview: "Dashboard", Runs: "Verifications" }[name] || name;
            const Icon = [House, ShieldCheck, FileCheck, Files, Layers, Server][
              i
            ];
            return (
              <NavLink
                key={name}
                title={label}
                aria-label={label}
                onClick={close}
                to={i ? "/" + name.toLowerCase() : "/"}
              >
                {({ isActive }) => (
                  <>
                    {isActive && toggle && <ActiveBackground />}
                    <Icon size={19} />
                    {!small && label}
                  </>
                )}
              </NavLink>
            );
          },
        )}
      </nav>
      {!small && toggle && (
        <div className="promo">
          <ShieldCheck size={40} />
          <strong>Continuous Authorization Verification</strong>Build with
          confidence.<Link to="/rules">View rules →</Link>
        </div>
      )}
      {toggle && (
        <button aria-label="Toggle navigation" onClick={toggle}>
          <PanelLeft size={18} />
          {!small && "Collapse"}
        </button>
      )}
    </aside>
  );
}
