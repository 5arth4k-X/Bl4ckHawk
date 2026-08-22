import { NavLink } from "react-router-dom";

const links = [
  { to: "/", label: "Dashboard", eyebrow: "01" },
  { to: "/ioc", label: "IOC Analyzer", eyebrow: "02" },
  { to: "/cve", label: "CVE Intel", eyebrow: "03" },
  { to: "/mitre", label: "MITRE ATT&CK", eyebrow: "04" },
  { to: "/correlation", label: "Correlation", eyebrow: "05" },
  { to: "/feed", label: "Feed Import", eyebrow: "08" },
  { to: "/reports", label: "Reports", eyebrow: "09" },
];

export default function Navbar() {
  return (
    <aside className="w-60 shrink-0 border-r border-hairline bg-panel/60 flex flex-col sticky top-0 h-screen overflow-y-auto">
      <div className="px-5 py-6 border-b border-hairline">
        <div className="flex items-center gap-2">
          <span className="text-signal text-xl">◎</span>
          <span className="font-display font-semibold text-lg tracking-tight">Bl4ckHawk</span>
        </div>
        <p className="text-inkmuted text-xs mt-1 font-body">v 1.0</p>
      </div>

      <nav className="flex-1 px-3 py-4 space-y-1">
        {links.map((l) => (
          <NavLink
            key={l.to}
            to={l.to}
            end={l.to === "/"}
            className={({ isActive }) =>
              `flex items-center gap-3 px-3 py-2 rounded-md text-sm transition-colors ${isActive
                ? "bg-panelraised text-signal border border-hairline"
                : "text-inkmuted hover:text-ink hover:bg-panelraised/50"
              }`
            }
          >
            <span className="mono-tag text-inkmuted">{l.eyebrow}</span>
            {l.label}
          </NavLink>
        ))}
      </nav>


    </aside>
  );
}