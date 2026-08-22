import { useState } from "react";
import { ChevronDown, ShieldAlert, Globe2, Radar, Bug, ServerCog, MapPinned, Fingerprint, BookUser, HelpCircle } from "lucide-react";

const SOURCE_META = {
  virustotal: { label: "VirusTotal", icon: ShieldAlert },
  abuseipdb: { label: "AbuseIPDB", icon: Radar },
  ipinfo: { label: "IPinfo", icon: MapPinned },
  alienvault_otx: { label: "AlienVault OTX", icon: Globe2 },
  shodan: { label: "Shodan", icon: ServerCog },
  malwarebazaar: { label: "MalwareBazaar", icon: Bug },
  reverse_dns: { label: "Reverse DNS", icon: Fingerprint },
  whois: { label: "WHOIS", icon: BookUser },
};

const TONE_CLASSES = {
  ok: "text-risklow border-risklow/40",
  warn: "text-riskmed border-riskmed/40",
  crit: "text-riskcrit border-riskcrit/40",
  muted: "text-inkmuted border-hairline",
};

function statusFor(source, data) {
  if (!data) return { text: "Not configured for this indicator type", tone: "muted" };
  if (data.error) return { text: `Source error — ${data.message || "see details"}`, tone: "crit" };

  switch (source) {
    case "virustotal": {
      if (data.found === false) return { text: "Not seen by VirusTotal", tone: "ok" };
      const pct = data.detection_ratio_pct ?? 0;
      return {
        text: `${data.malicious_votes}/${data.total_engines} engines flagged malicious`,
        tone: pct > 40 ? "crit" : pct > 10 ? "warn" : "ok",
      };
    }
    case "abuseipdb": {
      const score = data.abuse_confidence_score ?? 0;
      return {
        text: `Abuse confidence ${score}% · ${data.total_reports} report(s)`,
        tone: score > 60 ? "crit" : score > 20 ? "warn" : "ok",
      };
    }
    case "malwarebazaar":
      return data.found
        ? { text: `Sample match — ${data.signature || "unknown family"}`, tone: "crit" }
        : { text: "No sample match", tone: "ok" };
    case "alienvault_otx": {
      if (data.found === false) return { text: "No OTX pulses for this indicator", tone: "ok" };
      const n = data.pulse_count ?? 0;
      return { text: `${n} community pulse${n === 1 ? "" : "s"}`, tone: n > 0 ? "warn" : "ok" };
    }
    case "shodan": {
      if (data.found === false) return { text: "Not indexed by Shodan", tone: "muted" };
      const vulnCount = (data.vulns || []).length;
      return {
        text: `${(data.open_ports || []).length} open port(s)${vulnCount ? `, ${vulnCount} known vuln(s)` : ""}`,
        tone: vulnCount > 0 ? "crit" : "muted",
      };
    }
    case "ipinfo":
      return { text: `${data.city || "?"}, ${data.country || "?"} — ${data.org || "unknown org"}`, tone: "muted" };
    case "reverse_dns":
      return data.resolved
        ? { text: `PTR: ${(data.hostnames || []).join(", ")}`, tone: "muted" }
        : { text: "No PTR record found", tone: "muted" };
    case "whois":
      return data.found
        ? { text: `Registered via ${data.registrar || "unknown registrar"}`, tone: "muted" }
        : { text: "No WHOIS data available", tone: "muted" };
    default:
      return { text: "See details", tone: "muted" };
  }
}

function detailRows(source, data) {
  if (!data) return [];
  if (data.error) return [["Error", data.message || "Unknown error"]];

  switch (source) {
    case "virustotal":
      return [
        ["Malicious votes", data.malicious_votes],
        ["Suspicious votes", data.suspicious_votes],
        ["Total engines", data.total_engines],
        ["Detection ratio", `${data.detection_ratio_pct}%`],
        ["Reputation", data.reputation ?? "n/a"],
        ["Categories", data.categories ? Object.values(data.categories).join(", ") : "n/a"],
      ];
    case "abuseipdb":
      return [
        ["Abuse confidence score", `${data.abuse_confidence_score}%`],
        ["Total reports", data.total_reports],
        ["Whitelisted", data.is_whitelisted ? "Yes" : "No"],
        ["Country code", data.country_code ?? "n/a"],
        ["ISP", data.isp ?? "n/a"],
        ["Usage type", data.usage_type ?? "n/a"],
        ["Last reported", data.last_reported_at ?? "n/a"],
      ];
    case "ipinfo":
      return [
        ["City", data.city ?? "n/a"],
        ["Region", data.region ?? "n/a"],
        ["Country", data.country ?? "n/a"],
        ["Org / ASN", data.org ?? "n/a"],
        ["Coordinates", data.loc ?? "n/a"],
        ["Hostname", data.hostname ?? "n/a"],
      ];
    case "reverse_dns":
      return [
        ["Resolved", data.resolved ? "Yes" : "No"],
        ["PTR hostname(s)", (data.hostnames || []).join(", ") || "None"],
      ];
    case "whois":
      return data.found
        ? [
          ["Registrar", data.registrar ?? "n/a"],
          ["Organization", data.org ?? "n/a"],
          ["Country", data.country ?? "n/a"],
          ["Created", data.creation_date ?? "n/a"],
          ["Expires", data.expiration_date ?? "n/a"],
          ["Last updated", data.updated_date ?? "n/a"],
          ["Name servers", (data.name_servers || []).join(", ") || "n/a"],
        ]
        : [["Result", "No WHOIS record found"]];
    case "alienvault_otx":
      return [
        ["Pulse count", data.pulse_count],
        ["Pulse names", (data.pulse_names || []).join(", ") || "n/a"],
        ["Tags", (data.tags || []).join(", ") || "n/a"],
        ["Malware families", (data.malware_families || []).join(", ") || "n/a"],
      ];
    case "shodan":
      return [
        ["Open ports", (data.open_ports || []).join(", ") || "n/a"],
        ["Organization", data.org ?? "n/a"],
        ["OS", data.os ?? "n/a"],
        ["Hostnames", (data.hostnames || []).join(", ") || "n/a"],
        ["Known vulnerabilities", (data.vulns || []).join(", ") || "None"],
      ];
    case "malwarebazaar":
      return data.found
        ? [
          ["File type", data.file_type ?? "n/a"],
          ["Signature (family)", data.signature ?? "n/a"],
          ["First seen", data.first_seen ?? "n/a"],
          ["Tags", (data.tags || []).join(", ") || "n/a"],
        ]
        : [["Result", "No sample found in MalwareBazaar"]];
    default:
      return Object.entries(data).map(([k, v]) => [k, typeof v === "object" ? JSON.stringify(v) : String(v)]);
  }
}

/** Collapsible per-source result rows. Click a row's chevron to expand it
 * and see the structured detail for that source, instead of a wall of raw
 * JSON — this is the "Module 2 enrichment results" view. */
export default function SourceResultAccordion({ sources }) {
  const [openSource, setOpenSource] = useState(null);

  return (
    <div className="divide-y divide-hairline border border-hairline rounded-md overflow-hidden">
      {Object.entries(sources || {}).map(([source, data]) => {
        const meta = SOURCE_META[source] || { label: source, icon: HelpCircle };
        const Icon = meta.icon;
        const status = statusFor(source, data);
        const isOpen = openSource === source;
        const rows = detailRows(source, data);

        return (
          <div key={source} className="bg-panel">
            <button
              type="button"
              onClick={() => setOpenSource(isOpen ? null : source)}
              aria-expanded={isOpen}
              className="w-full flex items-center justify-between gap-3 px-4 py-3 hover:bg-panelraised/60 transition-colors text-left"
            >
              <div className="flex items-center gap-3 min-w-0">
                <Icon size={16} className="text-signal shrink-0" />
                <span className="font-body text-sm text-ink shrink-0">{meta.label}</span>
              </div>
              <div className="flex items-center gap-3 min-w-0">
                <span className={`text-xs font-body px-2 py-0.5 rounded border truncate ${TONE_CLASSES[status.tone]}`}>
                  {status.text}
                </span>
                <ChevronDown
                  size={16}
                  className={`text-inkmuted shrink-0 transition-transform duration-200 ${isOpen ? "rotate-180" : ""}`}
                />
              </div>
            </button>

            <div className={`grid transition-all duration-200 ease-in-out ${isOpen ? "grid-rows-[1fr] opacity-100" : "grid-rows-[0fr] opacity-0"}`}>
              <div className="overflow-hidden">
                <div className="px-4 pb-4 pt-1 border-t border-hairline/60">
                  {rows.length ? (
                    <dl className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-3 mt-3">
                      {rows.map(([label, value]) => (
                        <div key={label}>
                          <dt className="text-inkmuted text-[11px] font-body uppercase tracking-wide">{label}</dt>
                          <dd className="text-ink font-body text-xs break-words mt-0.5">{String(value)}</dd>
                        </div>
                      ))}
                    </dl>
                  ) : (
                    <p className="text-inkmuted text-xs font-body mt-3">No additional detail.</p>
                  )}
                </div>
              </div>
            </div>
          </div>
        );
      })}
    </div>
  );
}
