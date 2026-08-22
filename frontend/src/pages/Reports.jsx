import { useEffect, useState } from "react";
import { listReports, reportDownloadUrl } from "../api/client.js";

export default function Reports() {
  const [reports, setReports] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    listReports()
      .then((res) => setReports(res.data))
      .catch((err) => setError(err.response?.data?.detail || "Failed to load reports."));
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <p className="mono-tag text-signalmuted">MODULE 09</p>
        <h1 className="font-display font-semibold text-2xl mt-1">PDF Reports</h1>
        <p className="text-inkmuted text-sm mt-1">
          Investigation reports generated from the IOC Analyzer. Generate a new one from the{" "}
          <span className="font-body text-signal">IOC Analyzer</span> page after looking up an indicator.
        </p>
      </div>

      {error && <p className="text-riskcrit font-body text-sm">{error}</p>}

      {reports && reports.length === 0 && (
        <p className="text-inkmuted text-sm font-body">No reports generated yet.</p>
      )}

      {reports && reports.length > 0 && (
        <div className="panel divide-y divide-hairline">
          {reports.map((r) => (
            <div key={r.id} className="flex items-center justify-between px-5 py-4">
              <div>
                <p className="text-sm text-ink">{r.report_name}</p>
                <p className="text-inkmuted text-xs font-body mt-1">
                  {r.ioc} · {new Date(r.generated_on).toLocaleString()}
                </p>
              </div>
              <a
                href={reportDownloadUrl(r.id)}
                target="_blank"
                rel="noreferrer"
                className="text-xs font-body text-signal border border-signalmuted rounded px-3 py-1.5 hover:bg-panelraised shrink-0"
              >
                Download
              </a>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
