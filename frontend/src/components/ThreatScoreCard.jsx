const SEVERITY_COLOR = {
  low: "text-risklow border-risklow",
  medium: "text-riskmed border-riskmed",
  high: "text-riskhigh border-riskhigh",
  critical: "text-riskcrit border-riskcrit",
};

export default function ThreatScoreCard({ score, severity, sourcesUsed = [] }) {
  const colorClass = SEVERITY_COLOR[severity] || SEVERITY_COLOR.low;

  return (
    <div className="panel p-6 flex items-center gap-6">
      <div className={`relative w-28 h-28 rounded-full border-2 ${colorClass} flex items-center justify-center overflow-hidden`}>
        {/* Radar sweep signature element */}
        <div
          className="radar-sweep absolute inset-0"
          style={{
            background:
              "conic-gradient(from 0deg, rgba(255,176,32,0.35), transparent 35%)",
          }}
        />
        <div className="relative z-10 text-center">
          <div className="font-display font-bold text-3xl leading-none">{score}</div>
          <div className="text-[10px] font-body text-inkmuted mt-1">/ 100</div>
        </div>
      </div>

      <div>
        <p className={`font-display font-semibold uppercase tracking-wide text-sm ${colorClass.split(" ")[0]}`}>
          {severity} risk
        </p>
        <p className="text-inkmuted text-sm mt-1">
          Corroborated by {sourcesUsed.length} source{sourcesUsed.length === 1 ? "" : "s"}
        </p>
        {sourcesUsed.length > 0 && (
          <div className="flex flex-wrap gap-1.5 mt-2">
            {sourcesUsed.map((s) => (
              <span key={s} className="mono-tag px-2 py-0.5 rounded bg-panelraised border border-hairline text-inkmuted">
                {s}
              </span>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
