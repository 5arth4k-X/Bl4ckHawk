export default function StatCard({ label, value, eyebrow }) {
  return (
    <div className="panel p-5">
      {eyebrow && <p className="mono-tag text-signalmuted mb-2">{eyebrow}</p>}
      <p className="font-display font-bold text-2xl">{value}</p>
      <p className="text-inkmuted text-sm mt-1">{label}</p>
    </div>
  );
}
