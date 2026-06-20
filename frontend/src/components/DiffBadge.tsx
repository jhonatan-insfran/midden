export function SeverityBadge({ severity }: { severity: string }) {
  return <span className={`badge sev-${severity}`}>{severity}</span>;
}

export function StatusBadge({ status }: { status: string }) {
  if (status === "new") return <span className="badge badge-new">nuevo</span>;
  return <span className="badge badge-existing">existente</span>;
}
