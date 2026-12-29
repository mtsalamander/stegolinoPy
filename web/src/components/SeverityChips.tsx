/**
 * The severity filter pills: one pill per severity carrying its live
 * count, tinted in the severity color — clicking narrows the findings
 * table to that severity, clicking the active pill clears the filter.
 * The same interaction as the GUI's chips row.
 */
export const SEVERITIES = ["info", "low", "medium", "high"] as const;

export type Severity = (typeof SEVERITIES)[number];

const PILL: Record<Severity, string> = {
  info: "border-sev-info bg-sev-info-tint text-sev-info",
  low: "border-sev-low bg-sev-low-tint text-sev-low",
  medium: "border-sev-medium bg-sev-medium-tint text-sev-medium",
  high: "border-sev-high bg-sev-high-tint text-sev-high",
};

interface SeverityChipsProps {
  counts: Record<string, number>;
  active: Severity | null;
  onToggle: (severity: Severity) => void;
}

export function SeverityChips({ counts, active, onToggle }: SeverityChipsProps) {
  return (
    <div className="flex flex-wrap gap-2">
      {SEVERITIES.map((severity) => {
        const isActive = active === severity;
        const dimmed = active !== null && !isActive;
        return (
          <button
            key={severity}
            type="button"
            aria-pressed={isActive}
            className={`rounded-full border px-2.5 py-0.5 text-xs ${PILL[severity]} ${
              isActive ? "ring-2 ring-ink/50" : ""
            } ${dimmed ? "opacity-60" : ""}`}
            onClick={() => onToggle(severity)}
          >
            {severity} {counts[severity] ?? 0}
          </button>
        );
      })}
    </div>
  );
}
