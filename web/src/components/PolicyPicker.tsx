/**
 * The scan-restriction picker: the three restriction modes as radios with
 * the active mode's explanation underneath — the same modes and help
 * texts as the GUI's policy row.
 */
import { useI18n } from "../i18n";

export type PolicyMode = "private" | "public" | "any";

const MODES: readonly PolicyMode[] = ["private", "public", "any"];

interface PolicyPickerProps {
  mode: PolicyMode;
  onMode: (mode: PolicyMode) => void;
}

export function PolicyPicker({ mode, onMode }: PolicyPickerProps) {
  const { t } = useI18n();
  return (
    <div>
      <div className="flex flex-wrap gap-4">
        {MODES.map((candidate) => (
          <label
            key={candidate}
            className="flex items-center gap-1.5 text-sm text-ink"
          >
            <input
              type="radio"
              className="accent-accent"
              checked={mode === candidate}
              onChange={() => onMode(candidate)}
            />
            {t(`policy_${candidate}`)}
          </label>
        ))}
      </div>
      <p className="mt-1.5 text-xs text-muted">{t(`policy_${mode}_info`)}</p>
    </div>
  );
}
