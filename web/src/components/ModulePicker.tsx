/**
 * The module checklist: every module the server offers, all checked by
 * default (mirroring the GUI), with cve pinned on — its checkbox is
 * disabled so it can never be unchecked, exactly like the tkinter app's
 * reverted toggle. Toggling a checkbox or clicking a name shows that
 * module's help text underneath, falling back to help.custom like the
 * GUI's _module_help.
 */
import { useI18n } from "../i18n";
import type { ModuleInfo } from "../api";

const PINNED_MODULE = "cve";

interface ModulePickerProps {
  modules: ModuleInfo[];
  selected: ReadonlySet<string>;
  helpName: string | null;
  onToggle: (name: string) => void;
  onHelp: (name: string) => void;
}

export function ModulePicker({
  modules,
  selected,
  helpName,
  onToggle,
  onHelp,
}: ModulePickerProps) {
  const { t, has } = useI18n();
  const helpKey =
    helpName !== null && has(`help.${helpName}`)
      ? `help.${helpName}`
      : "help.custom";
  return (
    <div>
      <div className="flex flex-wrap gap-x-4 gap-y-1.5">
        {modules.map((module) => {
          const pinned = module.name === PINNED_MODULE;
          return (
            <label
              key={module.name}
              className="flex items-center gap-1.5 text-sm text-ink"
            >
              <input
                type="checkbox"
                className="accent-accent"
                checked={pinned || selected.has(module.name)}
                disabled={pinned}
                onChange={() => {
                  onToggle(module.name);
                  onHelp(module.name);
                }}
              />
              <button
                type="button"
                className="hover:text-accent-bright"
                onClick={() => onHelp(module.name)}
              >
                {module.name}
              </button>
            </label>
          );
        })}
      </div>
      {helpName !== null && (
        <p className="mt-2 text-xs text-muted">{t(helpKey)}</p>
      )}
    </div>
  );
}
