/**
 * The login gate: a password prompt over a dimmed overlay, shown when the
 * server is configured with a password and this browser holds no valid
 * session. A correct password sets the session cookie and calls onUnlocked;
 * a wrong one or a throttle surfaces the server's keyed error. Unlike the
 * confirm dialog it cannot be dismissed — Escape and overlay clicks do
 * nothing until the server says yes.
 */
import { useEffect, useRef, useState } from "react";
import { api } from "../api";
import { describeApiError, useI18n } from "../i18n";

const INPUT_CLASS =
  "rounded-md border border-edge bg-canvas px-2 py-1 text-sm text-ink focus:border-accent focus:outline-none disabled:opacity-50";

interface LoginOverlayProps {
  onUnlocked: () => void;
}

export function LoginOverlay({ onUnlocked }: LoginOverlayProps) {
  const { t } = useI18n();
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    inputRef.current?.focus();
  }, []);

  const submit = async (): Promise<void> => {
    if (busy) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await api.login(password);
      onUnlocked();
    } catch (err) {
      setError(describeApiError(err, t));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-6">
      <div
        role="dialog"
        aria-modal="true"
        aria-label={t("web_auth_title")}
        className="w-full max-w-sm rounded-lg border border-edge bg-card p-5 shadow-xl"
      >
        <h2 className="text-base font-semibold text-ink">{t("web_auth_title")}</h2>
        <p className="mt-3 text-sm text-muted">{t("web_auth_prompt")}</p>
        <form
          className="mt-4 space-y-4"
          onSubmit={(event) => {
            event.preventDefault();
            void submit();
          }}
        >
          <label className="flex flex-col gap-1 text-sm text-muted">
            <span>{t("web_auth_password")}</span>
            <input
              ref={inputRef}
              type="password"
              autoComplete="current-password"
              className={INPUT_CLASS}
              value={password}
              disabled={busy}
              onChange={(event) => setPassword(event.target.value)}
            />
          </label>
          {error !== null && <p className="text-sm text-danger">{error}</p>}
          <button
            type="submit"
            disabled={busy}
            className="rounded-md bg-accent px-4 py-1.5 text-sm font-medium text-white hover:bg-accent-bright disabled:opacity-50"
          >
            {t("web_auth_submit")}
          </button>
        </form>
      </div>
    </div>
  );
}