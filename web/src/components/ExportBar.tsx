/**
 * The export bar: four download links (JSON, CSV, HTML, PCAP) for the
 * selected job — plain anchors so the browser drives the download; the
 * labels render disabled-looking spans until a job is selected.
 */
import { exportUrl } from "../api";
import { useI18n } from "../i18n";

const FORMATS = ["json", "csv", "html", "pcap"] as const;

interface ExportBarProps {
  jobId: string | null;
}

export function ExportBar({ jobId }: ExportBarProps) {
  const { t } = useI18n();
  return (
    <div className="flex flex-wrap items-center gap-2">
      {FORMATS.map((format) => {
        const label = t(`export_${format}`);
        return jobId === null ? (
          <span
            key={format}
            aria-disabled="true"
            className="cursor-not-allowed rounded-md border border-edge px-3 py-1.5 text-sm text-muted opacity-50"
          >
            {label}
          </span>
        ) : (
          <a
            key={format}
            href={exportUrl(jobId, format)}
            download
            className="rounded-md border border-edge px-3 py-1.5 text-sm text-ink hover:border-accent hover:text-accent-bright"
          >
            {label}
          </a>
        );
      })}
    </div>
  );
}
