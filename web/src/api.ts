/**
 * Typed client for the web backend's REST API: one request helper that
 * speaks the app's single error envelope ({"error": {key, params,
 * message}}), plus one object mapping every route the SPA uses. Exports
 * are URLs the browser downloads directly — they never round-trip fetch.
 */

export interface Health {
  status: string;
  version: string;
}

export interface ModuleInfo {
  name: string;
  timeout_floor: number;
}

export interface Limits {
  timeout_min: number;
  timeout_max: number;
  concurrency_min: number;
  concurrency_max: number;
  concurrency_default: number;
}

export interface ModulesResponse {
  modules: ModuleInfo[];
  limits: Limits;
}

export interface TimingProfile {
  name: string;
  timeout: number;
  concurrency: number;
  builtin: boolean;
}

export interface ProfileBody {
  name: string;
  timeout: number;
  concurrency: number;
}

export interface ProfilesResponse {
  profiles: TimingProfile[];
}

export interface SavedProfileResponse {
  profile: TimingProfile;
}

export interface LanguageInfo {
  code: string;
  name: string;
}

export interface LanguagesResponse {
  languages: LanguageInfo[];
}

export interface TranslationResponse {
  code: string;
  name: string;
  translations: Record<string, string>;
}

export interface PolicyBody {
  mode: string;
  allow: string[];
  deny: string[];
}

export interface ScanBody {
  spec: string;
  ports: string[] | null;
  timeout: number;
  concurrency: number;
  modules: string[];
  policy: PolicyBody;
}

export interface ValidateResponse {
  n_targets: number;
  public_hosts: string[];
  public_count: number;
  truncated: boolean;
}

export interface JobProgress {
  done: number;
  total: number;
  elapsed: number;
}

export interface Job {
  id: string;
  status: string;
  spec: string;
  ports: string[] | null;
  timeout: number;
  concurrency: number;
  modules: string[];
  n_targets: number;
  n_findings: number;
  progress: JobProgress;
  started_at: number;
  finished_at: number | null;
  history_id: number | null;
  error: string | null;
}

export interface TargetRef {
  host: string;
  port: number | null;
}

export interface FrameRecord {
  direction: string;
  size: number;
}

export interface FindingSummary {
  module: string;
  target: TargetRef;
  severity: string;
  summary: string;
  key: string;
  data: Record<string, unknown>;
  frames: FrameRecord[];
  osi_layer: number | null;
  duration_s?: number;
}

export interface FindingJson {
  module: string;
  target: TargetRef;
  severity: string;
  summary: string;
  key: string;
  data: Record<string, unknown>;
  capture: string | null;
  frames: FrameRecord[];
  osi_layer: number | null;
}

export interface LayerField {
  name: string;
  value: string;
  offset: number;
  length: number;
}

export interface LayerNode {
  name: string;
  fields: LayerField[];
  children: LayerNode[];
}

export interface FindingDetailResponse {
  finding: FindingJson;
  hexdump: string;
  osi: LayerNode | null;
  frames: LayerNode | null;
}

export interface HistoryRecord {
  id: number;
  started_at: number;
  finished_at: number | null;
  n_targets: number;
  n_findings: number;
  origin: "scan" | "import";
}

export interface JobsResponse {
  jobs: Job[];
}

export interface JobResponse {
  job: Job;
}

export interface FindingsResponse {
  findings: FindingSummary[];
}

export interface HistoryResponse {
  scans: HistoryRecord[];
}

export interface HistoryScanResponse {
  scan_id: number;
  findings: FindingJson[];
}

export interface HistoryDiffResponse {
  new: FindingJson[];
  resolved: FindingJson[];
}

export interface DeviceInfo {
  ip: string;
  mac: string;
  vendor: string;
  ports: number[];
  live: boolean;
  hostname: string;
  latency_ms: number | null;
  interface: string;
}

export interface DeviceJob {
  id: string;
  status: string;
  networks: string[];
  timeout: number;
  concurrency: number;
  n_devices: number;
  live: number;
  blocked: number;
  started_at: number;
  finished_at: number | null;
  error: string | null;
}

export interface DevicesBody {
  networks: string[];
  timeout: number;
  concurrency: number;
}

export interface DevicesResponse {
  jobs: DeviceJob[];
}

/** The POST reply: the job alone, before any device has been discovered. */
export interface StartedDeviceJobResponse {
  job: DeviceJob;
}

export interface DeviceJobResponse {
  job: DeviceJob;
  devices: DeviceInfo[];
}

export interface ImportResult {
  history_id: number;
  n_findings: number;
  origin: string;
}

export interface SelfTestResult {
  ok: boolean;
  count: number;
  error: string | null;
  findings: FindingSummary[];
}

export interface MascotSize {
  width: number;
  height: number;
}

export interface MascotPersonality {
  name: string;
  tempo_ms: number;
  notes: string[];
  react: string;
  intro_key: string;
  label_key: string;
  frames: string[][];
  size: MascotSize;
}

export interface MascotPayload {
  default: string;
  personalities: MascotPersonality[];
  palettes: Record<string, Record<string, string>>;
}

export interface CveRecord {
  id: string;
  severity: string;
  base_score: number | null;
  published: string;
  last_modified: string;
  status: string;
  description: string;
  source: string;
}

export interface CveHit {
  scan_id: number;
  host: string;
  port: number | null;
  /** Bare IANA service name; "" when the row carries no port. */
  service: string;
  severity: string;
  summary: string;
  product: string;
  version: string;
  /** CPE match string; "" for the per-hit rows, exactly as the GUI renders them. */
  cpe: string;
  cve: CveRecord;
}

export interface CveHitsResponse {
  hits: CveHit[];
}

export interface I18nRef {
  key: string;
  params: Record<string, string>;
}

export interface FlowStepJson {
  lane: string;
  direction: string;
  direction_key: string;
  label: I18nRef;
  detail: I18nRef;
}

export interface FlowStepsResponse {
  steps: FlowStepJson[];
}

export interface FlowModulesResponse {
  modules: string[];
}

/**
 * A pipeline stage's token params are the server's raw values — counts, name
 * lists — not the rendered strings, so the client joins lists exactly as
 * pipeline.render_stage_token() does. Hence its own ref type: I18nRef.params
 * is honest for flow steps (all strings) but not for these.
 */
export interface PipelineToken {
  key: string;
  params: Record<string, unknown>;
}

export interface PipelineStage {
  id: string;
  label_key: string;
  icon: string;
  token: PipelineToken;
}

export interface PipelineStagesResponse {
  stages: PipelineStage[];
}

export interface SessionStatus {
  authenticated: boolean;
}

export class ApiError extends Error {
  readonly key: string;
  readonly params: Record<string, unknown>;

  constructor(key: string, params: Record<string, unknown>, message: string) {
    super(message);
    this.name = "ApiError";
    this.key = key;
    this.params = params;
  }
}

interface ErrorEnvelope {
  error?: { key?: string; params?: Record<string, unknown>; message?: string };
}

async function errorFrom(resp: Response): Promise<ApiError> {
  try {
    const body = (await resp.json()) as ErrorEnvelope;
    const detail = body.error;
    if (detail !== undefined) {
      return new ApiError(
        detail.key ?? "",
        detail.params ?? {},
        detail.message ?? `HTTP ${resp.status}`,
      );
    }
  } catch {
    // Non-JSON body (proxy error, dead server): the status line is all we have.
  }
  return new ApiError("", {}, `HTTP ${resp.status} ${resp.statusText}`);
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(path, init);
  if (!resp.ok) {
    throw await errorFrom(resp);
  }
  return (await resp.json()) as T;
}

async function requestEmpty(path: string, init?: RequestInit): Promise<void> {
  const resp = await fetch(path, init);
  if (!resp.ok) {
    throw await errorFrom(resp);
  }
}

function jsonPost(body: unknown): RequestInit {
  return {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  };
}

/**
 * The import routes read the raw request body — no content sniffing, no
 * multipart form — so the body goes up as the file's bytes with no
 * Content-Type header at all.
 */
function rawPost(body: ArrayBuffer): RequestInit {
  return { method: "POST", body };
}

export function exportUrl(jobId: string, format: string): string {
  return `/api/scans/${encodeURIComponent(jobId)}/export?format=${encodeURIComponent(format)}`;
}

export function historyExportUrl(scanId: number, format: string): string {
  return `/api/history/${scanId}/export?format=${encodeURIComponent(format)}`;
}

export const api = {
  health: () => request<Health>("/api/health"),
  modules: () => request<ModulesResponse>("/api/modules"),
  listProfiles: () => request<ProfilesResponse>("/api/profiles"),
  saveProfile: (body: ProfileBody) =>
    request<SavedProfileResponse>("/api/profiles", jsonPost(body)),
  deleteProfile: (name: string) =>
    requestEmpty(`/api/profiles/${encodeURIComponent(name)}`, { method: "DELETE" }),
  languages: () => request<LanguagesResponse>("/api/i18n"),
  translations: (lang: string) =>
    request<TranslationResponse>(`/api/i18n/${encodeURIComponent(lang)}`),
  validateScan: (body: ScanBody) =>
    request<ValidateResponse>("/api/scans/validate", jsonPost(body)),
  createScan: (body: ScanBody) => request<JobResponse>("/api/scans", jsonPost(body)),
  listScans: () => request<JobsResponse>("/api/scans"),
  getScan: (id: string) => request<JobResponse>(`/api/scans/${encodeURIComponent(id)}`),
  getFindings: (id: string) =>
    request<FindingsResponse>(`/api/scans/${encodeURIComponent(id)}/findings`),
  getFindingDetail: (id: string, index: number) =>
    request<FindingDetailResponse>(`/api/scans/${encodeURIComponent(id)}/findings/${index}`),
  cancelScan: (id: string) =>
    requestEmpty(`/api/scans/${encodeURIComponent(id)}/cancel`, { method: "POST" }),
  startDevices: (body: DevicesBody) =>
    request<StartedDeviceJobResponse>("/api/devices", jsonPost(body)),
  listDevices: () => request<DevicesResponse>("/api/devices"),
  getDevice: (id: string) => request<DeviceJobResponse>(`/api/devices/${encodeURIComponent(id)}`),
  deleteDevice: (id: string) =>
    requestEmpty(`/api/devices/${encodeURIComponent(id)}`, { method: "DELETE" }),
  listHistory: () => request<HistoryResponse>("/api/history"),
  getHistoryScan: (id: number) => request<HistoryScanResponse>(`/api/history/${id}`),
  deleteHistory: (id: number) => requestEmpty(`/api/history/${id}`, { method: "DELETE" }),
  historyDiff: (old: number, next: number) =>
    request<HistoryDiffResponse>(`/api/history/diff?old=${old}&new=${next}`),
  importJson: (bytes: ArrayBuffer) =>
    request<ImportResult>("/api/import/json", rawPost(bytes)),
  importPcap: (bytes: ArrayBuffer) =>
    request<ImportResult>("/api/import/pcap", rawPost(bytes)),
  selfTest: (modules: string[] | null) =>
    request<SelfTestResult>("/api/selftest", jsonPost({ modules })),
  mascot: () => request<MascotPayload>("/api/mascot"),
  cveHits: () => request<CveHitsResponse>("/api/cve"),
  flowModules: () => request<FlowModulesResponse>("/api/flow/modules"),
  flowSteps: (module: string, host: string) =>
    request<FlowStepsResponse>(
      `/api/flow/steps?${new URLSearchParams({ module, host }).toString()}`,
    ),
  pipelineStages: (jobId: string) =>
    request<PipelineStagesResponse>(`/api/pipeline/stages?job_id=${encodeURIComponent(jobId)}`),
  session: () => request<SessionStatus>("/api/auth/session"),
  login: (password: string) => request<SessionStatus>("/api/auth/login", jsonPost({ password })),
  logout: () => requestEmpty("/api/auth/logout", { method: "POST" }),
};
