/**
 * The live event feed client: one WebSocket per job speaking the server's
 * snapshot-then-events protocol. Every event carries a monotonic seq; a gap
 * (a dropped event) or a reconnect fires onResync so REST — the
 * authoritative store — re-baselines the findings list. Reconnects use
 * exponential backoff while the job is still live; a terminal event or a
 * 4404 (unknown job) ends the feed for good.
 */
import type { FindingSummary, Job } from "./api";

export interface SnapshotEvent {
  type: "snapshot";
  seq: number;
  job: Job;
}

export interface ProgressEvent {
  type: "progress";
  seq: number;
  done: number;
  total: number;
  elapsed: number;
}

export interface FindingEvent {
  type: "finding";
  seq: number;
  finding: FindingSummary;
  duration: number;
}

export interface StatusEvent {
  type: "status";
  seq: number;
  status: string;
}

export interface DoneEvent {
  type: "done";
  seq: number;
  status: string;
  history_id: number | null;
  n_findings: number;
}

export interface ErrorEvent {
  type: "error";
  seq: number;
  message: string;
}

export type WsEvent =
  | SnapshotEvent
  | ProgressEvent
  | FindingEvent
  | StatusEvent
  | DoneEvent
  | ErrorEvent;

export type FeedStatus = "connecting" | "open" | "reconnecting" | "ended" | "closed";

export interface ScanFeedOptions {
  onEvent: (event: WsEvent) => void;
  onResync: () => void;
  onStatus: (status: FeedStatus) => void;
}

const TERMINAL_TYPES = new Set(["done", "error"]);
const BACKOFF_START_MS = 500;
const BACKOFF_MAX_MS = 8000;
const UNKNOWN_JOB_CLOSE = 4404;

export class ScanFeed {
  private readonly jobId: string;
  private readonly opts: ScanFeedOptions;
  private ws: WebSocket | null = null;
  private lastSeq = 0;
  private attempts = 0;
  private gotSnapshot = false;
  private ended = false;
  private closedByUser = false;
  private timer: ReturnType<typeof setTimeout> | null = null;

  constructor(jobId: string, opts: ScanFeedOptions) {
    this.jobId = jobId;
    this.opts = opts;
  }

  start(): void {
    this.closedByUser = false;
    this.opts.onStatus("connecting");
    this.connect();
  }

  close(): void {
    this.closedByUser = true;
    if (this.timer !== null) {
      clearTimeout(this.timer);
      this.timer = null;
    }
    this.ws?.close();
    this.opts.onStatus("closed");
  }

  private connect(): void {
    const scheme = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(
      `${scheme}://${location.host}/ws/scans/${encodeURIComponent(this.jobId)}`,
    );
    this.ws = ws;
    ws.onopen = () => {
      this.attempts = 0;
      this.opts.onStatus("open");
    };
    ws.onmessage = (message: MessageEvent<string>) => {
      const event = JSON.parse(message.data) as WsEvent;
      this.consume(event);
    };
    ws.onclose = (event: CloseEvent) => {
      if (this.closedByUser) {
        return;
      }
      if (event.code === UNKNOWN_JOB_CLOSE || this.ended) {
        this.ended = true;
        this.opts.onStatus("ended");
        return;
      }
      this.scheduleReconnect();
    };
    ws.onerror = () => {
      ws.close();
    };
  }

  private consume(event: WsEvent): void {
    if (event.type === "snapshot") {
      // A second snapshot means the socket reconnected: the findings list
      // accumulated before the drop may be stale or duplicated, so REST
      // re-baselines it. The first snapshot is the component's initial load.
      if (this.gotSnapshot) {
        this.opts.onResync();
      }
      this.gotSnapshot = true;
      this.lastSeq = event.seq;
    } else {
      if (this.lastSeq > 0 && event.seq !== this.lastSeq + 1) {
        this.opts.onResync();
      }
      this.lastSeq = event.seq;
    }
    this.opts.onEvent(event);
    if (TERMINAL_TYPES.has(event.type)) {
      this.ended = true;
      this.ws?.close();
    }
  }

  private scheduleReconnect(): void {
    const delay = Math.min(BACKOFF_START_MS * 2 ** this.attempts, BACKOFF_MAX_MS);
    this.attempts += 1;
    this.opts.onStatus("reconnecting");
    this.timer = setTimeout(() => {
      this.timer = null;
      this.connect();
    }, delay);
  }
}
