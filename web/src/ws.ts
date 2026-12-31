/**
 * The live event feed clients: one WebSocket per job speaking the server's
 * snapshot-then-events protocol. Every event carries a monotonic seq; a gap
 * (a dropped event) or a reconnect fires onResync so REST — the
 * authoritative store — re-baselines the list. Reconnects use exponential
 * backoff while the job is still live; a terminal event, a 4401
 * (unauthorized), or a 4404 (unknown job) ends the feed for good. ScanFeed
 * and DeviceFeed share all of that through the module-private SocketFeed
 * and differ only in the path they dial and the events they type.
 */
import type { DeviceInfo, DeviceJob, FindingSummary, Job } from "./api";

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

export interface DeviceSnapshotEvent {
  type: "snapshot";
  seq: number;
  job: DeviceJob;
  devices: DeviceInfo[];
}

export interface DeviceUpdateEvent {
  type: "device";
  seq: number;
  device: DeviceInfo;
}

export interface DeviceDoneEvent {
  type: "done";
  seq: number;
  status: string;
  live: number;
  blocked: number;
  n_devices: number;
}

export interface DeviceErrorEvent {
  type: "error";
  seq: number;
  message: string;
}

export type DeviceWsEvent =
  | DeviceSnapshotEvent
  | DeviceUpdateEvent
  | DeviceDoneEvent
  | DeviceErrorEvent;

export type FeedStatus = "connecting" | "open" | "reconnecting" | "ended" | "closed";

interface FeedOptions<TEvent> {
  onEvent: (event: TEvent) => void;
  onResync: () => void;
  onStatus: (status: FeedStatus) => void;
}

export type ScanFeedOptions = FeedOptions<WsEvent>;

export type DeviceFeedOptions = FeedOptions<DeviceWsEvent>;

const TERMINAL_TYPES = new Set(["done", "error"]);
const BACKOFF_START_MS = 500;
const BACKOFF_MAX_MS = 8000;
const UNKNOWN_JOB_CLOSE = 4404;
const AUTH_CLOSE = 4401;

/**
 * The socket mechanics both feeds share, written once: dial, exponential
 * backoff, seq-gap detection, and terminal-event teardown. The two feeds
 * differ only in the path they dial and the event union they cast incoming
 * messages to, so everything below is parameterised over that union.
 */
class SocketFeed<TEvent extends { type: string; seq: number }> {
  private readonly path: string;
  private readonly opts: FeedOptions<TEvent>;
  private ws: WebSocket | null = null;
  private lastSeq = 0;
  private attempts = 0;
  private gotSnapshot = false;
  private ended = false;
  private closedByUser = false;
  private timer: ReturnType<typeof setTimeout> | null = null;

  constructor(path: string, opts: FeedOptions<TEvent>) {
    this.path = path;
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
    const ws = new WebSocket(`${scheme}://${location.host}${this.path}`);
    this.ws = ws;
    ws.onopen = () => {
      this.attempts = 0;
      this.opts.onStatus("open");
    };
    ws.onmessage = (message: MessageEvent<string>) => {
      const event = JSON.parse(message.data) as TEvent;
      this.consume(event);
    };
    ws.onclose = (event: CloseEvent) => {
      if (this.closedByUser) {
        return;
      }
      if (event.code === UNKNOWN_JOB_CLOSE || event.code === AUTH_CLOSE || this.ended) {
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

  private consume(event: TEvent): void {
    if (event.type === "snapshot") {
      // A second snapshot means the socket reconnected: the list the
      // component accumulated before the drop may be stale or duplicated, so
      // REST re-baselines it. The first snapshot is the component's initial
      // load.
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

export class ScanFeed {
  private readonly socket: SocketFeed<WsEvent>;

  constructor(jobId: string, opts: ScanFeedOptions) {
    this.socket = new SocketFeed(`/ws/scans/${encodeURIComponent(jobId)}`, opts);
  }

  start(): void {
    this.socket.start();
  }

  close(): void {
    this.socket.close();
  }
}

export class DeviceFeed {
  private readonly socket: SocketFeed<DeviceWsEvent>;

  constructor(jobId: string, opts: DeviceFeedOptions) {
    this.socket = new SocketFeed(`/ws/devices/${encodeURIComponent(jobId)}`, opts);
  }

  start(): void {
    this.socket.start();
  }

  close(): void {
    this.socket.close();
  }
}
