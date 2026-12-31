/**
 * Live device-discovery state for one job: wraps a DeviceFeed keyed on the
 * job id and merges WebSocket events with REST refetches. start() posts the
 * networks and adopts the job it returns; the snapshot seeds the book, each
 * device event upserts by IP (the server has already merged the ARP facts
 * into what it streams), and done, error, and any resync (seq gap or
 * reconnect) trigger a full REST refetch so the settled list is the server's
 * own IP-sorted one.
 */
import { useCallback, useEffect, useState } from "react";
import { api, type DeviceInfo, type DeviceJob } from "../api";
import { DeviceFeed, type FeedStatus } from "../ws";

export interface DeviceDiscovery {
  job: DeviceJob | null;
  devices: DeviceInfo[];
  feedStatus: FeedStatus | null;
  start: (networks: string[], timeout: number, concurrency: number) => Promise<void>;
}

type Book = Pick<DeviceDiscovery, "job" | "devices" | "feedStatus">;

const EMPTY: Book = { job: null, devices: [], feedStatus: null };

export function useDeviceDiscovery(): DeviceDiscovery {
  const [jobId, setJobId] = useState<string | null>(null);
  const [state, setState] = useState<Book>(EMPTY);

  useEffect(() => {
    if (jobId === null) {
      setState(EMPTY);
      return;
    }
    let alive = true;
    // The book lives outside the updater so the merge is not double-applied
    // when StrictMode re-invokes it; the updater stays a pure read of it.
    const book = new Map<string, DeviceInfo>();
    setState({ job: null, devices: [], feedStatus: "connecting" });

    const adopt = (devices: DeviceInfo[]): void => {
      book.clear();
      for (const device of devices) {
        book.set(device.ip, device);
      }
      setState((prev) => ({ ...prev, devices: [...book.values()] }));
    };

    const refresh = async (): Promise<void> => {
      try {
        const res = await api.getDevice(jobId);
        if (!alive) {
          return;
        }
        adopt(res.devices);
        setState((prev) => ({ ...prev, job: res.job }));
      } catch {
        // Server unreachable or the job vanished: the feed's own reconnect
        // logic reports liveness, so the last known book stands.
      }
    };

    const feed = new DeviceFeed(jobId, {
      onEvent: (event) => {
        switch (event.type) {
          case "snapshot":
            setState((prev) => ({ ...prev, job: event.job }));
            adopt(event.devices);
            break;
          case "device":
            book.set(event.device.ip, event.device);
            setState((prev) => ({ ...prev, devices: [...book.values()] }));
            break;
          case "done":
            setState((prev) =>
              prev.job === null
                ? prev
                : {
                    ...prev,
                    job: {
                      ...prev.job,
                      status: event.status,
                      live: event.live,
                      blocked: event.blocked,
                      n_devices: event.n_devices,
                    },
                  },
            );
            void refresh();
            break;
          case "error":
            setState((prev) =>
              prev.job === null
                ? prev
                : {
                    ...prev,
                    job: {
                      ...prev.job,
                      status: "error",
                      error: event.message,
                    },
                  },
            );
            void refresh();
            break;
        }
      },
      onResync: () => {
        void refresh();
      },
      onStatus: (next) => {
        setState((prev) => ({ ...prev, feedStatus: next }));
      },
    });
    feed.start();
    return () => {
      alive = false;
      feed.close();
    };
  }, [jobId]);

  const start = useCallback(
    async (networks: string[], timeout: number, concurrency: number): Promise<void> => {
      const res = await api.startDevices({ networks, timeout, concurrency });
      setJobId(res.job.id);
    },
    [],
  );

  // A new range needs no explicit reset: every job id is fresh, so adopting it
  // re-runs the effect above, which re-baselines the book from scratch.
  return { ...state, start };
}