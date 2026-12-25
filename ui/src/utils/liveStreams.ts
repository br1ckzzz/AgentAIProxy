import { useSyncExternalStore } from "react";
import type { LogEntry, TrafficEvent } from "../types/backend";

const MAX_UI_LOGS = 2000;
const MAX_UI_TRAFFIC = 200;

function mergeTrafficEvents(prev: TrafficEvent[], incoming: TrafficEvent[]): TrafficEvent[] {
  if (incoming.length === 0) return prev;
  const byId = new Map<number, TrafficEvent>();
  for (const ev of prev) byId.set(ev.id, ev);
  for (const ev of incoming) byId.set(ev.id, ev);
  const merged = Array.from(byId.values()).sort((a, b) => a.id - b.id);
  return merged.length > MAX_UI_TRAFFIC ? merged.slice(merged.length - MAX_UI_TRAFFIC) : merged;
}

function mergeLogEntries(prev: LogEntry[], incoming: LogEntry[]): LogEntry[] {
  if (incoming.length === 0) return prev;
  const byId = new Map<number, LogEntry>();
  for (const entry of prev) byId.set(entry.id, entry);
  for (const entry of incoming) byId.set(entry.id, entry);
  const merged = Array.from(byId.values()).sort((a, b) => a.id - b.id);
  return merged.length > MAX_UI_LOGS ? merged.slice(merged.length - MAX_UI_LOGS) : merged;
}

interface LiveStreamsSnapshot {
  logs: LogEntry[];
  trafficEvents: TrafficEvent[];
}

let snapshot: LiveStreamsSnapshot = {
  logs: [],
  trafficEvents: [],
};

let pendingLogs: LogEntry[] = [];
let pendingTraffic: TrafficEvent[] = [];
const listeners = new Set<() => void>();
let flushTimer: number | null = null;

function notifyListeners() {
  for (const listener of listeners) {
    listener();
  }
}

function flushPending() {
  if (pendingLogs.length === 0 && pendingTraffic.length === 0) {
    return;
  }
  const nextLogs =
    pendingLogs.length > 0
      ? mergeLogEntries(snapshot.logs, pendingLogs.splice(0, pendingLogs.length))
      : snapshot.logs;
  const nextTraffic =
    pendingTraffic.length > 0
      ? mergeTrafficEvents(snapshot.trafficEvents, pendingTraffic.splice(0, pendingTraffic.length))
      : snapshot.trafficEvents;

  if (nextLogs !== snapshot.logs || nextTraffic !== snapshot.trafficEvents) {
    snapshot = { logs: nextLogs, trafficEvents: nextTraffic };
    // Only trigger React re-renders if a subscriber (e.g. LogsPage) is currently mounted.
    if (listeners.size > 0) {
      notifyListeners();
    }
  }
}

function ensureFlushTimer() {
  if (flushTimer === null && typeof window !== "undefined") {
    flushTimer = window.setInterval(flushPending, 150);
  }
}

export function seedLiveStreams(initialLogs: LogEntry[], initialTraffic: TrafficEvent[]) {
  snapshot = {
    logs: mergeLogEntries(snapshot.logs, initialLogs),
    trafficEvents: mergeTrafficEvents(snapshot.trafficEvents, initialTraffic),
  };
  if (listeners.size > 0) {
    notifyListeners();
  }
}

export function pushLiveLog(entry: LogEntry) {
  pendingLogs.push(entry);
  ensureFlushTimer();
}

export function pushLiveTraffic(ev: TrafficEvent) {
  pendingTraffic.push(ev);
  ensureFlushTimer();
}

export function clearLiveLogs() {
  pendingLogs = [];
  snapshot = { ...snapshot, logs: [] };
  notifyListeners();
}

export function clearLiveTraffic() {
  pendingTraffic = [];
  snapshot = { ...snapshot, trafficEvents: [] };
  notifyListeners();
}

function subscribe(listener: () => void) {
  flushPending();
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

function getSnapshot(): LiveStreamsSnapshot {
  return snapshot;
}

export function useLiveStreams(): LiveStreamsSnapshot {
  return useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
}
