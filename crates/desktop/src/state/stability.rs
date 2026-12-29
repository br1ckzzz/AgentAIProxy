//! Rolling 1-hour and 24-hour probe stability tracking per proxy profile (Section B.2).
//!
//! Stores a compact ring of `(timestamp_secs, ok)` samples per `profile_id`, persisted
//! atomically to `node-stability.json` under `config_dir` so uptime badges and auto-route
//! tie-breaking survive app restarts.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::helpers::write_atomic_bytes;
use super::types::NodeStabilityEntry;

const WINDOW_1H_SECS: u64 = 60 * 60;
const WINDOW_24H_SECS: u64 = 24 * 60 * 60;
const MAX_SAMPLES_PER_PROFILE: usize = 288;
const MAX_TRACKED_PROFILES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct StabilitySample {
    ts: u64,
    ok: bool,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct PersistedStability {
    #[serde(default)]
    profiles: HashMap<String, VecDeque<StabilitySample>>,
}

/// Compact in-memory + disk-persisted probe stability tracker across 1h and 24h rolling windows.
#[derive(Debug)]
pub struct StabilityTracker {
    path: PathBuf,
    profiles: HashMap<String, VecDeque<StabilitySample>>,
}

impl StabilityTracker {
    /// Loads persisted stability samples from `path`, pruning entries older than 24 hours.
    ///
    /// Missing or unreadable files initialize cleanly to an empty tracker.
    pub fn load(path: PathBuf, now_secs: u64) -> Self {
        let mut profiles = std::fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<PersistedStability>(&raw).ok())
            .map(|p| p.profiles)
            .unwrap_or_default();

        prune_all(&mut profiles, now_secs);
        Self { path, profiles }
    }

    /// Records a single probe outcome for `profile_id` at `now_secs`.
    pub fn record(&mut self, profile_id: &str, ok: bool, now_secs: u64) {
        let id = profile_id.trim();
        if id.is_empty() {
            return;
        }
        if !self.profiles.contains_key(id) && self.profiles.len() >= MAX_TRACKED_PROFILES {
            prune_all(&mut self.profiles, now_secs);
            if self.profiles.len() >= MAX_TRACKED_PROFILES
                && let Some(oldest_key) = self
                    .profiles
                    .iter()
                    .min_by_key(|(_, q)| q.back().map(|s| s.ts).unwrap_or(0))
                    .map(|(k, _)| k.clone())
            {
                self.profiles.remove(&oldest_key);
            }
        }

        let ring = self.profiles.entry(id.to_string()).or_default();
        ring.push_back(StabilitySample { ts: now_secs, ok });
        prune_ring(ring, now_secs);
    }

    /// Removes all tracked stability history for a deleted profile.
    pub fn remove_profile(&mut self, profile_id: &str) -> bool {
        self.profiles.remove(profile_id.trim()).is_some()
    }

    /// Computes sorted 1h / 24h uptime snapshots for all profiles with at least 1 sample in 24h.
    pub fn snapshot(&self, now_secs: u64) -> Vec<NodeStabilityEntry> {
        let cutoff_24h = now_secs.saturating_sub(WINDOW_24H_SECS);
        let cutoff_1h = now_secs.saturating_sub(WINDOW_1H_SECS);

        let mut entries: Vec<NodeStabilityEntry> = self
            .profiles
            .iter()
            .filter_map(|(profile_id, ring)| {
                let mut total_1h: u32 = 0;
                let mut ok_1h: u32 = 0;
                let mut total_24h: u32 = 0;
                let mut ok_24h: u32 = 0;

                for sample in ring {
                    if sample.ts < cutoff_24h {
                        continue;
                    }
                    total_24h = total_24h.saturating_add(1);
                    if sample.ok {
                        ok_24h = ok_24h.saturating_add(1);
                    }
                    if sample.ts >= cutoff_1h {
                        total_1h = total_1h.saturating_add(1);
                        if sample.ok {
                            ok_1h = ok_1h.saturating_add(1);
                        }
                    }
                }

                if total_24h == 0 {
                    return None;
                }

                Some(NodeStabilityEntry {
                    profile_id: profile_id.clone(),
                    uptime_1h_pct: compute_uptime_pct(ok_1h, total_1h),
                    samples_1h: total_1h,
                    uptime_24h_pct: compute_uptime_pct(ok_24h, total_24h),
                    samples_24h: total_24h,
                })
            })
            .collect();

        entries.sort_by(|a, b| a.profile_id.cmp(&b.profile_id));
        entries
    }

    /// Returns a `profile_id -> uptime_24h_pct` map for auto-route candidate scoring.
    pub fn scores_24h(&self, now_secs: u64) -> HashMap<String, u8> {
        self.snapshot(now_secs)
            .into_iter()
            .filter_map(|entry| entry.uptime_24h_pct.map(|pct| (entry.profile_id, pct)))
            .collect()
    }

    /// Atomically persists the current stability ring to disk.
    pub fn save_atomic(&self) -> crate::Result<()> {
        let persisted = PersistedStability {
            profiles: self.profiles.clone(),
        };
        let bytes = serde_json::to_vec(&persisted)?;
        write_atomic_bytes(&self.path, &bytes)
    }
}

fn compute_uptime_pct(ok_count: u32, total: u32) -> Option<u8> {
    if total == 0 {
        return None;
    }
    let rounded = (u64::from(ok_count) * 100 + u64::from(total) / 2) / u64::from(total);
    Some(u8::try_from(rounded.min(100)).unwrap_or(100))
}

fn prune_ring(ring: &mut VecDeque<StabilitySample>, now_secs: u64) {
    let cutoff_24h = now_secs.saturating_sub(WINDOW_24H_SECS);
    while let Some(front) = ring.front() {
        if front.ts < cutoff_24h {
            ring.pop_front();
        } else {
            break;
        }
    }
    while ring.len() > MAX_SAMPLES_PER_PROFILE {
        ring.pop_front();
    }
}

fn prune_all(profiles: &mut HashMap<String, VecDeque<StabilitySample>>, now_secs: u64) {
    profiles.retain(|_, ring| {
        prune_ring(ring, now_secs);
        !ring.is_empty()
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_rolling_1h_and_24h_windows_and_prunes_stale_entries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node-stability.json");
        let now: u64 = 200_000;

        let mut tracker = StabilityTracker::load(path.clone(), now);
        // Expired sample (>24h ago) should be ignored and pruned.
        tracker.record("node-a", false, now - WINDOW_24H_SECS - 10);
        // 24h-only samples (3 hours ago): 1 fail, 1 ok.
        tracker.record("node-a", false, now - 3 * 3600);
        tracker.record("node-a", true, now - 2 * 3600);
        // 1h samples (10 mins ago and now): 2 ok.
        tracker.record("node-a", true, now - 600);
        tracker.record("node-a", true, now);

        // Second profile with only 24h samples (none in 1h).
        tracker.record("node-b", true, now - 5 * 3600);
        tracker.record("node-b", false, now - 4 * 3600);

        let snap = tracker.snapshot(now);
        assert_eq!(snap.len(), 2);

        let a = &snap[0];
        assert_eq!(a.profile_id, "node-a");
        assert_eq!(a.samples_1h, 2);
        assert_eq!(a.uptime_1h_pct, Some(100));
        assert_eq!(a.samples_24h, 4);
        assert_eq!(a.uptime_24h_pct, Some(75));

        let b = &snap[1];
        assert_eq!(b.profile_id, "node-b");
        assert_eq!(b.samples_1h, 0);
        assert_eq!(b.uptime_1h_pct, None);
        assert_eq!(b.samples_24h, 2);
        assert_eq!(b.uptime_24h_pct, Some(50));

        // Persistence round-trip preserves exact stats.
        tracker.save_atomic().unwrap();
        let reloaded = StabilityTracker::load(path, now);
        assert_eq!(reloaded.snapshot(now), snap);

        let scores = reloaded.scores_24h(now);
        assert_eq!(scores.get("node-a"), Some(&75));
        assert_eq!(scores.get("node-b"), Some(&50));
    }

    #[test]
    fn caps_ring_size_and_supports_profile_deletion() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node-stability.json");
        let base: u64 = 100_000;
        let mut tracker = StabilityTracker::load(path, base);

        for i in 0..400u64 {
            tracker.record("node-c", i % 2 == 0, base + i);
        }
        let snap = tracker.snapshot(base + 400);
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].samples_24h, MAX_SAMPLES_PER_PROFILE as u32);
        assert_eq!(snap[0].uptime_24h_pct, Some(50));

        assert!(tracker.remove_profile("node-c"));
        assert!(!tracker.remove_profile("node-c"));
        assert!(tracker.snapshot(base + 400).is_empty());
    }
}
