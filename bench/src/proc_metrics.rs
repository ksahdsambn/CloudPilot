//! Linux `/proc` process-tree RSS and normalized whole-host CPU % reader.

use std::collections::{HashSet, VecDeque};
use std::fs;
use std::path::Path;

/// Aggregate CPU jiffies snapshot from `/proc/stat`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuStatSnapshot {
    pub user: u64,
    pub nice: u64,
    pub system: u64,
    pub idle: u64,
    pub iowait: u64,
    pub irq: u64,
    pub softirq: u64,
    pub steal: u64,
}

impl CpuStatSnapshot {
    #[must_use]
    pub const fn total_jiffies(self) -> u64 {
        self.user
            .saturating_add(self.nice)
            .saturating_add(self.system)
            .saturating_add(self.idle)
            .saturating_add(self.iowait)
            .saturating_add(self.irq)
            .saturating_add(self.softirq)
            .saturating_add(self.steal)
    }

    #[must_use]
    pub const fn busy_jiffies(self) -> u64 {
        self.total_jiffies()
            .saturating_sub(self.idle.saturating_add(self.iowait))
    }

    pub fn read_system() -> std::io::Result<Self> {
        let raw = fs::read_to_string("/proc/stat")?;
        parse_proc_stat_cpu_totals(&raw).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "missing aggregate cpu line in /proc/stat",
            )
        })
    }
}

/// Parse the aggregate `cpu ` line from `/proc/stat`.
#[must_use]
pub fn parse_proc_stat_cpu_totals(proc_stat: &str) -> Option<CpuStatSnapshot> {
    for line in proc_stat.lines() {
        if let Some(rest) = line.strip_prefix("cpu ") {
            let mut nums = rest
                .split_whitespace()
                .filter_map(|tok| tok.parse::<u64>().ok());
            let user = nums.next()?;
            let nice = nums.next()?;
            let system = nums.next()?;
            let idle = nums.next()?;
            let iowait = nums.next().unwrap_or(0);
            let irq = nums.next().unwrap_or(0);
            let softirq = nums.next().unwrap_or(0);
            let steal = nums.next().unwrap_or(0);
            return Some(CpuStatSnapshot {
                user,
                nice,
                system,
                idle,
                iowait,
                irq,
                softirq,
                steal,
            });
        }
    }
    None
}

/// Compute normalized whole-host CPU percentage in `[0.0, 100.0]`.
/// Because `/proc/stat`'s `cpu ` line sums across all host logical cores,
/// `busy_delta / total_delta * 100.0` is already normalized across all cores.
#[must_use]
pub fn compute_normalized_cpu_pct(prev: CpuStatSnapshot, curr: CpuStatSnapshot) -> f64 {
    let total_delta = curr.total_jiffies().saturating_sub(prev.total_jiffies());
    if total_delta == 0 {
        return 0.0;
    }
    let busy_delta = curr.busy_jiffies().saturating_sub(prev.busy_jiffies());
    ((busy_delta as f64 / total_delta as f64) * 100.0).clamp(0.0, 100.0)
}

/// Parse `VmRSS:` in bytes from `/proc/<pid>/status`.
#[must_use]
pub fn parse_proc_status_vm_rss_bytes(status_text: &str) -> Option<u64> {
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb_str = rest.split_whitespace().next()?;
            let kb = kb_str.parse::<u64>().ok()?;
            return Some(kb.saturating_mul(1024));
        }
    }
    None
}

fn read_direct_children(pid: u32) -> Vec<u32> {
    let task_dir = format!("/proc/{pid}/task");
    let mut children = Vec::new();
    if let Ok(entries) = fs::read_dir(&task_dir) {
        for entry in entries.flatten() {
            let children_path = entry.path().join("children");
            if let Ok(raw) = fs::read_to_string(children_path) {
                for tok in raw.split_whitespace() {
                    if let Ok(cpid) = tok.parse::<u32>() {
                        children.push(cpid);
                    }
                }
            }
        }
    }
    if !children.is_empty() {
        return children;
    }

    // Fallback: scan /proc/*/stat for matching PPID if task/*/children is unavailable.
    if let Ok(proc_entries) = fs::read_dir("/proc") {
        for entry in proc_entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let Ok(cand_pid) = name_str.parse::<u32>() else {
                continue;
            };
            if cand_pid == pid {
                continue;
            }
            let stat_path = entry.path().join("stat");
            if let Ok(stat_raw) = fs::read_to_string(stat_path) {
                if let Some(rparen) = stat_raw.rfind(')') {
                    let after = &stat_raw[rparen + 1..];
                    let mut fields = after.split_whitespace();
                    let _state = fields.next();
                    if let Some(Ok(ppid)) = fields.next().map(str::parse::<u32>) {
                        if ppid == pid {
                            children.push(cand_pid);
                        }
                    }
                }
            }
        }
    }
    children
}

/// Collect the full process tree rooted at `root_pid` (breadth-first, cycle-safe).
#[must_use]
pub fn collect_process_tree_pids(root_pid: u32) -> Vec<u32> {
    if !Path::new(&format!("/proc/{root_pid}")).exists() {
        return Vec::new();
    }
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    let mut tree = Vec::new();

    visited.insert(root_pid);
    queue.push_back(root_pid);

    while let Some(pid) = queue.pop_front() {
        tree.push(pid);
        for child in read_direct_children(pid) {
            if visited.insert(child) {
                queue.push_back(child);
            }
        }
    }
    tree
}

/// Sum `VmRSS` across the entire process tree rooted at `root_pid`.
#[must_use]
pub fn read_process_tree_rss_bytes(root_pid: u32) -> u64 {
    let mut total = 0u64;
    for pid in collect_process_tree_pids(root_pid) {
        let status_path = format!("/proc/{pid}/status");
        if let Ok(raw) = fs::read_to_string(status_path) {
            if let Some(rss) = parse_proc_status_vm_rss_bytes(&raw) {
                total = total.saturating_add(rss);
            }
        }
    }
    total
}

/// Sum `utime + stime` CPU jiffies across the process tree rooted at `root_pid`.
#[must_use]
pub fn read_process_tree_cpu_jiffies(root_pid: u32) -> Option<u64> {
    let pids = collect_process_tree_pids(root_pid);
    if pids.is_empty() {
        return None;
    }
    let mut total = 0u64;
    for pid in pids {
        let stat_path = format!("/proc/{pid}/stat");
        if let Ok(raw) = fs::read_to_string(stat_path) {
            if let Some(rparen) = raw.rfind(')') {
                let fields: Vec<&str> = raw[rparen + 1..].split_whitespace().collect();
                // fields[0]=state, [11]=utime (field 14), [12]=stime (field 15)
                if fields.len() > 12 {
                    let utime = fields[11].parse::<u64>().unwrap_or(0);
                    let stime = fields[12].parse::<u64>().unwrap_or(0);
                    total = total.saturating_add(utime).saturating_add(stime);
                }
            }
        }
    }
    Some(total)
}

/// Find first PID whose `/proc/<pid>/comm` matches `target_comm`.
#[must_use]
pub fn find_pid_by_comm(target_comm: &str) -> Option<u32> {
    let entries = fs::read_dir("/proc").ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        let comm_path = entry.path().join("comm");
        if let Ok(comm) = fs::read_to_string(comm_path) {
            if comm.trim() == target_comm {
                return Some(pid);
            }
        }
    }
    None
}
