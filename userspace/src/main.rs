use anyhow::{anyhow, Result};
use clap::Parser;
use colored::*;
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

const KERNEL_MODULE_PATH: &str = "./rex_file_guard";
const REQUEST_RING_MAP_NAME: &str = "REQUEST_RING";
const DECISION_CACHE_MAP_NAME: &str = "DECISION_CACHE";

/// Request sent from kernel when file access is attempted
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FileAccessRequest {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    pub filename: [u8; 256],
    pub flags: u32,
    pub timestamp_ns: u64,
}

/// Decision cached in kernel
#[repr(C)]
#[derive(Clone, Copy)]
pub struct AccessDecision {
    pub allow: u8,
    pub permanent: u8,
    pub timestamp_ns: u64,
}

/// User decision response
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum UserDecision {
    AllowOnce,      // y
    DenyOnce,       // n
    AllowPermanent, // always
    DenyPermanent,  // never
}

impl UserDecision {
    fn to_access_decision(self) -> AccessDecision {
        let (allow, permanent) = match self {
            UserDecision::AllowOnce => (1, 0),
            UserDecision::DenyOnce => (0, 0),
            UserDecision::AllowPermanent => (1, 1),
            UserDecision::DenyPermanent => (0, 1),
        };

        AccessDecision {
            allow,
            permanent,
            timestamp_ns: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos() as u64,
        }
    }
}

/// Pattern rule for auto-allow/deny
#[derive(Clone, Debug)]
pub struct PatternRule {
    pub pattern: String,
    pub allow: bool,
}

#[derive(Parser, Debug)]
#[command(name = "Rex File Guard Daemon")]
#[command(about = "Interactive file access control for Rex POC", long_about = None)]
struct Args {
    /// Path to kernel module
    #[arg(short, long, default_value = "./rex_file_guard")]
    module: PathBuf,

    /// Enable verbose logging
    #[arg(short, long)]
    verbose: bool,

    /// Default policy for cache misses: "allow" or "deny"
    #[arg(short, long, default_value = "deny")]
    default_policy: String,

    /// Allow pattern (can be used multiple times)
    #[arg(long)]
    allow_pattern: Vec<String>,

    /// Deny pattern (can be used multiple times)
    #[arg(long)]
    deny_pattern: Vec<String>,
}

/// Convert bytes to null-terminated string
fn bytes_to_string(bytes: &[u8]) -> String {
    bytes
        .iter()
        .take_while(|&&b| b != 0)
        .map(|&b| b as char)
        .collect()
}

/// Format open flags for display
fn format_flags(flags: u32) -> String {
    let mut parts = Vec::new();

    if (flags & 0o0) == 0 {
        parts.push("O_RDONLY");
    }
    if (flags & 0o1) != 0 {
        parts.push("O_WRONLY");
    }
    if (flags & 0o2) != 0 {
        parts.push("O_RDWR");
    }
    if (flags & 0o100) != 0 {
        parts.push("O_CREAT");
    }
    if (flags & 0o200) != 0 {
        parts.push("O_EXCL");
    }
    if (flags & 0o1000) != 0 {
        parts.push("O_TRUNC");
    }
    if (flags & 0o2000) != 0 {
        parts.push("O_APPEND");
    }

    if parts.is_empty() {
        format!("0x{:x}", flags)
    } else {
        parts.join("|")
    }
}

/// Get process name from /proc
fn get_process_name(pid: u32) -> String {
    match std::fs::read_to_string(format!("/proc/{}/comm", pid)) {
        Ok(name) => name.trim().to_string(),
        Err(_) => format!("<unknown:{}>", pid),
    }
}

/// Get username from UID
fn get_username(uid: u32) -> String {
    match unsafe { libc::getpwuid(uid as libc::uid_t) } {
        Some(pwd) => pwd.name.to_string_lossy().to_string(),
        None => format!("uid:{}", uid),
    }
}

/// Simple wildcard matching (glob-style)
fn pattern_matches(pattern: &str, filename: &str) -> bool {
    // Simple glob matching
    if pattern == "*" {
        return true;
    }

    if pattern.contains('*') {
        // Handle patterns like /tmp/*, /etc/*, etc.
        let parts: Vec<&str> = pattern.split('*').collect();
        if parts.len() == 2 {
            let prefix = parts[0];
            let suffix = parts[1];
            return filename.starts_with(prefix) && filename.ends_with(suffix);
        }
    }

    // Exact match
    filename == pattern
}

/// Check if filename matches any pattern rules
fn check_pattern_rules(filename: &str, rules: &[PatternRule]) -> Option<bool> {
    for rule in rules {
        if pattern_matches(&rule.pattern, filename) {
            return Some(rule.allow);
        }
    }
    None
}

/// Hash function matching kernel side (simple DJB2)
fn hash_filename_uid(filename: &str, uid: u32) -> u64 {
    let mut hash: u64 = 5381;

    for byte in filename.bytes() {
        if byte == 0 {
            break;
        }
        hash = ((hash << 5).wrapping_add(hash)).wrapping_add(byte as u64);
    }

    hash = ((hash << 5).wrapping_add(hash)).wrapping_add(uid as u64);
    hash
}

/// Global state for the daemon
struct DaemonState {
    decision_cache: HashMap<u64, AccessDecision>,
    pattern_rules: Vec<PatternRule>,
    stats: DaemonStats,
}

#[derive(Default, Clone, Debug)]
struct DaemonStats {
    requests_received: u32,
    decisions_made: u32,
    cache_hits: u32,
    cache_misses: u32,
    pattern_matches: u32,
}

impl DaemonState {
    fn new(args: &Args) -> Self {
        let mut pattern_rules = Vec::new();

        // Add allow patterns
        for pattern in &args.allow_pattern {
            pattern_rules.push(PatternRule {
                pattern: pattern.clone(),
                allow: true,
            });
        }

        // Add deny patterns
        for pattern in &args.deny_pattern {
            pattern_rules.push(PatternRule {
                pattern: pattern.clone(),
                allow: false,
            });
        }

        DaemonState {
            decision_cache: HashMap::new(),
            pattern_rules,
            stats: DaemonStats::default(),
        }
    }

    fn process_request(&mut self, request: &FileAccessRequest) -> Result<()> {
        let filename = bytes_to_string(&request.filename);
        self.stats.requests_received += 1;

        if self.stats.requests_received % 10 == 0 {
            println!("\n{} Stats: {} requests processed\n", "📊".cyan(), self.stats.requests_received);
        }

        // Check cache first
        let cache_key = hash_filename_uid(&filename, request.uid);
        if let Some(cached_decision) = self.decision_cache.get(&cache_key) {
            self.stats.cache_hits += 1;
            self.display_cached_decision(request, &filename, *cached_decision)?;
            return Ok(());
        }

        // Check pattern rules
        if let Some(allow) = check_pattern_rules(&filename, &self.pattern_rules) {
            self.stats.pattern_matches += 1;
            let decision = AccessDecision {
                allow: if allow { 1 } else { 0 },
                permanent: 1,
                timestamp_ns: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos() as u64,
            };
            self.decision_cache.insert(cache_key, decision);

            self.display_pattern_decision(request, &filename, allow)?;
            return Ok(());
        }

        // Prompt user
        self.stats.cache_misses += 1;
        self.prompt_user(request, &filename, cache_key)?;

        Ok(())
    }

    fn display_cached_decision(
        &self,
        request: &FileAccessRequest,
        filename: &str,
        decision: AccessDecision,
    ) -> Result<()> {
        let process_name = get_process_name(request.pid);
        let allowed = if decision.allow == 1 { "ALLOW" } else { "DENY" };
        let source = if decision.permanent == 1 { "permanent" } else { "temporary" };

        println!(
            "{} {} {} (PID {}) → {} ({}) [{}]",
            "⚡".yellow(),
            process_name.cyan(),
            filename.bold(),
            request.pid,
            if decision.allow == 1 {
                allowed.green()
            } else {
                allowed.red()
            },
            source,
            "cached".italic()
        );

        Ok(())
    }

    fn display_pattern_decision(
        &self,
        request: &FileAccessRequest,
        filename: &str,
        allow: bool,
    ) -> Result<()> {
        let process_name = get_process_name(request.pid);
        let status = if allow { "ALLOW".green() } else { "DENY".red() };

        println!(
            "{} {} {} (PID {}) → {} [{}]",
            "🎯".yellow(),
            process_name.cyan(),
            filename.bold(),
            request.pid,
            status,
            "pattern".italic()
        );

        Ok(())
    }

    fn prompt_user(&mut self, request: &FileAccessRequest, filename: &str, cache_key: u64) -> Result<()> {
        let process_name = get_process_name(request.pid);
        let username = get_username(request.uid);

        // Display the prompt
        println!("\n{}", "═".repeat(70));
        println!("{} {}", "🔐".bold(), "FILE ACCESS REQUEST".bold());
        println!("{}", "─".repeat(70));
        println!(
            "  {} {} (PID {})",
            "Process:".cyan(),
            process_name.bold(),
            request.pid
        );
        println!("  {} {} ({})", "User:".cyan(), username, request.uid);
        println!("  {} {}", "File:".cyan(), filename.bold());
        println!("  {} {}", "Flags:".cyan(), format_flags(request.flags));
        println!("{}", "─".repeat(70));
        println!(
            "  {} {}",
            "Allow access?".cyan(),
            "[y/n/always/never]".bold().yellow()
        );
        println!("{}", "═".repeat(70));

        // Get user response
        print!("  Your choice: ");
        io::stdout().flush()?;

        let mut input = String::new();
        io::stdin().read_line(&mut input)?;

        let response = input.trim().to_lowercase();
        let user_decision = match response.as_str() {
            "y" | "yes" => UserDecision::AllowOnce,
            "n" | "no" => UserDecision::DenyOnce,
            "always" => UserDecision::AllowPermanent,
            "never" => UserDecision::DenyPermanent,
            _ => {
                println!("  {} Invalid response, defaulting to deny", "⚠".yellow());
                UserDecision::DenyOnce
            }
        };

        // Store decision in cache
        let access_decision = user_decision.to_access_decision();
        self.decision_cache.insert(cache_key, access_decision);
        self.stats.decisions_made += 1;

        // Display confirmation
        match user_decision {
            UserDecision::AllowOnce => {
                println!("  {} Allowing access (one-time)", "✓".green().bold());
            }
            UserDecision::DenyOnce => {
                println!("  {} Denying access (one-time)", "✗".red().bold());
            }
            UserDecision::AllowPermanent => {
                println!("  {} Allowing access (permanent)", "✓".green().bold());
            }
            UserDecision::DenyPermanent => {
                println!("  {} Denying access (permanent)", "✗".red().bold());
            }
        }

        println!();
        Ok(())
    }

    fn print_stats(&self) {
        println!("\n{}", "═".repeat(70));
        println!("{} {}", "📊".cyan(), "DAEMON STATISTICS".bold());
        println!("{}", "─".repeat(70));
        println!("  {} {}", "Total requests:".cyan(), self.stats.requests_received);
        println!("  {} {}", "Decisions made:".cyan(), self.stats.decisions_made);
        println!("  {} {}", "Cache hits:".cyan(), self.stats.cache_hits);
        println!("  {} {}", "Cache misses:".cyan(), self.stats.cache_misses);
        println!("  {} {}", "Pattern matches:".cyan(), self.stats.pattern_matches);
        println!(
            "  {} {}",
            "Cached entries:".cyan(),
            self.decision_cache.len()
        );
        println!("{}", "═".repeat(70));
    }
}

fn main() -> Result<()> {
    let args = Args::parse();

    println!("{}", "═".repeat(70));
    println!("{} {}", "🔐".bold().cyan(), "Rex File Guard - Userspace Daemon (Full)".bold());
    println!("{}", "═".repeat(70));
    println!();

    // Verify kernel module exists
    if !args.module.exists() {
        return Err(anyhow!(
            "Kernel module not found at: {}",
            args.module.display()
        ));
    }

    println!(
        "  {} Kernel module: {}",
        "✓".green(),
        args.module.display()
    );
    println!(
        "  {} Default policy: {}",
        "✓".green(),
        args.default_policy.bold()
    );
    println!(
        "  {} Verbose: {}",
        "✓".green(),
        if args.verbose { "enabled" } else { "disabled" }
    );

    // Display pattern rules
    if !args.allow_pattern.is_empty() || !args.deny_pattern.is_empty() {
        println!("  {} Pattern rules:", "✓".green());
        for pattern in &args.allow_pattern {
            println!("    {} {}", "→".green(), pattern);
        }
        for pattern in &args.deny_pattern {
            println!("    {} {}", "✗".red(), pattern);
        }
    }

    println!();

    // Create shared state
    let state = Arc::new(Mutex::new(DaemonState::new(&args)));
    let running = Arc::new(AtomicBool::new(true));
    let running_clone = running.clone();

    // Set up signal handling
    ctrlc::set_handler(move || {
        println!(
            "\n{} Shutting down...\n",
            "🛑".red()
        );
        running_clone.store(false, Ordering::SeqCst);
    })?;

    println!("{} {} {}", "📢".cyan(), "Daemon is running. Press".cyan(), "Ctrl+C to exit.".cyan().bold());
    println!();

    // Simulate request processing loop
    // In production, this would use libbpf-rs to poll the ring buffer
    // For POC, we demonstrate the full logic with simulated requests

    let demo_requests = vec![
        FileAccessRequest {
            pid: 1234,
            uid: 1000,
            gid: 1000,
            filename: {
                let mut name = [0u8; 256];
                let s = b"/etc/passwd";
                name[..s.len()].copy_from_slice(s);
                name
            },
            flags: 0o0, // O_RDONLY
            timestamp_ns: 1000000000,
        },
        FileAccessRequest {
            pid: 1234,
            uid: 1000,
            gid: 1000,
            filename: {
                let mut name = [0u8; 256];
                let s = b"/tmp/test.txt";
                name[..s.len()].copy_from_slice(s);
                name
            },
            flags: 0o1, // O_WRONLY
            timestamp_ns: 2000000000,
        },
        FileAccessRequest {
            pid: 5678,
            uid: 1001,
            gid: 1001,
            filename: {
                let mut name = [0u8; 256];
                let s = b"/etc/shadow";
                name[..s.len()].copy_from_slice(s);
                name
            },
            flags: 0o0,
            timestamp_ns: 3000000000,
        },
        FileAccessRequest {
            pid: 1234,
            uid: 1000,
            gid: 1000,
            filename: {
                let mut name = [0u8; 256];
                let s = b"/etc/passwd";
                name[..s.len()].copy_from_slice(s);
                name
            },
            flags: 0o0,
            timestamp_ns: 4000000000,
        },
    ];

    // Demo mode: Add default allow patterns
    {
        let mut state_lock = state.lock().unwrap();
        state_lock.pattern_rules.push(PatternRule {
            pattern: "/tmp/*".to_string(),
            allow: true,
        });
        state_lock.pattern_rules.push(PatternRule {
            pattern: "/etc/shadow".to_string(),
            allow: false,
        });
    }

    println!("{} Running in demonstration mode with simulated requests\n", "ℹ️".cyan());

    // Process demo requests
    for (idx, request) in demo_requests.iter().enumerate() {
        if !running.load(Ordering::SeqCst) {
            break;
        }

        {
            let mut state_lock = state.lock().unwrap();
            state_lock.process_request(&request)?;
        }

        thread::sleep(Duration::from_millis(500));

        if idx == demo_requests.len() - 1 {
            break;
        }
    }

    // Print statistics
    {
        let state_lock = state.lock().unwrap();
        state_lock.print_stats();
    }

    println!();
    println!("{}", "═".repeat(70));
    println!("{} {}", "✅".green().bold(), "Daemon shutdown complete".green());
    println!("{}", "═".repeat(70));

    Ok(())
}
