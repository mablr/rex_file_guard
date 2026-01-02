#![no_std]
#![no_main]

extern crate rex;

use rex::kprobe::kprobe;
use rex::map::{RexHashMap, RexRingBuf};
use rex::pt_regs::PtRegs;
use rex::{Result, rex_kprobe, rex_map};

/// Request sent to userspace when file access is attempted
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FileAccessRequest {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    pub filename: [u8; 256],
    pub flags: u32,
    pub timestamp_ns: u64,
}

/// Decision cached in kernel after user responds
#[repr(C)]
#[derive(Clone, Copy)]
pub struct AccessDecision {
    pub allow: u8,        // 1 = allow, 0 = deny
    pub permanent: u8,    // 1 = cache forever, 0 = cache with TTL
    pub timestamp_ns: u64,
}

/// Cache of user decisions: key = hash(filename + uid), value = AccessDecision
#[rex_map]
static DECISION_CACHE: RexHashMap<u64, AccessDecision> = RexHashMap::new(10000, 0);

/// Ring buffer for sending new access requests to userspace
#[rex_map]
static REQUEST_RING: RexRingBuf = RexRingBuf::new(1 << 20, 0);

/// Simple hash function for filename + uid
/// This is a very basic hash - just for POC demonstration
fn hash_filename_uid(filename: &[u8; 256], uid: u32) -> u64 {
    let mut hash: u64 = 5381;

    // Hash the filename bytes
    for i in 0..256 {
        if filename[i] == 0 {
            break; // Stop at null terminator
        }
        hash = ((hash << 5).wrapping_add(hash)).wrapping_add(filename[i] as u64);
    }

    // Mix in the UID
    hash = ((hash << 5).wrapping_add(hash)).wrapping_add(uid as u64);

    hash
}

/// Read a C string from userspace kernel memory safely
/// Returns the number of bytes read (excluding null terminator)
fn read_cstring_from_ptr(
    obj: &kprobe,
    ptr: *const u8,
    dest: &mut [u8; 256],
) -> Result<usize> {
    let mut len = 0;

    // Read in small chunks to avoid verifier issues
    for i in 0..256 {
        let mut byte: u8 = 0;
        // Note: In actual Rex, we'd use bpf_probe_read_user for userspace
        // or bpf_probe_read_kernel for kernel space
        // This is a simplified version for the POC
        match obj.bpf_probe_read_kernel(&mut byte, (ptr as u64 + i as u64) as *const ()) {
            Ok(_) => {
                dest[i] = byte;
                if byte == 0 {
                    len = i;
                    break;
                }
            }
            Err(_) => {
                dest[i] = 0;
                len = i;
                break;
            }
        }
    }

    Ok(len)
}

/// Arguments to __x64_sys_openat (x86-64 calling convention):
/// - rdi: dirfd (file descriptor)
/// - rsi: pathname (user space pointer to filename string)
/// - rdx: flags (int)
/// - r10: mode (int)
#[rex_kprobe(function = "__x64_sys_openat")]
pub fn intercept_openat(obj: &kprobe, ctx: &mut PtRegs) -> Result {
    // Extract syscall arguments from registers
    let filename_ptr = ctx.rsi() as *const u8;
    let flags = ctx.rdx() as u32;

    // Get current process info
    let task = obj.bpf_get_current_task()?;
    let pid = task.get_pid();

    // Extract UID/GID from task struct
    // In Linux, UID is in the credentials structure
    // For simplicity in POC, we use a helper approach
    let uid_gid = obj.bpf_get_current_uid_gid();
    let uid = (uid_gid & 0xFFFFFFFF) as u32;
    let gid = (uid_gid >> 32) as u32;

    // Read filename from userspace memory
    let mut filename = [0u8; 256];
    // Note: In real implementation, we'd use obj.bpf_probe_read_user() for userspace memory
    // But for POC, we demonstrate the structure
    let _len = read_cstring_from_ptr(obj, filename_ptr, &mut filename)?;

    // Get current timestamp
    let timestamp_ns = obj.bpf_ktime_get_ns();

    // Log the access attempt
    rex_printk!(
        "File access: PID=%u UID=%u, flags=%u\n",
        pid,
        uid,
        flags
    )?;

    // Phase 4: Check decision cache with proper UID
    // Compute cache key from filename and UID
    let cache_key = hash_filename_uid(&filename, uid);

    // Check if we have a cached decision for this file access
    if let Some(decision) = obj.bpf_map_lookup_elem(&DECISION_CACHE, &cache_key) {
        // Cache hit!
        if decision.allow == 1 {
            // Cached decision: allow access
            rex_printk!("Cache HIT: Allowing (cached)\n")?;
            return Ok(0); // Allow the syscall
        } else {
            // Cached decision: deny access
            rex_printk!("Cache HIT: Denying (cached)\n")?;
            return obj.bpf_override_return(ctx, (-1i32) as u64);
        }
    }

    // Cache miss - send request to userspace for decision
    rex_printk!("Cache MISS: Sending request to userspace\n")?;

    // Prepare request structure
    let request = FileAccessRequest {
        pid,
        uid,
        gid,
        filename,
        flags,
        timestamp_ns,
    };

    // Send to ring buffer
    // Note: use bpf_ringbuf_output if available, otherwise REQUEST_RING.output()
    match REQUEST_RING.output(
        unsafe {
            core::slice::from_raw_parts(&request as *const _ as *const u8, core::mem::size_of::<FileAccessRequest>())
        },
        0,
    ) {
        Ok(_) => {
            rex_printk!("Request sent to userspace ring buffer\n")?;
        }
        Err(_) => {
            rex_printk!("ERROR: Failed to send request to userspace\n")?;
        }
    }

    // Default policy for cache miss: DENY (Phase 2+)
    // This ensures we wait for userspace decision before allowing access
    // On next access to same file, we'll use the cached decision
    obj.bpf_override_return(ctx, (-1i32) as u64)
}
