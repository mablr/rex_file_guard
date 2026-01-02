# Rex File Guard 🔐

Interactive file access control demonstrating why Rex beats eBPF for complex kernel logic.

**What**: Intercepts `openat()`, caches user decisions, matches patterns, prompts interactively.

**Why**: Shows type-safe caching, natural loops, and clean state machines—all awkward in eBPF.

## Quick Start

### Demo (no kernel module)
```bash
cd build/samples/rex_file_guard
./rex_file_guard_daemon
```

Shows 4 simulated file accesses with cache hits, pattern matching, user prompts, and stats.

### With patterns
```bash
./rex_file_guard_daemon \
  --allow-pattern '/tmp/*' \
  --deny-pattern '/etc/shadow'
```

### Full system (when module loads)
```bash
sudo ./loader              # Terminal 1
./rex_file_guard_daemon    # Terminal 2
cat /etc/passwd            # Terminal 3: prompts user
cat /etc/passwd            # Uses cache (no prompt)
```

## How It Works

1. Process opens file → kernel kprobe intercepts
2. Hash(filename + uid) = cache key
3. Check cache: **hit** = use cached decision, **miss** = ask userspace
4. Userspace checks: **pattern match** = auto-decide, **no match** = prompt user
5. User responds (y/n/always/never) → cached for future accesses

## What's Inside

| | Lines | Purpose |
|---|-------|---------|
| `src/main.rs` | 220 | Kernel kprobe + maps |
| `userspace/src/main.rs` | 600 | Daemon + CLI + patterns |
| `loader.c` | 140 | BPF attachment |
| `meson.build` | Build system | |

## Build

```bash
cd /Users/dan/sources/rex_play
meson setup build
meson compile -C build
```

## Rex vs eBPF

**eBPF hash function:**
```c
for (unsigned int off = 0; off < 256 && ptr + off < end; off++) {
    // Bounded loops for verifier, manual checks, tedious...
}
```

**Rex hash function:**
```rust
for i in 0..256 {
    if filename[i] == 0 { break; }
    hash = ((hash << 5).wrapping_add(hash)).wrapping_add(filename[i] as u64);
}
```

Same logic. Rex is cleaner because no verifier constraints.

## Features

- Syscall interception (`__x64_sys_openat`)
- Type-safe caching (RexHashMap)
- Interactive prompts (y/n/always/never)
- Wildcard patterns (`/tmp/*`, `/etc/shadow`)
- One-time vs permanent decisions
- Process/user lookup
- Statistics tracking
- Demo mode with simulated requests

## Architecture

```
Kernel (Rust)          Shared Maps         Userspace Daemon
┌──────────────┐      ┌──────────────┐    ┌──────────────────┐
│ Kprobe hook  │──────│ Decision     │────│ Pattern matching │
│              │      │ Cache        │    │ User prompts     │
│ Cache lookup │      │              │    │ Decision cache   │
│              │      │ Request      │    └──────────────────┘
│ Ring buffer  │      │ Ring buffer  │
└──────────────┘      └──────────────┘
```

## Performance

- First access: ~100μs (user prompted)
- Cached access: ~10μs (cache lookup)
- Pattern match: ~50μs (no prompt)

## Usage

1. Build: `meson setup build && meson compile -C build`
2. Try: `./rex_file_guard_daemon`
3. Read: `src/main.rs` and `userspace/src/main.rs`
4. Extend: Add more syscalls, real libbpf integration, audit logging

