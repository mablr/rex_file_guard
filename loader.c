#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <pwd.h>

#include <librex.h>
#include <bpf/libbpf.h>

#define EXE "./target/x86_64-unknown-none/release/rex_file_guard"

static int exiting = 0;

void sig_handler(int signum)
{
    exiting = 1;
}

int main(int argc, char *argv[])
{
    struct bpf_object *obj;
    struct bpf_program *prog;
    struct bpf_link *link = NULL;
    struct bpf_map *decision_cache;
    struct bpf_map *request_ring;
    struct rex_obj *rex_obj;

    printf("Rex File Guard - Interactive File Access Control\n");
    printf("Loading kernel module...\n");

    // Load the Rex object (compiled kernel module)
    rex_obj = rex_obj_load(EXE);
    if (!rex_obj) {
        fprintf(stderr, "ERROR: rex_obj_load failed\n");
        fprintf(stderr, "Make sure the kernel module is built with: meson setup build && meson compile -C build\n");
        return 1;
    }

    // Extract BPF object
    obj = rex_obj_get_bpf(rex_obj);
    if (!obj) {
        fprintf(stderr, "ERROR: rex_obj_get_bpf failed\n");
        return 1;
    }

    // Find the kprobe handler program
    prog = bpf_object__find_program_by_name(obj, "intercept_openat");
    if (!prog) {
        fprintf(stderr, "ERROR: Could not find program 'intercept_openat'\n");
        return 1;
    }

    // Attach the program to the __x64_sys_openat syscall
    // Note: bpf_program__attach_kprobe attaches to a function
    // For syscalls, we attach to the __x64_sys_* symbol
    printf("Attaching to __x64_sys_openat...\n");
    link = bpf_program__attach_kprobe(prog, false, "__x64_sys_openat");
    if (libbpf_get_error(link)) {
        fprintf(stderr, "ERROR: bpf_program__attach_kprobe failed\n");
        return 1;
    }

    // Find maps
    decision_cache = bpf_object__find_map_by_name(obj, "DECISION_CACHE");
    if (libbpf_get_error(decision_cache)) {
        fprintf(stderr, "ERROR: Could not find map 'DECISION_CACHE'\n");
        goto cleanup;
    }

    request_ring = bpf_object__find_map_by_name(obj, "REQUEST_RING");
    if (libbpf_get_error(request_ring)) {
        fprintf(stderr, "ERROR: Could not find map 'REQUEST_RING'\n");
        goto cleanup;
    }

    printf("Successfully loaded and attached!\n");
    printf("kernel module is now intercepting openat() syscalls.\n");
    printf("Current policy: DENY ALL (Phase 1 - minimal implementation)\n");
    printf("\n");

    // Set up signal handling
    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    printf("Press Ctrl+C to exit...\n");

    // Keep the program running
    while (!exiting) {
        sleep(1);
    }

    printf("\nShutting down...\n");

cleanup:
    if (link) {
        bpf_link__destroy(link);
    }
    printf("Done.\n");
    return 0;
}
