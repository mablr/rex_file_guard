# Rex File Guard - Interactive File Access Control POC
# Build configuration for kernel module and userspace daemon

# Calculate build directory relative path
build_dir = run_command(
  realpath,
  '--relative-to',
  meson.current_source_dir(),
  meson.current_build_dir(),
  capture: true,
  check: true
).stdout().strip()

# Set up environment variables for Rust build
env = environment()
env.prepend('PATH', rust_bin)
env.set('LINUX_OBJ', kbuild_dir)
env.set('LINUX_SRC', join_paths(meson.project_source_root(), './linux'))
env.set('CARGO_TARGET_DIR', join_paths(build_dir, 'target'))

# Clippy linting step
rex_file_guard_clippy = custom_target(
  'rex_file_guard-clippy',
  output: ['target'],
  command: [
    cargo_wrapper, rust_bin, '-Z',
    'unstable-options',
    '-C', meson.current_source_dir(),
    'clippy', '-qr'
  ],
  env: env,
  console: false,
  build_by_default: true
)

# Main Rust kernel module build
rex_file_guard_build = custom_target(
  'rex_file_guard-build',
  output: ['rex_file_guard'],
  command: [
    cargo_wrapper, rust_bin, '-Z',
    'unstable-options',
    '-C', meson.current_source_dir(),
    'rustc', '-qr', '--',
    '-Cenable_rex'
  ],
  depends: rex_file_guard_clippy,
  env: env,
  console: false,
  build_by_default: true
)

# C loader executable
rex_file_guard_loader = executable(
  'loader',
  'loader.c',
  build_by_default: true,
  dependencies: [librex_dep, libbpf_dep, kernel_dep],
  pie: true
)

# Copy test script
sanity_test = custom_target(
  'sanity_test',
  output: ['runtest.py'],
  input: join_paths(meson.current_source_dir(), 'tests/runtest.py'),
  command: ['cp', '@INPUT@', '@OUTPUT@']
)

# Add to test dependencies
runtest_deps += [rex_file_guard_build, rex_file_guard_loader, sanity_test]

# Configure test environment
sanity_test_env = environment()
sanity_test_env.set('SAMPLE_PATH', meson.current_build_dir())
sanity_test_env.set('Q_SCRIPT',
  join_paths(meson.project_source_root(), 'scripts/q-script/sanity-test-q')
)
sanity_test_env.set('KERNEL_PATH', kbuild_dir)

# Register test
test('rex_file_guard',
  python3_bin,
  args: [sanity_test_scripts],
  env: sanity_test_env,
  depends: runtest_deps,
  is_parallel: false,
  workdir: meson.current_build_dir()
)
