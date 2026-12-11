# Changelog

## 1.3.0 - 2026-12-11

- Fixed installs pulling `mcp` 2.x, where `mcp.server.fastmcp` no longer exists and the server failed to start (1.2.1 breaks on a fresh install). Dependencies are now bounded to `mcp>=1.0.0,<2` and `pydantic>=2.0.0,<3`.
- Fixed Time Profiler and App Launch reading zero samples from Xcode 27 exports and reporting a healthy 0ms profile. Xcode 27 moved backtrace frames out of the `<backtrace>` wrapper; the export format depends on the Xcode that exports the trace, not the one that recorded it.
- Added per-Xcode export-format adapters (`analysis/xcode/`). The server detects the active Xcode with `xcrun xcodebuild -version` (honoring `DEVELOPER_DIR`) and parses with the matching adapter; `doctor` shows it as `xctrace_adapter`. Xcode 26 and 27 are validated against real exports; other versions use the closest adapter and every report is marked low confidence.
- Reports now say when an export has rows but none match the active adapter's format, instead of reporting empty data as healthy. Empty Time Profiler / App Launch / Network exports no longer count as evidence, and a Leaks export with zero leaks keeps its section in the `memory` preset.
- Allocations reports persistent memory at the end of the trace instead of a "peak" that was never a peak, and no longer fabricates a value as live memory × 1.3. `AllocationAnalysis.peak_memory_mb` is deprecated in favor of `persistent_memory_mb` and will be removed in 2.0.0.
- `profile_ios_app` on a simulator now launches the app by its `.app` path, so system apps (Settings, Safari) can be profiled; xctrace cannot resolve their bundle IDs on a simulator.
- Added `launch_args` to `profile_ios_app`, `device_id` to `profile_process`, and `scope_start_ms`, `scope_end_ms`, `user_binaries` and `dsym_path` to `compare_cpu_traces`.
- Trust finalized Time Profiler, App Launch and Network bundles (CoreSpace stores, `run.zip`) when xctrace exits non-zero, e.g. a `--launch` target that outlives `--time-limit`.
- Added timeouts to `xctrace list` (15s) and `xctrace export` (120s), terminate child processes when a request is cancelled, and stop the recording watchdog from hanging on output lines over 64 KiB.
- Expand `~` in `launch_path` before invoking xctrace, and stop rejecting PIDs on physical devices by checking them against the Mac's process table; simulator PIDs are still verified.
- Invalid targets, malformed `launch_args`, inverted thresholds (e.g. `launch_good_ms` above `launch_critical_ms`) and inverted or negative scope windows now return a clear error before recording or exporting. Non-UTF-8 bytes in exports no longer abort an analysis.
- Comparisons use the full method/offender/allocation lists instead of only the displayed top 15, and a zero delta is labeled "unchanged" instead of "improvement".
- Main-thread sample gaps are reported but no longer downgrade Time Profiler status: Time Profiler only samples running threads, so a gap cannot distinguish an idle main thread from a blocked one.
- Device names resolve like `xctrace --device` (unique, case-insensitive substring; exact UDID), so an ambiguous name no longer picks the wrong device section. `doctor` runs `xctrace list devices` once instead of twice.
- Added `scripts/capture_xctrace_fixtures.py` and anonymized real export fixtures for Xcode 26.6 and 27.2; every parser runs against every captured Xcode. See "Supporting a new Xcode version" in the README.

## 1.2.1 - 2026-07-17

- Mark analyses and comparisons as inconclusive when `xctrace export` fails instead of parsing missing or partial XML and potentially reporting false zero activity.
- Include subprocess exit status or terminating signals such as `SIGSEGV` in `xctrace` command failures.
- Diagnose physical-device readiness wedges before recording: devices visible to CoreDevice/`devicectl` but listed under `Devices Offline` by `xctrace` now fail fast with Xcode-specific preparation guidance instead of stalling until the watchdog fires.
- Extended `doctor` with online/offline device counts, CoreSimulator readiness, and sandbox-access diagnostics, so a sandboxed MCP process losing write access to InstrumentsCLI/CoreSimulator state no longer masquerades as a tracing wedge.
- Fail faster on known Instruments tap disconnections and reduced the recording teardown grace from 60 to 15 seconds.

## 1.2.0 - 2026-07-16

- Fixed `analyze_network` to export the Network Connections XPath instead of the trace table of contents.
- Stopped force-killing every `xctrace` process on the Mac before recordings. The watchdog now owns and terminates only the child process created for the current request.
- Normalized Time Profiler CPU-active time by the observed wall-clock sample span before assigning overall status. The parser now recognizes xctrace's real `sample-time` and formatted thread fields, reports distinguish cumulative CPU-active time from average CPU load, and no longer claim the main thread is blocked without main-thread evidence.
- Fixed healthy Time Profiler methods with `ok` severity being incorrectly promoted to an overall warning.
- Clean up empty temporary run directories, zero-byte `.trace` bundles, and `RunIssues.storedata`-only bundles after failed recordings while continuing to preserve partial traces containing real payloads.
- Honor `keep_trace=True` on recording failures by preserving the run directory and reporting trace/XML artifact paths even when an artifact was not created.
- Added a macOS CI smoke test that executes the installed `xcrun xctrace` through the project subprocess wrapper.

## 1.1.0 - 2026-06-17

- Added two new MCP tools: `doctor` (one-shot xctrace health check with xctrace version/path and device/template/instrument counts) and `profile_preset` (`cpu`/`memory`/`network`/`full` bundles that record multiple instruments in a single trace and report each family that produced data).
- Added dSYM symbolication to the time-profile tools. Pass `dsym_path` on `analyze_time_profiler` / `analyze_time_profiler_trace` to resolve raw-address frames from release builds; UUID is verified via `dwarfdump` before `atos` runs and atos line-count mismatches drop the batch entirely, so symbol names are never invented.
- Added scope/hang/user-method views to time profiler analysis. `scope_start_ms` and `scope_end_ms` clip samples to a window; `hang_threshold_ms` (default 250) surfaces main-thread inter-sample gaps as candidate stalls in a new "Main Thread" section; `user_binaries` filters a "Top User Methods" view so system frames don't crowd out app code.
- Replaced the `--time-limit + 30s` wrapper timeout on xctrace record with a streaming watchdog: 15s startup deadline + 60s teardown grace, with distinct diagnostics per phase and the last xctrace stdout line preserved so post-launch tap wedges (DTServiceHub/dtsecurity stalling after the simulator accepts the launch) are diagnosable from the response alone.
- Trust the saved `.trace` bundle as ground truth when xctrace exits non-zero with a finalized bundle (e.g. a `--launch` target killed by `--time-limit` returning its own exit status). A bundle is considered finalized when `Trace*.run/` holds anything beyond the boilerplate `RunIssues.storedata`.
- Pass `--no-prompt` on every record so xctrace doesn't hang on privacy prompts in non-interactive use; surface per-probe iOS preflight wall-clock timings in the failure diagnostic so it's obvious which probes passed before a post-launch wedge.

## 1.0.4 - 2026-06-15

- Replaced the blunt `time_limit + 30s` wall timeout on `xctrace record` with a streaming watchdog that bails out within `time_limit + 15s` grace when xctrace announces `Starting recording` but never finishes — the post-launch runtime wedge case where the 1.0.3 pre-flight already passed.
- Added a separate 15s startup timeout for the case where xctrace itself never reaches `Starting recording`, with a distinct diagnosis that suggests `pkill -9 xctrace`.
- Pre-flight now records per-probe wall-clock durations and surfaces them in the failure diagnostic so it's obvious which probes passed before the record-time wedge.
- Preserved the last line of xctrace's stdout in the error message so DTServiceHub-style runtime wedges are diagnosable from the response alone.

## 1.0.3 - 2026-06-15

- Fixed `profile_ios_app` and other iOS tools hanging ~40s with a generic `Command timed out` when CoreSimulator is wedged. Added a fast pre-flight (`simctl list devices` + `simctl get_app_container`, 5s each) that short-circuits with a specific diagnosis for wedged CoreSimulator, non-booted simulator, or missing app — including the exact recovery commands.
- Improved the timeout branch in `format_target_error` so xctrace timeouts against an iOS simulator now name CoreSimulator as the likely cause and suggest `simctl shutdown && boot` / `killall com.apple.CoreSimulator.CoreSimulatorService`.
- Preserved the partial `.trace` bundle when recording fails so it can be inspected in Instruments.app instead of being cleaned up.

## 1.0.2 - 2026-06-15

- Restored analysis against real `xctrace` XML exports after validating physical-device traces.
- Added validated Allocations and Leaks parsers for the exported Instruments detail rows.
- Added Network trace analysis for `network-connection-detected` socket-level rows when HTTP/HAR task details are absent.
- Updated parser status documentation and regression coverage for the validated trace shapes.

## 1.0.1 - 2026-06-15

- Fixed generated `xcrun xctrace record --output` paths to use `.trace`, which current Xcode versions require for recording.
- Updated MCP tool descriptions, examples, and README guidance from `.xctrace` to `.trace` for recorded trace bundles.
- Added regression coverage for generated record commands and dry-run output.

## 1.0.0 - 2026-06-15

- Initial Python release of `apple-instruments-mcp`.
- Added profiling tools for Apple platform apps, host processes, and all-processes recordings through `xcrun xctrace`.
- Added analysis and comparison tools for launch, allocations, leaks, CPU, and network traces.
