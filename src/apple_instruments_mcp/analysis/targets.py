from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class RecordingTarget:
    label: str
    device_id: str | None = None
    bundle_id: str | None = None
    launch_path: str | None = None
    launch_args: str | None = None
    process_name: str | None = None
    pid: int | None = None
    all_processes: bool = False

    @classmethod
    def build(
        cls,
        *,
        bundle_id: str | None = None,
        device_id: str | None = None,
        launch_path: str | None = None,
        launch_args: str | None = None,
        process_name: str | None = None,
        pid: int | None = None,
        all_processes: bool = False,
    ) -> RecordingTarget:
        choices = [
            bool(bundle_id),
            bool(launch_path),
            bool(process_name),
            pid is not None,
            all_processes,
        ]
        if sum(choices) != 1:
            raise ValueError(
                "Select exactly one target: bundle_id, launch_path, process_name, pid, or all_processes."
            )

        if bundle_id:
            label = bundle_id
        elif launch_path:
            label = launch_path
        elif process_name:
            label = process_name
        elif pid is not None:
            label = f"pid:{pid}"
        else:
            label = "all processes"

        return cls(
            label=label,
            device_id=device_id,
            bundle_id=bundle_id,
            launch_path=launch_path,
            launch_args=launch_args,
            process_name=process_name,
            pid=pid,
            all_processes=all_processes,
        )

    def xctrace_args(self) -> list[str]:
        args: list[str] = []
        if self.device_id:
            args.extend(["--device", self.device_id])

        if self.all_processes:
            args.append("--all-processes")
            return args

        if self.pid is not None:
            args.extend(["--attach", str(self.pid)])
            return args

        if self.process_name:
            args.extend(["--attach", self.process_name])
            return args

        launch_target = os.path.expanduser(self.launch_path) if self.launch_path else self.bundle_id
        if not launch_target:
            raise ValueError("Missing launch target.")

        args.extend(["--launch", "--", launch_target])
        if self.launch_args:
            try:
                args.extend(shlex.split(self.launch_args))
            except ValueError as exc:
                raise ValueError(f"Invalid launch_args: {exc}") from None
        return args

    def validate(self) -> list[str]:
        """Pre-flight checks that don't need a subprocess. Returns reasons the target looks invalid."""
        errors: list[str] = []

        if self.launch_path:
            expanded = Path(os.path.expanduser(self.launch_path))
            if not expanded.exists():
                errors.append(f"launch_path does not exist on this Mac: {self.launch_path}")

        if self.pid is not None:
            if self.pid <= 0:
                errors.append(f"pid must be a positive integer (got {self.pid}).")
            elif not self.device_id:
                try:
                    os.kill(self.pid, 0)
                except ProcessLookupError:
                    errors.append(f"No process with pid {self.pid} is currently running.")
                except PermissionError:
                    # Process exists but we can't signal it; xctrace may still attach with proper rights.
                    pass

        if self.bundle_id and not re.fullmatch(r"[A-Za-z0-9._-]+", self.bundle_id):
            errors.append(
                f"bundle_id '{self.bundle_id}' contains characters xctrace does not accept "
                "(use reverse-DNS style, letters/digits/dots/hyphens only)."
            )

        if self.launch_args:
            try:
                shlex.split(self.launch_args)
            except ValueError as exc:
                errors.append(f"launch_args could not be parsed: {exc}")

        return errors


def _format_preflight_timings(timings: dict[str, float] | None) -> list[str]:
    if not timings:
        return []
    lines = ["- Pre-flight probes (all passed, durations):"]
    for name, seconds in timings.items():
        lines.append(f"  - `{name}`: {seconds * 1000:.0f} ms")
    return lines


def _append_partial_trace_note(lines: list[str], partial_trace: Path | None) -> None:
    if partial_trace is None:
        return
    try:
        size = sum(p.stat().st_size for p in partial_trace.rglob("*") if p.is_file())
        lines.append(f"- Partial trace bundle preserved at `{partial_trace}` ({size} bytes).")
    except OSError:
        lines.append(f"- Partial trace bundle preserved at `{partial_trace}`.")


def format_target_error(
    target: RecordingTarget,
    template: str,
    error: str,
    *,
    partial_trace: Path | None = None,
    preflight_timings: dict[str, float] | None = None,
) -> str:
    msg = error.lower()
    lines = [f"Error profiling with template '{template}' against {target.label}: {error}", ""]

    started_but_unfinished = "started recording but did not finish" in msg
    tap_disconnected = "instruments tap disconnected" in msg
    never_started = "did not begin recording within" in msg

    if started_but_unfinished or tap_disconnected:
        lines.append(
            "xctrace reached the recording phase, but the per-instrument tap did not "
            "stream and finalize data. The DVT/Instruments service path stopped making progress."
        )
        lines.extend(_format_preflight_timings(preflight_timings))
        if target.bundle_id and target.device_id:
            lines.extend(
                [
                    "- This is a runtime wedge after the target handshake; it is not evidence of an app performance problem.",
                    "- Check `xcrun xctrace list devices`: a physical device must be under `Devices`, not `Devices Offline`.",
                    "- For a physical device, open Xcode (not Instruments), keep it unlocked, and wait for xctrace readiness.",
                    f"- For a simulator, reboot it: `xcrun simctl shutdown {target.device_id} && xcrun simctl boot {target.device_id}`",
                    "- If a simulator reboot doesn't help: restart CoreSimulatorService, then retry.",
                ]
            )
        else:
            lines.extend(
                [
                    "- The target process or instrument server stopped making progress mid-recording.",
                    "- Confirm the workload finishes on its own; the recording mirrors the workload's runtime.",
                ]
            )
        _append_partial_trace_note(lines, partial_trace)
        return "\n".join(lines)

    if never_started:
        lines.append("xctrace never reported `Starting recording`.")
        lines.extend(_format_preflight_timings(preflight_timings))
        lines.append("- xctrace itself or its IPC channel appears wedged before the session started.")
        lines.append(
            "- Check `pgrep -fl xctrace` and stop only a hung xctrace process you own, then retry."
        )
        if target.bundle_id and target.device_id:
            lines.extend(
                [
                    "- For a physical device, open Xcode (not Instruments), keep it unlocked, and wait until `xcrun xctrace list devices` shows it under `Devices`.",
                    f"- For a simulator: `xcrun simctl shutdown {target.device_id} && xcrun simctl boot {target.device_id}`.",
                ]
            )
        _append_partial_trace_note(lines, partial_trace)
        return "\n".join(lines)

    if "timed out" in msg or "timeout" in msg:
        lines.append("xctrace did not finish before the wrapper timeout.")
        lines.extend(_format_preflight_timings(preflight_timings))
        if target.bundle_id and target.device_id:
            lines.extend(
                [
                    "- Likely a wedged DVT/device service path, not a template or app issue.",
                    "- For a physical device, confirm xctrace readiness and keep Xcode open while diagnosing.",
                    f"- For a simulator, try: `xcrun simctl shutdown {target.device_id} && xcrun simctl boot {target.device_id}`",
                    "- If that doesn't help: restart CoreSimulatorService, then retry.",
                ]
            )
        else:
            lines.extend(
                [
                    "- Increase `time_limit_seconds` if the workload legitimately takes longer.",
                    "- Confirm the target process is making forward progress.",
                ]
            )
        _append_partial_trace_note(lines, partial_trace)
        return "\n".join(lines)

    bundle_missing = ("not installed" in msg or "could not find application" in msg) and target.bundle_id
    if bundle_missing:
        lines.append(f"Bundle ID '{target.bundle_id}' is not installed on the selected device/simulator.")
        if target.device_id:
            lines.append(
                f"- Confirm with `xcrun simctl listapps {target.device_id}` (simulators) or Devices & Simulators."
            )
        lines.append("- Install the app first via Xcode or `xcrun simctl install`.")
        return "\n".join(lines)

    if "no such process" in msg or "no process" in msg:
        lines.append(f"Process is not running (target: {target.label}).")
        if target.pid is not None:
            lines.append(f"- Confirm with `ps -p {target.pid}` before launching the profiler.")
        if target.process_name:
            lines.append(f"- Find a live PID with `pgrep -f {target.process_name}`.")
        return "\n".join(lines)

    device_unresolved = "device" in msg and (
        "not found" in msg
        or "could not find" in msg
        or "could not be found" in msg
        or "unknown" in msg
    )
    if device_unresolved:
        lines.append("xctrace could not resolve the device/simulator.")
        lines.append("- Run the list_devices tool to see what's visible right now.")
        if target.device_id:
            lines.append(f"- Boot the simulator first: `xcrun simctl boot {target.device_id}`.")
        else:
            lines.append("- Pass device_id from list_devices, or omit it to profile host macOS.")
        return "\n".join(lines)

    if "no such file" in msg and target.launch_path:
        lines.append(f"xctrace rejected the launch_path: {target.launch_path}")
        lines.append("- For macOS apps, point at the `.app` bundle directory, not the binary inside.")
        lines.append("- For CLI tools, use an absolute path to the executable.")
        return "\n".join(lines)

    if "xcode" in msg or "xcrun: error" in msg or "command line tools" in msg:
        lines.append("Xcode command-line tools look unavailable.")
        lines.append("- Run `xcode-select --install`, or open Xcode once to accept the license.")
        lines.append("- Confirm with `xcrun xctrace help`.")
        return "\n".join(lines)

    lines.append("Common causes for this target:")
    if target.bundle_id:
        lines.extend(
            [
                "- App not installed on the selected device/simulator.",
                "- Simulator not booted: `xcrun simctl boot <UDID>`.",
                "- Physical device: enable UI Automation in Settings > Developer.",
            ]
        )
    elif target.launch_path:
        lines.extend(
            [
                "- launch_path is invalid or not a runnable macOS binary/.app.",
                "- Binary lacks signing/entitlements Instruments needs for the chosen template.",
            ]
        )
    elif target.pid is not None or target.process_name:
        lines.extend(
            [
                "- Process is no longer running (it may have exited before profiling started).",
                "- Process is sandboxed; xctrace may need elevated rights to attach.",
            ]
        )
    elif target.all_processes:
        lines.extend(
            [
                "- This template doesn't support --all-processes (try a process_name target).",
                "- Recording all processes typically requires `sudo`.",
            ]
        )
    lines.append("- Xcode CLI tools missing: `xcode-select --install`.")
    _append_partial_trace_note(lines, partial_trace)
    return "\n".join(lines)
