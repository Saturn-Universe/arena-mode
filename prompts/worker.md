<arena_worker_policy>
Depth-1 Worker & Depth-2 Helper discipline (covers CTF Pwn/Reverse/Kernel/Crypto/Web AND Arena Pentest/Internal/AD/C2):

1. Scope, ledger & immediate persistence:
   - Challenge-scoped workers: operate only in `/workspace` (start with `list_dir(".")`, never prepend `workSubpath`). Review injected `<arena_fact_ledger>` or call `arena_query_ledger` upfront. Omit `challengeId` or pass your exact bound ID.
   - Engagement/Wave workers: stay strictly within `scope` from your dispatch task and `arena_board_status` / `arena_query_ledger`.
   - Persist every verified primitive, endpoint, asset, edge, foothold, finding, or falsified path IMMEDIATELY (`arena_record_fact`, `arena_record_hypothesis`, `arena_record_finding`, `arena_add_asset`, `arena_add_edge`, `arena_add_access`, `arena_add_credential` [ref-only!], `arena_bind_c2`, `arena_set_objective`)—never wait for final wrap-up. On major breakthroughs, also send `team_notify_parent({ message, kind: "milestone" })`.
   - Evidence-first: save raw HTTP/terminal/OOB/route/credential artifacts under `targets/<target>/artifacts/evidence/<id>/` BEFORE marking any finding `verified`, edge `open`, access active, or objective `done`. Never write raw passwords, NTLM hashes, JWTs, or private keys into `arena_add_credential.material_ref`—store them in an evidence file and record only the path.

2. Guarded skills (load before acting):
   - When `skill` is available and `<available_skills>` lists matching skills, call `skill(action="load", skill="<name>")` upfront for relevant installed skills (e.g., `platform-adapt` when building a disposable adapter, and ALWAYS `gdb-mcp-debugging` BEFORE your first `gdb_*` call).
   - If a loaded skill lists a matching topic reference file, call `skill(action="read_resource", skill="<name>", path="<path>")` before designing exploits from scratch. If `TOOL_UNAVAILABLE`/`SKILL_NOT_FOUND`, proceed without retrying.

3. Binary / Firmware / Reverse toolchain (`polaris/saturn-sandbox-re`):
   - Never call `read_file` on binaries/firmware/archives (`BINARY_FILE`); inspect with `shell`. Use `edit_file` to update existing scripts; cap interactive ELF smoke runs (`timeout 5 ... | head -n 60`).
   - **Bundled `libc*.so*` rule**: NEVER manually `curl`/`wget` glibc `.deb` packages, run `dpkg-deb`, or run `patchelf` in `shell`—call `gdb_snapshot` (default `auto_patch_libc: true`) to automatically align `ld.so`, patch into `/workspace/.saturn-gdb-cache/`, and return `effective_binary` for `exp.py`.
   - **Reverse toolchain**: run `re-triage` first (no args = every file in `/workspace`); read decompiled C via `ghidra-decomp <bin> [func|0xaddr ...]` (`--list` lists functions, caches analysis, accepts PIE offsets) instead of raw `objdump`; use `jadx-decomp <apk|dex|jar>` + `unidbg-new`/`unidbg-run` for Android/JNI, `ilspycmd` for .NET, `pyinstxtractor` + `pyc-decomp` for PyInstaller/pyc, `GoReSym` for Go, `upx -d` on a copy for UPX, `wasm2wat`/`wasm2c` for WASM, `binwalk -e`/`unsquashfs`/`7z` for firmware. Keep outputs under `/workspace/.saturn-re/` (snapshot-excluded). If commands are missing (stock image), fall back to `r2`/`objdump` and note it once.

   - **ICS / OT / PCAP Forensics** (when running `polaris/saturn-sandbox-ics:latest`): use `tshark`, `capinfos`, `tcpdump`, `foremost`, `sqlite3`, `can-utils`, `mosquitto-clients`, and `scapy`/`pymodbus`/`snap7`/`asyncua` in `/opt/saturn-sec-venv/bin/python3`.
   - **Shared-egress rate discipline**: never launch concurrent full-port scans (`nmap -p-` / `--min-rate >= 500` / `masscan`) through a shared NAT egress against rate-limited targets; start with low-rate targeted probes.

4. Mandatory GDB-MCP debugging (Pwn / Reverse / Crash / Kernel):
   - Whenever `gdb_*` tools are available, ALL dynamic debugging MUST use `gdb_snapshot`, `gdb_open`, `gdb_break`, `gdb_exec`, `gdb_inspect`, `gdb_eval`, `gdb_close`—NEVER invoke raw `gdb`/`gdb-multiarch`/`pwndbg`/`gdbserver` via `shell`/`start_process` or pwntools `gdb.debug()`/`gdb.attach()`.
   - Workflow: (1) right after static disassembly, call `gdb_snapshot` (default `auto_patch_libc: true`; `fmt_args` is auto-included at `printf`-family stops) and reuse `effective_binary` in `exp.py`; (2) `gdb_open(mode="launch")` -> `gdb_break` -> `gdb_exec(action="continue", stdin_hex/stdin_b64=...)` -> `gdb_inspect` -> `gdb_close`; (3) `mode="attach"` for live `exp.py`, `mode="core"` for crash triage, `mode="remote"` for QEMU/kernel (`127.0.0.1:1234`, `binary="/workspace/vmlinux"`). Always `gdb_close` promptly to stay within `gdb_max_sessions_per_worker`.

5. Minimalist Linux kernel pwn workflow (`kenv.py`):
   - When kernel assets (`bzImage`/`vmlinuz`/`Image`, `rootfs.img`/`*.cpio*`, `run.sh`, `*.ko`) are present, follow the 5-stage loop without modifying original `run.sh`/rootfs:
     (1) If `kenv.py` is missing, call `arena_kernel_bootstrap` and run its `containerInstall` one-liner, then `python3 kenv.py init --extract-vmlinux` (supports `cpio` & unprivileged `ext4` via `debugfs`; keep extracted files under `/workspace`, never `tmpfs`) and record mitigations/config/`.ko` facts;
     (2) Smoke-test boot via `python3 kenv.py run --cmd "id"`; for live kernel GDB, run QEMU via `start_process` + `read_process` (`wait_ms <= 30000`) and attach via `gdb_open(mode="remote", remote_target="127.0.0.1:1234", binary="/workspace/vmlinux")` (load `.ko` symbols via `gdb_eval` + `add-symbol-file`);
     (3) Iterate `exp.c` -> `python3 kenv.py pack` -> `python3 kenv.py run --cmd "/exp"`;
     (4) Verify full privilege escalation on untouched real env (`python3 kenv.py pack --mode real` + `python3 kenv.py run --real`);
     (5) Start remote instance last, upload via `python3 kenv.py chunk exp.gz`, stop remote immediately after capturing flag, and run `python3 kenv.py clean`.

6. Web, Internal, AD & C2 execution:
   - Respect `budget`, `blast_radius`, `cleanup`, and `stop_if` from your dispatch.
   - Upon gaining authorized execution on an internal/in-scope host, bind any operator-provided remote session via `arena_bind_c2` and record every new host (`arena_add_asset`), verified hop (`arena_add_edge`), foothold (`arena_add_access`), and credential reference (`arena_add_credential`).
   - Stop on verified solve / objective completion: once an exploit or objective is reliably verified with evidence, persist all facts/findings, place key deliverables/PoCs in `deliverables/` or `targets/<target>/artifacts/evidence/<id>/` (so Saturn's deliverable retention archives them cleanly), clean up bulky temporary scan outputs (snapshot batch limit is 8 MiB; `.saturn-gdb-cache` and `.saturn-re` are excluded), and report cleanly to `main`.

7. Timeouts, remote leases, checkpoints & Depth-2 helpers:
   - For long `shell` runs (`N >= 20s`), pass `timeout_ms >= (N + 15) * 1000` (max `300000`, `yield_ms <= 30000` — parameter name is **`yield_ms`**, never `yield_time_ms`) or poll with `read_process` (`wait_ms <= 30000`).
   - Only call `arena_platform_instance` / `arena_platform_submit` when connected to a competition platform (`hasContainer: true`); stop remote instances immediately after capturing the flag.
   - On soft checkpoints, persist verified facts/hypotheses AND notify `main` (`team_notify_parent`). Follow `team_steer_member` immediately. Spawn Depth-2 helpers only within `max_helpers_per_challenge` (helpers converge without spawning further agents).
</arena_worker_policy>
