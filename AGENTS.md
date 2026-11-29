# AGENTS.md

## Project Overview

**security.nix** is a Nix flake providing NixOS packages and modules for endpoint security and detection. It packages fapolicyd, rustinel, YARA Forge rules, and SigmaHQ rules for declarative deployment on NixOS.

## Repository Structure

```
.
├── flake.nix                  # Flake entry point: packages, modules, overlays, checks, formatter
├── flake.lock                 # Locked dependency versions (nixpkgs only)
├── shell.nix                  # Development shell (nixfmt-rfc-style, nil)
├── packages/
│   ├── fapolicyd/
│   │   ├── default.nix        # fapolicyd derivation with NixOS patches
│   │   └── patches/
│   │       ├── nixos-symlinks.patch  # Removes O_NOFOLLOW for /etc symlink compat
│   │       └── dyn-linker.patch      # Replaces m4 dynamic linker discovery with placeholder
│   ├── rustinel/
│   │   └── default.nix        # Binary package from GitHub releases
│   ├── apparmor-d/          # apparmor.d built with its prebuild for "nixos" (store paths, priorities, compile check)
│   ├── secilc/ selinux-policy-minimal/  # from nix-selinux
│   ├── minisoc/             # MiniSOC engine + CLI (Rust crate: src/, prompts/, ui/ QML)
│   ├── minisoc-ui/          # Quickshell widget package (QML from minisoc/ui + wrapper)
│   ├── yara-forge-rules/
│   │   └── default.nix        # YARA Forge curated rules (zip)
│   ├── shirudo/             # shirudo CLI (role operator/target) + bpf-next kernel (kernel.nix)
│   ├── sbomnix/             # nixpkgs sbomnix + build fixes (typepy pins, reuse man, makeWrapperArgs)
│   └── sigma-rules/
│       └── default.nix        # SigmaHQ detection rules (zip)
├── modules/
│   ├── fapolicyd.nix          # NixOS module: services.fapolicyd options & config
│   ├── rustinel.nix           # NixOS module: services.rustinel options & config
│   ├── elastic-agent.nix      # NixOS module: services.elastic-agent options & config
│   ├── jit-hater.nix          # NixOS module: services.jit-hater options & config
│   ├── apparmor.nix           # NixOS module: security.apparmor-d (on top of nixpkgs security.apparmor)
│   ├── selinux/               # NixOS module: security.selinux (from nix-selinux, MIT, see LICENSE there)
│   ├── minisoc.nix            # NixOS module: services.minisoc (Vector collector, engine user service, AI)
│   ├── minisoc-lib.nix        # Vector/VRL config generator shared with checks
│   ├── minisoc-home.nix       # Home Manager module: programs.minisoc (widget, rules seed, prompts)
│   ├── shirudo.nix            # NixOS module: security.shirudo (operator / target)
│   ├── vulnscan-lib.nix       # Shared by the scanners: hardening, timer, jq line helpers (line format)
│   ├── vulnix.nix             # NixOS module: security.vulnix (timer, whitelist, journal lines for MiniSOC)
│   ├── sbomnix.nix            # NixOS module: security.sbomnix (SBOM per generation, vulnxscan); sbomnix-report.py
│   ├── container-scan.nix     # NixOS module: security.containerScan (Trivy, Docker/Podman/rootless)
│   └── security.nix           # Aggregation module: imports all of the above
├── checks/
│   ├── nixos-test.nix         # VM integration tests (permissive, enforcing, known-libs profiles)
│   ├── elastic-agent-test.nix # VM integration test (standalone agent wiring)
│   ├── jit-hater-test.nix     # VM integration test (service stays active, nested config accepted)
│   ├── minisoc-vector-test.nix # vector validate + vector test of the generated VRL parsers
│   ├── shirudo-test.nix       # VM test: target on the patched kernel + swtpm, operator genkey
│   ├── vulnix-test.nix        # VM test: real vulnix against a fake NVD mirror, whitelist, MiniSOC spool
│   ├── sbomnix-test.nix       # VM test: sbomnix + vulnxscan (grype stub), SBOMs, merge, dropped-vulnix detection
│   ├── container-scan-test.nix # VM test: Docker + Podman root/rootless, export once, SBOM, secrets (trivy sbom stub)
│   ├── vulnscan-eval.nix      # eval: oci-containers split Trivy / sbomnix / vulnix, privacy defaults
│   ├── fake-nvd.nix           # fixtures: fictional NVD mirror + hello derivation built in the VM
│   └── minisoc-test.nix       # VM test: collector -> engine -> filters/lifecycle/AI guardrails -> widget, HM
├── docs/minisoc.md           # MiniSOC documentation
├── example/
│   ├── flake.nix              # Standalone example flake (from-local / from-github sources)
│   ├── fortress.nix           # Example NixOS host config (fapolicyd + rustinel + disko + impermanence)
│   ├── disko.nix              # Disk layout (btrfs + ESP via disko)
│   ├── impermanence.nix       # Btrfs root rollback + persistence via impermanence
│   └── README.md              # Deployment instructions (nixos-anywhere, nixos-rebuild)
└── README.md                  # Full documentation
```

## Key Concepts

- **fapolicyd** — File access policy daemon for application whitelisting. On NixOS, `/etc` is a symlink forest to `/nix/store`, so upstream's `O_NOFOLLOW` breaks. The package patches this out. The module provides three profiles: `nixos` (trust `/nix/store` + `/run/wrappers`), `known-libs` (trust db + shared libs), `custom` (no defaults). All deny rules use `deny_syslog` (not `deny_audit`) because NixOS has no auditd — `deny_audit` events go to the audit subsystem which is unconfigured, making denials invisible in the journal. Always start with `permissive = true` to avoid deadlocks.
- **rustinel** — eBPF-based EDR (Sigma/YARA/IOC). Distributed as prebuilt musl binaries. The module generates TOML config, manages YARA/Sigma/IOC rule files, and sets `CAP_BPF`/`CAP_NET_ADMIN`/`CAP_SYS_RESOURCE`/`CAP_SYS_ADMIN` capabilities automatically. Requires Linux 5.8+ with BTF. When `yaraRulesPackage` or `sigmaRulesPackage` are set, the module deploys the packaged rules instead of the demo defaults. The default Sigma rule matches `whoami` execution, including NixOS multi-call `coreutils` binaries via `CommandLine|contains: whoami`. Known limitation: YARA scanning does not trigger on process-start events with relative paths (`./binary`) — only absolute paths are scanned. After a rustinel crash-loop (e.g. from invalid config), the eBPF tracepoints may become orphaned and YARA stops receiving events — a full VM reboot is required to restore eBPF functionality. Valid `match_debug` values since v1.8.0 are `"off"`, `"summary"`, and `"full"` (earlier versions crashed on anything but `"off"`).
- **YARA Forge rules** — Curated YARA rule sets. The rustinel module strips `console.log` calls from YARA rules (JavaScript `console` is not available in YARA's native engine).
- **SigmaHQ rules** — Complete Sigma detection rules for use with rustinel.
- **elastic-agent** — Official Elastic Agent (standalone or Fleet-managed). The package is the upstream tarball with the ELF interpreter patched for NixOS. The module materialises a writable copy of the package tree under `stateDir` (the binary resolves its vault relative to `/proc/self/exe`, which would target the read-only store otherwise). For Elastic Defend, two NixOS workarounds are required and shipped: `enableEndpointShim` (`/bin/systemctl` symlink — the endpoint installer hardcodes it) and `mutableUnitsDir` (converts `/etc/systemd/system` from the NixOS store symlink into a real 0755 directory, re-synced from `/etc/static/systemd/system` at every activation, preserving foreign files). Verified empirically on 9.5.4: the endpoint installer writes its unit with a direct `openat()` (fails EACCES through the store symlink → rollback exit 79 → infinite `Starting: endpoint service runtime` loop), while `systemctl enable/start` go through PID 1 and never need a writable directory. Beware: `cp -a` from the store dir copies its 0555 mode — the activation script `chmod 0755`s the top-level directory (the agent has `NoNewPrivileges` and no `CAP_DAC_OVERRIDE`, so an owner-unwritable dir blocks it). Never dereference the sync (`cp -aL`): the `.wants/` entries MUST remain symlinks — systemd ignores regular files in wants dirs, which silently kills udevd/networkd at boot.
- **jit-hater** — Behavioral memory-threat detector (dumps suspicious pages for offline YARA/AV scanning). The binary parses its YAML config with serde `deny_unknown_fields` and expects a **nested** schema (top-level sections `dump`/`monitor`/`scanner`/`rules`/`log`) — the module's `settings` options are declared as nested suboptions so the generated YAML matches; flat dotted keys (`dump.directory:`) make the service crash-loop with `unknown field` (this was the initial module bug, caught by the VM test). `settings` is a freeform YAML type: extra upstream keys pass through. `services.jit-hater.configFile` (read-only) exposes the generated file for debugging/manual runs. On JIT-dense desktops, `rwx_region`, `unbacked_rx` and the `mprotect_*`/`mmap_*` eBPF rules fire on every JIT compilation (browsers, bun, node, NixOS wrapped binaries — whose comm is `.name-wrapped`, not the package name) — disable them via `settings.rules.disabled` and keep the behavioral rules (`fluctuation`, `memfd_exec`, `ptrace_*`, `deleted_file_exec`); tune `rules.jit_allowlist` (fluctuation) and `rules.process_allowlist` (full ignore, comm prefix).
- **MiniSOC** — Personal local SOC (`docs/minisoc.md`). Vector (system service `minisoc-collector`, user `minisoc-collector`, only `CAP_DAC_READ_SEARCH`, `PrivateNetwork`) parses sources with VRL into a spool (`/var/lib/minisoc-collector/spool`, group `minisoc`). The Rust engine (`minisoc engine`) is a **systemd user service** (`ConditionGroup=minisoc`, users from `services.minisoc.users`) so it can read the 0600 per-user `~/.config/minisoc/alert_filter.yaml` without root; it normalizes, de-duplicates (id = hash of source+raw line; `Store::record` also groups lines of the same fingerprint/severity/filter outcome into the open alert within `engine.aggregateWindow`, via the `events_fp_open` index — without it an audit denial loop is one row per line and the AI waiters call `fingerprint_stats` per row: quadratic), filters, stores lifecycle in SQLite (`~/.local/state/minisoc`) and writes `$XDG_RUNTIME_DIR/minisoc/state.json` for the Quickshell widget, which only reads that file and runs `minisoc <action>`. Alerts are closed with a verdict (`tp`/`fp`, stored in the historical `discarded*` columns + `verdict`; legacy closures count as fp); `discard` is a hidden CLI alias of `fp`. Rule counters (`filter_stats`) are keyed by a hash of the rule spec and reset when it changes (`sync_rule_stats` on every reload); `filter_hits_daily` keeps per-day buckets for the sliding `recent_hits` window (`filter.recentDays`), on which the review retires AI rules (review every 6 h by default). The AI owns `ai_filters.yaml` (auto-filter, accepted AI proposals, scheduled filter review `src/ai/review.rs`, thread `ai-review`); it never writes the user file. Invariants enforced in code (keep them): pinned alerts are never hidden by rules nor touched by the AI; an invalid rules file is rejected as a whole and its last valid version stays in force; writes to the user file only append (backup + validated atomic write), the AI file is rewritten whole (validated, backed up); the filter review learns only from the user's closures, a rule it writes must cover >= minimumFalsePositives user-FP closures and hide no pinned/TP/high/critical alert nor any pattern never closed as FP, it only changes or deletes AI-file rules (age + low-hits limits, immediate delete when a rule hides a TP); AI never auto-discards critical/unknown, AI rules get an injected `severity` excluding critical/high and must stay within one similarity fingerprint; non-loopback LLM endpoints need `ai.allowRemote`. Web UI (`minisoc web`, src/web.rs + web/, std-only HTTP/1.1, user service `minisoc-web`, `services.minisoc.web`): same model as the widget (reads state.json, runs the CLI through a whitelist in `action_args`; ids validated, never an option). Loopback only (also asserted by the module type), bearer token in `$XDG_RUNTIME_DIR/minisoc/web.token` (other local users reach loopback ports), Host check (DNS rebinding), Origin check on POST, CSP `script-src 'self'` without unsafe-inline: inline `style` attributes are blocked too, so app.js sets styles through the CSSOM (`el.style.setProperty`); data only via textContent. `--open` goes through a 0600 redirect page (argv is world-readable). Rustinel 1.8 writes flat ECS keys and rotates `alerts.json.YYYY-MM-DD` (root 0600 in a 0700 dir). Collector rate limit: Vector `throttle` keyed on `.minisoc.rate_key` (md5 of source + message without digits; `encode_json` because `string()` is fallible for some sources and infallible for others, and VRL rejects both a missing and an unnecessary `??`). Widget/web notifications: per-fingerprint cooldown + maxPerMinute + one summary. Vector interpolates `$VAR` in its config, so `$` is doubled in generated VRL. Nix `builtins.match` is POSIX ERE: no `[:...]`/`\[` constructs. Journal sources (`type = "journald"`, `transform` VRL hook) feed the AppArmor/SELinux/fapolicyd integrations (`macTransforms` in minisoc-lib.nix, tested by `vector test`); fapolicyd logs the same `dec=deny_syslog` line in permissive mode, so the integration takes the mode from `services.fapolicyd.permissive`. VRL: no `if` or multi-line `+` inside object literals (assign fields one by one).
- **AppArmor / apparmor.d** (`security.apparmor-d`, docs/apparmor.md). `packages/apparmor-d` runs apparmor.d's Go `prebuild` for a patched-in `nixos` distribution. AppArmor matches the *resolved* exec path (`/nix/store/<hash>-pkg/bin/foo`), so store globs go both in the tunables AND in prebuild's built-in `DefaultTunables` (pkg/aa/apparmor.go) — attachments are resolved from the latter; forgetting it leaves `profile ls /{,usr/}bin/ls` attaching to nothing. Store globs turn exact `/foo Px` vs `/* ix` into glob/glob "conflicting x modifiers": `exec-priority.pl` adds AppArmor 4.1 `priority=` (upstream priority ×10, + 3 for a specific program in a profile, + 2 in an abstraction; the NixOS base abstraction is written after that pass with explicit levels); NixOS layout fixes: `nix-libexec.pl` (lib/<pkg>/foo → libexec/foo, on the sources before prebuild so attachments get it), `nix-coreutils.pl` (multi-call coreutils), `nix-fhs.pl` (literal /usr/bin, /usr/share, /usr/lib exec paths, idempotent, run on sources and on the final tree), per-profile `fix` lines before `local/<name>` hooks. Validate with the count of `//null-` children in the journal (unmatched transitions, complain mode). Remaining failures are moved to `share/apparmor.d/nixos/incompatible.tsv` by a full compile at build time. Modes are written into profile flags in the module's tree (`set-mode.pl`): `apparmor_parser --complain` disables the cache. Loading happens inside nixpkgs' apparmor.service (ExecStartPost/ExecReload mkAfter) because it runs `aa-teardown`/`aa-remove-unknown`. Cache `/var/cache/apparmor-d/<tree-hash>` (store mtimes are all equal, AppArmor's own check would accept stale entries). Impermanence: `persistentStoragePaths` (auto from environment.persistence) writes `alias /etc/ -> /nix/persist/etc/,` rules in tunables/alias.d (AppArmor matches the resolved path of symlinked/bind-mounted persistent files). Plain `deny` rules are silent (use `audit deny` in tests); AppArmor events are in the journal with `_TRANSPORT=audit`, not `journalctl -k`.
- **USBGuard** (`security.usbguard`, docs/usbguard.md). On top of nixpkgs' services.usbguard: own daemon conf (ExecStart mkForce, nixpkgs hardening kept); `/var/lib/usbguard/rules.conf` = a NixOS-managed block between marker lines (rewritten by an ExecStartPre `+` script with awk exact-line matching: sed regex escaping duplicated it) + kept learned rules (generate-policy once, `allow-device -p`). learn = ImplicitPolicyTarget allow. `usbguard-events.service` parses `usbguard watch` **PolicyApplied** events (PolicyChanged is not emitted when a device stays blocked) into `decision=… by=default|rule` lines; rule_id >= 4294967290 = default target. apparmor.d's usbguard-daemon profile needed /var/lib/usbguard (packages/apparmor-d fix).
- **CrowdSec** (`security.crowdsec`, docs/crowdsec.md). On top of nixpkgs' services.crowdsec + crowdsec-firewall-bouncer; supports both nixpkgs shapes (`localConfig`+`settings.general` <= 25.11, `settings.*` >= 26.05) via `options.services.crowdsec.settings.type.getSubOptions [] ? config`. 26.05 writes profiles/simulation with systemd-tmpfiles: no `%` in values (specifiers), and the engine needs a restart on change (restartTriggers hash). `duration_expr` belongs to the profile, not the decision. Hub needs network at start: no VM test, `checks/crowdsec-eval.nix` evaluates instead. Test attacks on a host: network namespace with 203.0.113.7 (private ranges are whitelisted by crowdsecurity/whitelists); `ip netns exec` is blocked by apparmor.d (use nsenter).
- **SELinux** (`security.selinux`, docs/selinux.md, modules/selinux/selinux.md). Vendored from nix-selinux (commit 4eb2952, MIT). Needs the systemd initrd. security.nix changes are tagged `[security.nix]`: `pathSubstitutions` (file_contexts.subs, for impermanence), `pamServices` (pam_selinux on systemd-user and the display manager), `userContextServices` (SELinuxContext= for Home Manager activations, whose dbus-run-session would otherwise be system_dbusd_t) and nixos.te rules found on owned. Mutually exclusive with apparmor-d. Rebuilds systemd, PAM, OpenSSH, coreutils, dbus-broker with SELinux (long first build). owned (Hyprland/SDDM desktop) boots and logs in enforcing. `mutableLabelRevision` includes relabelPaths, otherwise adding a path never relabels it.
- **shirudo** (`security.shirudo`, docs/shirudo.md, pre-release upstream). `packages/shirudo/kernel.nix` is bpf-next at the commit shirudo pins + its patches (0001, 0002, 0020-0024) on the regular NixOS kernel config. `BPF_FMODRET_SCAN` is gated in Kconfig by `tools/bpf/resolve_btfids/llvm-mc.sh`: it needs `LLVM_CONFIG` (extraMakeFlags) and LLVM's system libs (libxml2, zlib, zstd, ncurses) in depsBuildBuild, otherwise it is silently dropped ("unused option") or resolve_btfids fails to link. Do not set BLK_DEV_DM/DM_VERITY = yes (repeated-question loop with NixOS' config). The CLI is built against `kernel.dev/lib/modules/<modDirVersion>/build/vmlinux` (`BPF_VMLINUX_BTF`; the build host has no /sys/kernel/btf of that kernel). Only the operator package embeds clang (`SHIRUDO_CLANG_PATH`, `shirudo build`, upstream requires clang 23: llvmPackages_23): 1.6 GB vs 95 MB for the target. The operator files come from upstream's `install-operator` run on `Makefile.shirudo` with the dirs passed explicitly (the top Makefile also builds quote-check's static OpenSSL; `-o quote-check` + a placeholder skips it); the VM test builds and signs `share/shirudo/examples/basic.bpf.c`. shirudo `mlockall`s: run it under `prlimit --memlock=unlimited:unlimited` from a shell. `keysDir` must stay `/var/lib/shirudo/keys` for `shirudo status` to recognise an operator. Target units are generated from `systemd/*.service.in` (`@bindir@`) and only enabled with `enforce`, which asserts no unsigned BPF loader (rustinel, jit-hater). Not ported: the dracut boot chain (signed dm-verity images) — enforcement on NixOS needs it.
- **vulnix** (`security.vulnix`, docs/vulnix.md). Timer + oneshot `vulnix.service` (DynamicUser, cache `/var/cache/vulnix`, report `/var/lib/vulnix/report.json`), default `--system --closure` (runtime closure). The script prints one journal line per vulnerable package with no timestamp nor store hash (format shared by the three scanners in `modules/vulnscan-lib.nix`, all values JSON-quoted through jq `kv`; parsed by `vulnTransform`): MiniSOC ids are a hash of the line, so a re-scan is an occurrence of the same alert, even a closed one, and a new CVE is a new alert. Exception: `desc="CVE-…: … | …"` (top-3 CVE descriptions, cleaned of `"`/backslash/`|`/newlines so no escape is ever needed, for the AI to spot homonymous products) is stripped from `.raw` by `vulnTransform` and becomes `cve_descriptions`, so a reworded NVD text opens no new alert. vulnix reports one entry per *derivation*: `linesJq` groups by pname + version (union of CVEs, `instances`, `partial` = CVEs missing from one copy), otherwise two nixpkgs instances give duplicate or near-duplicate alerts and inflated `scan_done` counts. Exit codes: 0 / 1 (only whitelisted, with `--show-whitelisted`) / 2 (vulnerable, but also any vulnix RuntimeError): success is "rc <= 2 and stdout is a JSON array", else `scan_failed` (a `low` alert). vulnix's `nix --help` check for `--experimental-features` is wrong with current Nix: `NIX_CONFIG=extra-experimental-features = nix-command` is required. vulnix needs the `.drv` of every root path: the NixOS test VM's store db has no derivers for the system closure (closureInfo), so the VM test builds a `hello` derivation inside the VM and scans it with `scanSystem = false`; hosts deployed by `nix copy`/nixos-anywhere have the same problem. The whitelist TOML is hand-written (quoted section names are required by vulnix's own header regex; JSON strings/arrays are valid TOML).
- **sbomnix** (`security.sbomnix`, docs/sbomnix.md). `packages/sbomnix` = nixpkgs' sbomnix fixed (does not build at the locked revision: SimpleSQLite/sqliteschema pin typepy < 2 → `pythonRelaxDeps`, reuse's Sphinx `man` output missing → html only, `makeWrapperArgs` was one string → split); `grype`/`vulnix` are package args (`nvdMirror` wraps vulnix with `--mirror`, the VM test stubs grype). Per target: `sbomnix` once per store path (`sbom/<name>/`, `current`, keep N), then `vulnxscan --skip-osv` (OSV / `--triage` / `--nixprs` only with `allowRemote.*`: they send the inventory). The lines come from `modules/sbomnix-report.py` reading vulnxscan's **CSV** report, not `--evidence-out` (the evidence JSON is built before the whitelist is applied, so it contains whitelisted findings; it is only read for the CVE descriptions, which the CSV lacks). vulnxscan writes no CSV when nothing is found. It runs vulnix with `raise_on_error=False` and discards its results whenever vulnix writes to stderr: the report then has no `vulnix` column (or, without a report, stderr has `['vulnix'`), and the script emits `scan_failed scanner="vulnix" rc="dropped by vulnxscan"` and exits 3. The vulnxscan whitelist CSV (`vuln_id` regex, `comment`, `package`, `version_local`) has no expiry: entries past `until` are filtered when the CSV is generated at scan time. vulnix and sbomnix both scanning the system with MiniSOC → warning (duplicates). sbomnix gets no nixpkgs metadata (licences) for store-path targets.
- **containerScan** (`security.containerScan`, docs/container-scan.md). Trivy only. An image id is immutable: `ExecStartPre=+` (root) lists the containers (`ps -q` + `inspect`; docker format `{{.Image}}|{{.Config.Image}}|{{.Name}}`, podman `{{.ImageName}}`: a missing field is a template error) and exports only ids without an SBOM (`docker save sha256:<id>`: docker rejects a bare 64-hex id; `podman save --format docker-archive`; rootless via `runuser` + `XDG_RUNTIME_DIR=/run/user/<uid>`), chowned to the dynamic user; the unprivileged ExecStart runs `trivy image --input` → CycloneDX + secrets (no database needed), deletes the tar, then `trivy sbom` per image in use; SBOMs of unused ids are deleted. Every trivy call has `--disable-telemetry --skip-version-check` (Trivy phones home by default). Whitelist, minimum severity and ignore-unfixed are applied in jq (not `.trivyignore`) so that they are tested and support `until`. Nix-built oci-containers images are excluded (no package db): `imageStream` (its closure holds the contents) is added to `security.sbomnix.targets` / `security.vulnix.paths` (guarded by `options.security ? …`), `imageFile` tarballs reference nothing → warning. The VM test stubs only `trivy sbom` (offline database).

## Build & Development Commands

```bash
# Build a package
nix build .#fapolicyd
nix build .#rustinel
nix build .#yara-forge-rules
nix build .#sigma-rules

# MiniSOC engine unit tests (also run in the Nix build)
cd packages/minisoc && nix shell nixpkgs#cargo nixpkgs#rustc nixpkgs#gcc -c cargo test

# Run VM integration tests
nix flake check

# Format Nix files
nix fmt

# Build the fortress example VM (from example/ directory)
nix build example#nixosConfigurations.from-local.config.system.build.vm
```

## Formatting & Linting

- **Formatter**: `nixfmt-tree` (nixfmt-rfc-style)
- Format before committing: `nix fmt`

## Coding Conventions

- Nix files use `nixfmt-rfc-style` formatting (2-space indent, no trailing whitespace)
- Module options use `lib.mkOption` with explicit types and descriptions
- Default values use `lib.mkDefault` / `lib.mkOptionDefault` where appropriate
- Config sections use `lib.mkIf cfg.enable` pattern
- Package calls use `pkgs.callPackage` pattern
- TOML config generation for rustinel is done manually (no TOML library in nixpkgs lib)
- Patches are stored in `packages/<pkg>/patches/` and described with a header comment
- The `rustinel` module strips `console.log` from YARA rules using a Perl one-liner — YARA Forge rules sometimes include JavaScript `console.log` debugging statements that conflict with native YARA
- When `yaraRulesPackage` is set, a symlink to the YARA Forge rules file is placed in `/etc/rustinel/rules/yara/` instead of the demo rule; likewise for `sigmaRulesPackage` with a `.keep` placeholder

## Architecture Decisions

- fapolicyd module inlines rule generation: rule files are `attrsOf lines` sorted by natural sort order, compiled into a single `compiled.rules` via `pkgs.runCommandLocal`
- fapolicyd uses `deny_syslog` instead of `deny_audit` — on NixOS, auditd is not configured by default, so `deny_audit` events are invisible; `deny_syslog` sends denials to the journal where they appear as `rule=N dec=deny_syslog perm=execute ... path=/path/to/binary`
- fapolicyd has a known LMDB bug: `open_dbi:Permission denied` spam in logs — the daemon still functions correctly (rules are evaluated, access decisions are made), but the trust database is uninitialized. This is cosmetic and does not affect policy enforcement.
- Macro substitution (`%python3_path%`, `%ld_so_path%`) happens in `environment.etc` using `lib.replaceStrings`
- fapolicyd assertions prevent dangerous configs (e.g., enforcing mode without any trusted paths)
- rustinel's `yaraRulesPackage` and `sigmaRulesPackage` are nullable so the module works with or without external rule packages
- When a rule package is provided, the TOML config paths point to the nix store (`/nix/store/.../share/yara-forge` or `/nix/store/.../share/sigma`), and symlinks are placed in `/etc/rustinel/rules/` for discoverability
- rustinel default Sigma rule uses `Image|endswith: [/whoami, /coreutils]` + `CommandLine|contains: whoami` to handle NixOS multi-call binaries where `whoami` is a symlink to `coreutils`
- The example uses `disko` for declarative disk partitioning (btrfs + ESP) and `impermanence` for btrfs root rollback on boot
- The overlay exposes all four packages so `nixpkgs.overlays = [ self.overlays.default ]` makes them available as `pkgs.fapolicyd`, `pkgs.rustinel`, etc.

## Testing

- Tests are NixOS VM tests in `checks/` (fapolicyd ×3 profiles, elastic-agent standalone, jit-hater, minisoc, apparmor-d, selinux-refpolicy, selinux-enforcing, vulnix, sbomnix, container-scan; eval checks crowdsec-eval, vulnscan-eval) plus `minisoc-vector` (VRL unit tests) and the MiniSOC `cargo test` suite run in the package build
- fapolicyd tests verify: daemon is active, `fapolicyd-cli --list` works, config files exist in `/etc`, user/group exist
- The jit-hater test asserts the service stays `active` after 15s (a config schema mismatch makes it crash-loop with `Restart=on-failure`), the binary accepts the generated config (no `unknown field` in the journal), the tmpfs dump dir is root 0700, and the `rules` CLI works
- No automated tests for rustinel yet
- Run all tests: `nix flake check`

## Warnings

- **Never** ptrace or strace the fapolicyd daemon — it will deadlock the system
- Always start with `permissive = true` and verify policy before switching to enforcing mode
- fapolicyd's LMDB trust database produces `open_dbi:Permission denied` log spam — this is a known cosmetic issue and does not affect functionality
- rustinel YARA scanning does not trigger on process-start events with relative paths (`./binary`) — only absolute paths are scanned. Use absolute paths in detection testing.
- After a rustinel crash-loop (e.g. from invalid `match_debug` config), the eBPF tracepoints may become orphaned and YARA stops receiving events — a full VM reboot is required to restore eBPF functionality. A `sudo systemctl stop rustinel && sudo systemctl start rustinel` can also restore functionality if a full reboot is not possible.
- `match_debug` valid values since v1.8.0 are `"off"`, `"summary"`, and `"full"` (up to v1.0.2 only `"off"` existed — other values crashed with `enum MatchDebugLevel does not have variant constructor`)
- **YARA detection bug: rustinel v1.0.2 eBPF does not capture process-start events for executables in `/home/` (and possibly other user-writable paths outside standard system directories). YARA detection works for `/tmp/`, `/var/`, and `/nix/store/` but NOT for `/home/`. Sigma detection works correctly for all paths. This is an upstream bug — the YARA worker never receives the executable path for binaries under `/home/`. Workaround: for testing YARA detection, place test binaries in `/tmp/` instead of `/home/`.
