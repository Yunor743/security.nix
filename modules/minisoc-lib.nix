# Pure helpers shared by the MiniSOC module and its checks.
{ lib }:

rec {
  severities = [
    "unknown"
    "info"
    "low"
    "medium"
    "high"
    "critical"
  ];

  # VRL program for one source: keep the original line in `.raw`, parse it
  # into `.parsed`, record parse errors instead of dropping the event.
  # `$` is doubled because Vector interpolates environment variables in its
  # configuration files.
  vrl =
    name: src:
    let
      parse =
        {
          json = ''
            parsed, err = parse_json(.raw)
          '';
          regex = ''
            parsed, err = parse_regex(.raw, r'${src.pattern}')
          '';
          grok = ''
            parsed, err = parse_grok(.raw, ${builtins.toJSON src.pattern})
          '';
          syslog = ''
            parsed, err = parse_syslog(.raw)
          '';
        }
        .${src.parser} or null;
      body = ''
        .minisoc = {"source": ${builtins.toJSON name}, "parser": ${builtins.toJSON src.parser}, "file": .file}
        .raw = string!(.message)
      ''
      + (
        if parse == null then
          ''
            .parsed = {"message": .raw}
          ''
        else
          parse
          + ''
            if err != null {
              .minisoc.parse_error = err
            } else {
              .parsed = parsed
            }
          ''
      )
      + lib.optionalString ((src.transform or null) != null) src.transform
      # Key of the collector rate limit: the message once numbers (pids,
      # serials, timestamps) are stripped, as in the engine's fingerprint.
      + ''
        rate_msg = .parsed.message
        if rate_msg == null {
          rate_msg = .raw
        }
        .minisoc.rate_key = md5(${builtins.toJSON name} + "|" + replace(encode_json(rate_msg), r'[0-9]+', "#"))
      ''
      + (
        if (src.type or "file") == "journald" then
          # Only what the engine reads: journald adds dozens of fields.
          ''
            if exists(.timestamp) && is_object(.parsed) && !exists(.parsed.timestamp) {
              .parsed.timestamp = .timestamp
            }
            . = {"minisoc": .minisoc, "raw": .raw, "parsed": .parsed}
          ''
        else
          ''
            del(.message)
            del(.source_type)
            del(.host)
            del(.file)
          ''
      );
    in
    lib.replaceStrings [ "$" ] [ "$$" ] body;

  # VRL turning access denials of the Linux security modules (read from the
  # journal, parser "raw") into MiniSOC events; other lines are dropped.
  # `wouldBe`: also keep the decisions of complain/permissive modes, which
  # are logged but not enforced.
  macTransforms = {
    # Kernel audit records, e.g.
    #   apparmor="DENIED" operation="open" class="file" profile="top"
    #   name="/etc/shadow" pid=42 comm="top" requested_mask="r" ...
    # D-Bus mediation wraps them in msg='...'.
    apparmor =
      { wouldBe }:
      ''
        if !contains(.raw, "apparmor=") { abort }
        kv = parse_key_value(.raw) ?? {}
        if is_string(kv.msg) { kv = merge(kv, parse_key_value(string!(kv.msg)) ?? {}) }
        decision = string(kv.apparmor) ?? ""
        if decision != "DENIED" && !(${lib.boolToString wouldBe} && decision == "ALLOWED") { abort }
        denied = decision == "DENIED"
        what = string(kv.name) ?? string(kv.capname) ?? string(kv.member) ?? string(kv.peer) ?? ""
        verb = "would deny"
        .parsed = {"event_type": "apparmor_would_deny", "severity": "low"}
        if denied {
          verb = "denied"
          .parsed = {"event_type": "apparmor_denied", "severity": "medium"}
        }
        profile = string(kv.profile) ?? string(kv.label) ?? "?"
        .parsed.message = join!(["AppArmor", verb, string(kv.operation) ?? "access", what, "—", string(kv.comm) ?? "?", "(profile " + profile + ")"], " ")
        .parsed.profile = profile
        .parsed.operation = kv.operation
        .parsed.name = what
        .parsed.comm = kv.comm
        .parsed.pid = kv.pid
        .parsed.denied_mask = kv.denied_mask
      '';

    # avc:  denied  { read } for  pid=42 comm="cat" name="shadow" dev="vda"
    # ino=12 scontext=user_u:user_r:user_t:s0 tcontext=system_u:object_r:shadow_t:s0
    # tclass=file permissive=0
    selinux =
      { wouldBe }:
      ''
        m = parse_regex(.raw, r'avc:\s+denied\s+\{\s*(?P<perms>[^}]*?)\s*\}') ?? {}
        if !exists(m.perms) { abort }
        kv = parse_key_value(.raw) ?? {}
        permissive = (string(kv.permissive) ?? "0") == "1"
        if permissive && !${lib.boolToString wouldBe} { abort }
        stype = string(split(string(kv.scontext) ?? "", ":")[2]) ?? "?"
        ttype = string(split(string(kv.tcontext) ?? "", ":")[2]) ?? "?"
        what = string(kv.name) ?? string(kv.path) ?? string(kv.capability) ?? string(kv.dest) ?? ""
        verb = "denied"
        .parsed = {"event_type": "selinux_denied", "severity": "medium"}
        if permissive {
          verb = "would deny"
          .parsed = {"event_type": "selinux_would_deny", "severity": "low"}
        }
        .parsed.message = join!(["SELinux", verb, string!(m.perms), "on", string(kv.tclass) ?? "?", what, "—", string(kv.comm) ?? "?", "(" + stype + " → " + ttype + ")"], " ")
        .parsed.perms = m.perms
        .parsed.tclass = kv.tclass
        .parsed.name = what
        .parsed.comm = kv.comm
        .parsed.pid = kv.pid
        .parsed.scontext = kv.scontext
        .parsed.tcontext = kv.tcontext
      '';

    # syslog_format of the fapolicyd module:
    # rule=9 dec=deny_syslog perm=execute auid=1000 pid=42 exe=/bin/bash : path=/tmp/x ftype=... trust=0
    # In permissive mode the same line is logged and access is granted.
    fapolicyd =
      { wouldBe, permissive }:
      ''
        kv = parse_key_value(.raw) ?? {}
        dec = string(kv.dec) ?? ""
        if !starts_with(dec, "deny") { abort }
        if ${lib.boolToString permissive} && !${lib.boolToString wouldBe} { abort }
        perm = string(kv.perm) ?? "access"
        verb = "denied"
        .parsed = {"event_type": "fapolicyd_denied", "severity": "high"}
        if ${lib.boolToString permissive} {
          verb = "would deny"
          .parsed = {"event_type": "fapolicyd_would_deny", "severity": "low"}
        }
        .parsed.message = join!(["fapolicyd", verb, perm, string(kv.path) ?? "?", "—", string(kv.exe) ?? "?", "(rule " + (string(kv.rule) ?? "?") + ")"], " ")
        .parsed.rule = kv.rule
        .parsed.perm = kv.perm
        .parsed.path = kv.path
        .parsed.exe = kv.exe
        .parsed.pid = kv.pid
        .parsed.auid = kv.auid
        .parsed.ftype = kv.ftype
      '';
  };

  # Device decisions of USBGuard (security.usbguard's usbguard-events lines):
  # decision=reject by=rule rule_id=1 mode=learn id=46f4:0001 name="..." serial="..." port="2-4" interfaces="08:06:50 "
  # Kept: blocked / rejected devices, and in learn mode the devices only the
  # permissive default let in (they would be blocked once enforced).
  usbguardTransform = ''
    kv = parse_key_value(.raw) ?? {}
    decision = string(kv.decision) ?? ""
    by = string(kv.by) ?? ""
    name = string(kv.name) ?? "?"
    id = string(kv.id) ?? "?"
    port = string(kv.port) ?? "?"
    verb = ""
    if decision == "allow" && by == "default" {
      .parsed = {"event_type": "usbguard_would_block", "severity": "low"}
      verb = "allowed (learn mode; would be blocked)"
    } else if decision == "block" || decision == "reject" {
      .parsed = {"event_type": "usbguard_" + decision, "severity": "medium"}
      verb = "rejected"
      if decision == "block" { verb = "blocked" }
    } else {
      abort
    }
    .parsed.message = join!(["USBGuard", verb, "USB device", name, "(" + id + ")", "on port", port], " ")
    .parsed.decision = decision
    .parsed.by = by
    .parsed.device_id = id
    .parsed.name = name
    .parsed.serial = kv.serial
    .parsed.port = port
    .parsed.interfaces = kv.interfaces
  '';

  # CrowdSec decisions (crowdsec.service, module db), e.g.
  # msg="(host/crowdsec) crowdsecurity/ssh-bf by ip 203.0.113.7 (FR/1234) : (simulated alert)240m ban on Ip 203.0.113.7"
  crowdsecTransform = ''
    kv = parse_key_value(.raw) ?? {}
    msg = string(kv.msg) ?? ""
    m = parse_regex(msg, r'^\((?P<machine>[^)]*)\) (?P<scenario>\S+) by ip (?P<ip>\S+) \((?P<geo>[^)]*)\) : (?P<sim>\(simulated alert\))?(?P<duration>\S+) (?P<action>\w+) on (?P<scope>\w+) (?P<value>.+)$') ?? {}
    if !exists(m.scenario) { abort }
    sim = string(m.sim) ?? ""
    simulated = sim != ""
    .parsed = {"event_type": "crowdsec_decision", "severity": "high"}
    verb = string!(m.duration) + " " + string!(m.action)
    if simulated {
      .parsed = {"event_type": "crowdsec_simulated", "severity": "medium"}
      verb = "would get a " + verb + " (simulation)"
    } else {
      verb = "gets a " + verb
    }
    .parsed.message = join!(["CrowdSec:", string!(m.ip), "(" + string!(m.geo) + ")", "triggered", string!(m.scenario), "and", verb], " ")
    .parsed.scenario = m.scenario
    .parsed.ip = m.ip
    .parsed.geo = m.geo
    .parsed.action = m.action
    .parsed.duration = m.duration
    .parsed.simulated = simulated
  '';

  # Findings of the vulnerability scanners (security.vulnix, security.sbomnix,
  # security.containerScan), line format in vulnscan-lib.nix:
  # vulnerable scanner="trivy" target="nginx:1.27@sha256:…" pname="openssl" version="3.0.13" severity="critical" count="3" max_cvss="9.8" top="CVE-…" cves="CVE-…" fixed="3.0.15"
  # The severity comes from the scanner; `unknown` (unscored CVE, NVD backlog)
  # becomes `medium`. A secret found in an image is `high`; a failed scan is
  # `low`: the scanner went silent.
  vulnTransform = ''
    kv = parse_key_value(.raw) ?? {}
    scanner = string(kv.scanner) ?? "scanner"
    target = string(kv.target) ?? "?"
    where = ""
    if target != "system" && target != "nix-store" { where = " in " + target }
    if starts_with(.raw, "scan_failed ") {
      .parsed = {"event_type": "vuln_scan_failed", "severity": "low"}
      .parsed.message = scanner + " scan" + where + " failed (rc " + (string(kv.rc) ?? "?") + "): vulnerability findings are no longer updated"
    } else if starts_with(.raw, "secret ") {
      .parsed = {"event_type": "vuln_secret", "severity": "high"}
      title = string(kv.title) ?? string(kv.rule) ?? "?"
      .parsed.message = scanner + ": secret (" + title + ")" + where + " at " + (string(kv.path) ?? "?")
      .parsed.rule = kv.rule
      .parsed.path = kv.path
    } else if starts_with(.raw, "vulnerable ") {
      pname = string(kv.pname) ?? "?"
      version = string(kv.version) ?? "?"
      count = to_int(kv.count) ?? 0
      score = to_float(kv.max_cvss) ?? 0.0
      sev = downcase(string(kv.severity) ?? "unknown")
      if !includes(["critical", "high", "medium", "low"], sev) { sev = "medium" }
      .parsed = {"event_type": "vuln_vulnerable"}
      .parsed.severity = sev
      details = sev
      if score > 0.0 { details = details + ", max CVSS " + to_string(score) }
      fixed = string(kv.fixed) ?? ""
      if fixed != "" { details = details + ", fix " + fixed }
      instances = to_int(kv.instances) ?? 1
      if instances > 1 { details = details + ", " + to_string(instances) + " copies" }
      more = ""
      if count > 3 { more = " (+" + to_string(count - 3) + ")" }
      .parsed.message = scanner + ": " + pname + " " + version + where + " is affected by " + to_string(count) + " CVE (" + details + "): " + (string(kv.top) ?? "") + more
      .parsed.pname = pname
      .parsed.version = version
      .parsed.count = count
      .parsed.max_cvss = score
      .parsed.cves = split(string(kv.cves) ?? "", ",")
      if fixed != "" { .parsed.fixed = fixed }
      if is_string(kv.found_by) { .parsed.found_by = split(string!(kv.found_by), ",") }
      if is_string(kv.containers) { .parsed.containers = split(string!(kv.containers), ",") }
      if instances > 1 { .parsed.instances = instances }
      if is_string(kv.partial) { .parsed.partial = split(string!(kv.partial), ",") }
      # For the AI (a CVE of a homonymous product), but not in the alert id:
      # a reworded NVD description must not open a new alert.
      if is_string(kv.desc) { .parsed.cve_descriptions = split(string!(kv.desc), " | ") }
      .raw = replace(.raw, r' desc="[^"]*"', "")
    } else {
      abort
    }
    .parsed.scanner = scanner
    .parsed.target = target
  '';

  mkVectorConfig =
    {
      sources,
      spoolDir,
      dataDir,
      journalctl ? "journalctl",
      # { threshold; window; }: at most `threshold` lines of a pattern per
      # `window` seconds reach the spool; null: no limit.
      rateLimit ? null,
    }:
    let
      enabled = lib.filterAttrs (_: s: s.enable) sources;
      parsed = map (n: "parse_${n}") (lib.attrNames enabled);
    in
    {
      data_dir = dataDir;
      api.enabled = false;
      sources = lib.mapAttrs' (
        n: s:
        lib.nameValuePair "src_${n}" (
          if (s.type or "file") == "journald" then
            {
              type = "journald";
              include_matches = s.journald.matches;
              since_now = s.readFrom == "end";
              journalctl_path = journalctl;
            }
          else
            {
              type = "file";
              include = s.paths;
              read_from = s.readFrom;
              ignore_older_secs = s.ignoreOlderThan;
              max_line_bytes = 1048576;
              glob_minimum_cooldown_ms = 1000;
            }
        )
      ) enabled;
      transforms =
        lib.mapAttrs' (
          n: s:
          lib.nameValuePair "parse_${n}" {
            type = "remap";
            inputs = [ "src_${n}" ];
            source = vrl n s;
          }
        ) enabled
        // lib.optionalAttrs (rateLimit != null) {
          # A repeating line (a denial in a loop) would otherwise grow the
          # spool without bound; distinct patterns are limited separately.
          rate_limit = {
            type = "throttle";
            inputs = parsed;
            key_field = "{{ minisoc.rate_key }}";
            inherit (rateLimit) threshold;
            window_secs = rateLimit.window;
          };
        };
      sinks.spool = {
        type = "file";
        inputs = if rateLimit != null then [ "rate_limit" ] else parsed;
        # Daily files; the engine tracks offsets per file (inode), and
        # systemd-tmpfiles ages old ones out.
        path = "${spoolDir}/events-%Y-%m-%d.ndjson";
        encoding.codec = "json";
      };
    };
}
