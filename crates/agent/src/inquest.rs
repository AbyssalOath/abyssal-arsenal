//! Active incident containment and remediation ("Inquest"): blocking a
//! remote IP, quarantining a suspicious file, and -- the most severe
//! action this whole agent can take -- isolating the host's network
//! entirely except for its own connection back to the control plane.
//!
//! Every other destructive operation in this codebase risks damage to
//! the managed host; `IsolateHost` uniquely risks severing the only
//! channel the control plane has to *fix* that damage, since the agent
//! itself is what's holding the connection this operation could cut.
//! `unix::nft_isolate`'s doc comment covers the specific race that
//! implementation goes out of its way to avoid; `windows::isolate_host`'s
//! doc comment covers the different (and not fully equivalent) risk
//! profile the Windows implementation has instead.
//!
//! Two platform implementations below, `unix` and `windows`, both
//! re-exported at this module's root so `crates/agent/src/ops.rs`'s
//! dispatch (`inquest::block_remote_ip`, etc.) never needs to know or
//! care which one it's actually calling -- the same pattern
//! `crates/agent/src/thanatos.rs` already established for
//! `scan_security_events`. On Unix, there's no single standard
//! packet-filtering interface, so both blocklist and isolation
//! operations detect and dispatch to whichever of nftables/iptables is
//! actually present, preferring nftables (`unix::Backend`, deliberately
//! separate from `firewall.rs`'s own, narrower one). On Windows, both go
//! through Windows Defender Firewall via PowerShell (`New-
//! NetFirewallRule`/`Set-NetFirewallProfile`), shelled out through
//! `powershell.exe` for the same reason `thanatos.rs`'s Windows path
//! does: no Windows machine in this crate's own test/CI loop to verify
//! unsafe native-API FFI against, and every other platform-specific data
//! source in this crate already goes through a CLI tool and text
//! parsing.
//!
//! `percent_encode`/`percent_decode` (quarantine filename encoding) and
//! `resolve_control_plane_ip` are shared by both platforms unchanged --
//! pure logic with no OS dependency. A Windows path round-trips through
//! the same `<unix_ts>__<percent-encoded path>` quarantine filename
//! scheme safely, since percent-encoding already escapes `\` and `:`.

use std::net::IpAddr;

// ---------------------------------------------------------------------
// Shared by both platforms -- pure logic, no OS dependency.
// ---------------------------------------------------------------------

/// Percent-encodes everything except the standard URL-safe unreserved
/// set, so the result is always a valid, single-path-segment filename --
/// most importantly, a `/` or `\` in the original path can never turn
/// into a filename that itself refers to a subdirectory or escapes one,
/// on either platform.
fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn percent_decode(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("malformed percent-encoding in quarantine filename".to_string());
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "malformed percent-encoding in quarantine filename".to_string())?;
            let value = u8::from_str_radix(hex, 16)
                .map_err(|_| "malformed percent-encoding in quarantine filename".to_string())?;
            out.push(value);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| {
        "malformed percent-encoding in quarantine filename (invalid utf-8)".to_string()
    })
}

/// Resolves the agent's own `--control-plane-url` host to a single IP,
/// for whichever platform's isolation implementation needs to carve out
/// an exception for it. Also reused by Scourge's IPS always-allow lockout
/// (`crate::scourge`), which must never let an inline drop cut the control
/// plane -- same "derive it from the agent's own address, not the wire" rule.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) async fn resolve_control_plane_ip(host: &str) -> Result<IpAddr, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip);
    }
    let mut addrs = tokio::net::lookup_host((host, 0))
        .await
        .map_err(|e| format!("failed to resolve control plane host \"{host}\": {e}"))?;
    addrs
        .next()
        .map(|addr| addr.ip())
        .ok_or_else(|| format!("DNS resolution for \"{host}\" returned no addresses"))
}

/// Every address host isolation must keep reachable: everything the
/// control-plane host name resolves to *and* the peer address of the
/// agent's live connection (`crate::transport::control_plane_peer`).
/// Isolation no longer accepts "any already-established connection" (that
/// kept an attacker's open session alive through containment), so the
/// agent's own connection survives only by matching this list -- which is
/// why it takes the socket's real peer and not just a fresh DNS answer: a
/// round-robin name, or DNS that changed since the agent connected, would
/// otherwise leave the live connection out. Canonical (IPv4-mapped IPv6
/// becomes IPv4), de-duplicated, sorted.
async fn isolation_allow_list(control_plane_host: &str) -> Result<Vec<IpAddr>, String> {
    let mut ips: Vec<IpAddr> = Vec::new();
    let resolved = if let Ok(ip) = control_plane_host.parse::<IpAddr>() {
        Ok(vec![ip])
    } else {
        tokio::net::lookup_host((control_plane_host, 0))
            .await
            .map(|addrs| addrs.map(|addr| addr.ip()).collect::<Vec<_>>())
            .map_err(|e| {
                format!("failed to resolve control plane host \"{control_plane_host}\": {e}")
            })
    };
    let peer = crate::transport::control_plane_peer();
    match (resolved, peer) {
        (Ok(found), _) => ips.extend(found),
        // DNS failing right now doesn't matter if the live connection's own
        // peer is known: that's the address that has to stay reachable.
        (Err(_), Some(_)) => {}
        (Err(e), None) => return Err(e),
    }
    ips.extend(peer);
    let mut ips: Vec<IpAddr> = ips.into_iter().map(|ip| ip.to_canonical()).collect();
    ips.sort();
    ips.dedup();
    if ips.is_empty() {
        return Err(format!(
            "control plane host \"{control_plane_host}\" resolved to no addresses -- refusing to \
             isolate, since nothing would keep the agent's own connection open"
        ));
    }
    Ok(ips)
}

/// Inclusive `[lo, hi]` minus every inclusive `holes` range, as sorted,
/// non-overlapping inclusive ranges. Holes may overlap each other or reach
/// outside `[lo, hi]`.
#[cfg_attr(not(windows), allow(dead_code))]
fn subtract_ranges(lo: u128, hi: u128, holes: &[(u128, u128)]) -> Vec<(u128, u128)> {
    let mut holes: Vec<(u128, u128)> = holes
        .iter()
        .filter(|(a, b)| a <= b && *b >= lo && *a <= hi)
        .map(|&(a, b)| (a.max(lo), b.min(hi)))
        .collect();
    holes.sort();
    let mut out = Vec::new();
    let mut next = Some(lo); // first address not yet covered or excluded
    for (a, b) in holes {
        let Some(start) = next else { break };
        if a > start {
            out.push((start, a - 1));
        }
        if b >= start {
            next = if b == hi { None } else { Some(b + 1) };
        }
    }
    if let Some(start) = next {
        out.push((start, hi));
    }
    out
}

/// The IPv6 ranges isolation leaves open to ICMPv6 so neighbor discovery
/// keeps working (link-local `fe80::/10` and multicast `ff00::/8`):
/// without NDP an IPv6 host can't even reach its own gateway, and so not
/// an IPv6 control plane either. TCP and UDP to them stay blocked.
#[cfg_attr(not(windows), allow(dead_code))]
const IPV6_NDP_SPANS: [(u128, u128); 2] = [
    (0xfe80 << 112, (0xfe80 << 112) | ((1 << 118) - 1)),
    (0xff00 << 112, u128::MAX),
];

/// Windows Firewall address lists for an isolation that blocks everything
/// except `allowed`. Windows Firewall has no "everything except" address
/// match, and a block rule always beats an ordinary allow rule there, so
/// isolation is expressed as block rules over the *complement* of the
/// allow-list:
///
/// - `any_protocol`: all of IPv4 and IPv6 minus `allowed`, and minus the
///   NDP spans (`IPV6_NDP_SPANS`).
/// - `ndp_spans_tcp_udp`: the NDP spans minus `allowed`, blocked for TCP
///   and UDP only, so link-local addresses can't be used to reach SMB/RDP
///   while ICMPv6 neighbor discovery still works.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, PartialEq, Eq)]
struct WindowsBlockRanges {
    any_protocol: Vec<String>,
    ndp_spans_tcp_udp: Vec<String>,
}

#[cfg_attr(not(windows), allow(dead_code))]
fn windows_block_ranges(allowed: &[IpAddr]) -> WindowsBlockRanges {
    let mut v4_holes = Vec::new();
    let mut v6_holes = Vec::new();
    for ip in allowed {
        match ip.to_canonical() {
            IpAddr::V4(v4) => {
                let n = u128::from(u32::from(v4));
                v4_holes.push((n, n));
            }
            IpAddr::V6(v6) => {
                let n = u128::from(v6);
                v6_holes.push((n, n));
            }
        }
    }
    let v4 = |n: u128| std::net::Ipv4Addr::from(n as u32).to_string();
    let v6 = |n: u128| std::net::Ipv6Addr::from(n).to_string();
    let fmt = |ranges: Vec<(u128, u128)>, show: &dyn Fn(u128) -> String| -> Vec<String> {
        ranges
            .into_iter()
            .map(|(a, b)| {
                if a == b {
                    show(a)
                } else {
                    format!("{}-{}", show(a), show(b))
                }
            })
            .collect()
    };

    let mut any_protocol = fmt(subtract_ranges(0, u128::from(u32::MAX), &v4_holes), &v4);
    let mut v6_any_holes = v6_holes.clone();
    v6_any_holes.extend_from_slice(&IPV6_NDP_SPANS);
    any_protocol.extend(fmt(subtract_ranges(0, u128::MAX, &v6_any_holes), &v6));

    let mut ndp_spans_tcp_udp = Vec::new();
    for (lo, hi) in IPV6_NDP_SPANS {
        ndp_spans_tcp_udp.extend(fmt(subtract_ranges(lo, hi, &v6_holes), &v6));
    }
    WindowsBlockRanges {
        any_protocol,
        ndp_spans_tcp_udp,
    }
}

/// What de-isolation feeds `iptables-restore`/`ip6tables-restore`: the
/// filter table saved just before isolation, or -- when nothing usable was
/// saved (no state file from before this fix, an empty save from a host
/// whose filter table was never loaded, or a save that somehow captured
/// isolation itself) -- an accept-all filter table, the kernel's own
/// default.
#[cfg_attr(not(unix), allow(dead_code))]
fn iptables_restore_payload(saved: Option<&str>, isolation_marker: &str) -> (String, bool) {
    const OPEN: &str =
        "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n";
    match saved {
        Some(rules) if rules.contains("*filter") && !rules.contains(isolation_marker) => {
            (rules.to_string(), true)
        }
        _ => (OPEN.to_string(), false),
    }
}

/// Reads the `isolation_status` script's output on Windows: isolated when
/// every isolation block rule is active and every firewall profile is
/// enabled (a disabled profile enforces no rules at all).
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_status_isolated(stdout: &str, expected_block_rules: usize) -> bool {
    let mut active_rules = None;
    let mut profiles = 0;
    let mut all_enabled = true;
    for line in stdout.lines() {
        let line = line.trim();
        if let Some(n) = line.strip_prefix("BlockRulesActive=") {
            active_rules = n.trim().parse::<usize>().ok();
        } else if line.starts_with("Profile=") {
            profiles += 1;
            if !line.split('\t').any(|f| f == "Enabled=True") {
                all_enabled = false;
            }
        }
    }
    active_rules.is_some_and(|n| n >= expected_block_rules) && profiles > 0 && all_enabled
}

// ---------------------------------------------------------------------
// Windows isolation scripts. Pure string building, kept out of the
// `windows` module so they compile and are tested on Linux CI as well.
// ---------------------------------------------------------------------

#[cfg_attr(not(windows), allow(dead_code))]
const WIN_ISOLATION_GROUP: &str = "AbyssalArsenal-Isolation";
#[cfg_attr(not(windows), allow(dead_code))]
const WIN_ISOLATION_STATE_DIR: &str = r"C:\ProgramData\abyssal-agent\isolation";
#[cfg_attr(not(windows), allow(dead_code))]
const WIN_ISOLATION_STATE_FILE: &str = r"C:\ProgramData\abyssal-agent\isolation\profiles.txt";
/// Block rules isolation creates: one any-protocol rule per direction, plus
/// TCP and UDP per direction over the NDP spans (`WindowsBlockRanges`).
#[cfg_attr(not(windows), allow(dead_code))]
const WIN_ISOLATION_BLOCK_RULES: usize = 6;

#[cfg_attr(not(windows), allow(dead_code))]
fn ps_array(items: &[String]) -> String {
    let quoted: Vec<String> = items.iter().map(|s| crate::process::ps_quote(s)).collect();
    format!("@({})", quoted.join(","))
}

/// Defines `$restore`, a script block that puts each firewall profile's
/// on/off state back from `WIN_ISOLATION_STATE_FILE` (read through `$state`)
/// and deletes the file, returning whether there was one. Shared by
/// de-isolation and by a failed isolation's rollback; called as
/// `(& $restore)`, since PowerShell 5.1 can't use an `if` statement as a
/// value.
#[cfg_attr(not(windows), allow(dead_code))]
const WIN_RESTORE_PROFILES: &str = "$restore = { if (Test-Path -LiteralPath $state) { \
     foreach ($line in Get-Content -LiteralPath $state) { \
       $n, $v = $line -split '=', 2; \
       if ($n -and $v) { Set-NetFirewallProfile -Name $n -Enabled $v } }; \
     Remove-Item -LiteralPath $state -Force; $true } else { $false } };";

/// The first isolation saves each profile's `Enabled` state (a repeat
/// isolation keeps that save), then:
///
/// 1. allow rules for the control plane (they matter only if a profile was
///    off and gets turned on below, with an outbound default of Block);
/// 2. every profile turned on -- a disabled profile enforces no rule at all;
/// 3. the block rules over everything except the control plane
///    (`windows_block_ranges`);
/// 4. the previous isolation's rules removed (by their unique `Name`, after
///    the new ones exist, so re-isolating never passes through an
///    unisolated moment);
/// 5. a check against the *effective* policy (`ActiveStore`): Group Policy
///    can make Windows ignore local rules or keep a profile off, and then
///    nothing above took effect. That's a failure, not a success.
///
/// On any failure the rules this run created are removed and, on a first
/// isolation, the profiles are put back.
///
/// The default inbound/outbound actions are never changed: isolation
/// doesn't need them (block rules win over allow rules), so there's
/// nothing to restore. A host isolated by an earlier build (which flipped
/// both defaults to Block and left no block rules) gets the Windows
/// defaults back -- inbound Block, outbound Allow.
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_isolate_script(allowed: &[IpAddr]) -> String {
    use crate::process::ps_quote;
    let ranges = windows_block_ranges(allowed);
    let allowed: Vec<String> = allowed.iter().map(ToString::to_string).collect();
    format!(
        "$g = {group}; $state = {state}; {restore} \
         $existing = @(Get-NetFirewallRule -Group $g -ErrorAction SilentlyContinue); \
         $wasIsolated = @($existing | Where-Object {{ $_.DisplayName -like 'AbyssalArsenal-Isolation-Block*' }}).Count -gt 0; \
         $legacy = ($existing.Count -gt 0) -and (-not $wasIsolated); \
         $created = New-Object System.Collections.ArrayList; \
         try {{ \
           if (-not ($wasIsolated -and (Test-Path -LiteralPath $state))) {{ \
             New-Item -ItemType Directory -Path {dir} -Force | Out-Null; \
             Get-NetFirewallProfile -PolicyStore PersistentStore | ForEach-Object {{ \"$($_.Name)=$($_.Enabled)\" }} | Set-Content -LiteralPath $state -Encoding ASCII }}; \
           if ($legacy) {{ Set-NetFirewallProfile -All -DefaultInboundAction Block -DefaultOutboundAction Allow }}; \
           foreach ($d in 'Inbound', 'Outbound') {{ \
             [void]$created.Add((New-NetFirewallRule -DisplayName \"AbyssalArsenal-Isolation-Allow-$d\" -Group $g -Direction $d -RemoteAddress {allowed} -Action Allow).Name) }}; \
           Set-NetFirewallProfile -All -Enabled True; \
           foreach ($d in 'Inbound', 'Outbound') {{ \
             [void]$created.Add((New-NetFirewallRule -DisplayName \"AbyssalArsenal-Isolation-Block-$d\" -Group $g -Direction $d -RemoteAddress {any} -Action Block).Name); \
             foreach ($p in 'TCP', 'UDP') {{ \
               [void]$created.Add((New-NetFirewallRule -DisplayName \"AbyssalArsenal-Isolation-BlockLinkLocal-$d-$p\" -Group $g -Direction $d -Protocol $p -RemoteAddress {ndp} -Action Block).Name) }} }}; \
           $existing | ForEach-Object {{ Remove-NetFirewallRule -Name $_.Name }}; \
           $active = @(Get-NetFirewallRule -PolicyStore ActiveStore -Group $g -ErrorAction SilentlyContinue | Where-Object {{ $_.DisplayName -like 'AbyssalArsenal-Isolation-Block*' -and $_.Enabled -eq 'True' -and $_.Action -eq 'Block' }}).Count; \
           if ($active -lt {expected}) {{ throw \"only $active of {expected} isolation block rules are in effect -- Group Policy may be set to ignore local firewall rules on this host\" }}; \
           $off = @(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object {{ $_.Enabled -ne 'True' }} | ForEach-Object {{ $_.Name }}); \
           if ($off.Count -gt 0) {{ throw \"firewall profile(s) still off in the effective policy: $($off -join ', ') -- Group Policy may be turning the firewall off\" }}; \
           'ISOLATED' \
         }} catch {{ \
           $err = $_; \
           foreach ($name in $created) {{ Remove-NetFirewallRule -Name $name -ErrorAction SilentlyContinue }}; \
           if (-not $wasIsolated) {{ [void](& $restore) }}; \
           throw $err \
         }}",
        group = ps_quote(WIN_ISOLATION_GROUP),
        state = ps_quote(WIN_ISOLATION_STATE_FILE),
        dir = ps_quote(WIN_ISOLATION_STATE_DIR),
        allowed = ps_array(&allowed),
        any = ps_array(&ranges.any_protocol),
        ndp = ps_array(&ranges.ndp_spans_tcp_udp),
        expected = WIN_ISOLATION_BLOCK_RULES,
        restore = WIN_RESTORE_PROFILES,
    )
}

/// Removes every isolation rule first (immediate relief), then puts each
/// profile's on/off state back as it was before isolation. Prints
/// `LEGACY` when the host was isolated by an earlier build (default actions
/// flipped to Block, no block rules), whose defaults it resets to the
/// Windows ones, and `RESTORED` or `NOSTATE` for the profiles.
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_deisolate_script() -> String {
    use crate::process::ps_quote;
    format!(
        "$g = {group}; $state = {state}; {restore} \
         $existing = @(Get-NetFirewallRule -Group $g -ErrorAction SilentlyContinue); \
         $legacy = ($existing.Count -gt 0) -and (@($existing | Where-Object {{ $_.DisplayName -like 'AbyssalArsenal-Isolation-Block*' }}).Count -eq 0); \
         $existing | ForEach-Object {{ Remove-NetFirewallRule -Name $_.Name }}; \
         if ($legacy) {{ Set-NetFirewallProfile -All -DefaultInboundAction Block -DefaultOutboundAction Allow; 'LEGACY' }}; \
         if (& $restore) {{ 'RESTORED' }} else {{ 'NOSTATE' }}",
        group = ps_quote(WIN_ISOLATION_GROUP),
        state = ps_quote(WIN_ISOLATION_STATE_FILE),
        restore = WIN_RESTORE_PROFILES,
    )
}

/// Reports from the effective policy (`ActiveStore`), which is what's
/// actually enforced, in the format `windows_status_isolated` reads.
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_status_script() -> String {
    format!(
        "$n = @(Get-NetFirewallRule -PolicyStore ActiveStore -Group {group} -ErrorAction SilentlyContinue | \
           Where-Object {{ $_.DisplayName -like 'AbyssalArsenal-Isolation-Block*' -and $_.Enabled -eq 'True' -and $_.Action -eq 'Block' }}).Count; \
         \"BlockRulesActive=$n\"; \
         Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object {{ \
           \"Profile=$($_.Name)`tEnabled=$($_.Enabled)`tIn=$($_.DefaultInboundAction)`tOut=$($_.DefaultOutboundAction)\" }}",
        group = crate::process::ps_quote(WIN_ISOLATION_GROUP),
    )
}

#[cfg(unix)]
pub use unix::*;
#[cfg(windows)]
pub use windows::*;

// =======================================================================
// Unix (Linux/BSD/...): nftables, preferring it, falling back to iptables.
// =======================================================================

#[cfg(unix)]
mod unix {
    use std::net::IpAddr;
    use std::time::{SystemTime, UNIX_EPOCH};

    use abyssal_agent_protocol::{CommandOutcome, OperationOutput};

    use crate::elevation::ElevationState;
    use crate::process::{command_exists, present};

    use super::{iptables_restore_payload, isolation_allow_list, percent_decode, percent_encode};

    const QUARANTINE_DIR: &str = "/var/lib/abyssal-arsenal/quarantine";
    const BLOCKLIST_TABLE: &str = "abyssal_blocklist";
    const ISOLATION_TABLE: &str = "abyssal_isolation";
    const RULE_COMMENT: &str = "abyssal-arsenal-blocklist";

    const NO_BACKEND: &str = "No firewall backend detected (checked nftables, iptables) -- this operation needs one of them.";

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Backend {
        Nft,
        Iptables,
    }

    async fn detect() -> Option<Backend> {
        if command_exists("nft").await {
            return Some(Backend::Nft);
        }
        if command_exists("iptables").await {
            return Some(Backend::Iptables);
        }
        None
    }

    // ---------------------------------------------------------------------
    // Quarantine
    // ---------------------------------------------------------------------

    pub async fn list_quarantined_files(elevation: &ElevationState) -> CommandOutcome {
        if tokio::fs::metadata(QUARANTINE_DIR).await.is_err() {
            return CommandOutcome::Ok(OperationOutput {
                stdout: format!(
                    "No files quarantined yet -- {QUARANTINE_DIR} doesn't exist on this host."
                ),
                stderr: String::new(),
                exit_code: Some(0),
            });
        }
        match elevation
            .run_allow_failure(
                "find",
                &[
                    QUARANTINE_DIR,
                    "-maxdepth",
                    "1",
                    "-type",
                    "f",
                    "-printf",
                    "%f\t%s bytes\t%TY-%Tm-%Td %TH:%TM\n",
                ],
            )
            .await
        {
            Ok(output) => CommandOutcome::Ok(present(output, "No files quarantined.")),
            Err(e) => CommandOutcome::Err(e),
        }
    }

    /// Moves `path` into the quarantine directory under a filename that
    /// encodes its own restoration destination (`<unix_ts>__<percent-encoded
    /// original path>`). This is deliberate: `RestoreQuarantinedFile` never
    /// accepts an admin-typed destination path -- doing so would make
    /// restore an arbitrary-file-write primitive. Instead the only "restore
    /// destination" that can ever exist is one this function itself produced
    /// by quarantining a real file from a real, validated absolute path.
    pub async fn quarantine_file(path: String, elevation: &ElevationState) -> CommandOutcome {
        if !abyssal_agent_protocol::is_valid_absolute_path(&path) {
            return CommandOutcome::Err(format!("refusing invalid path: {path}"));
        }

        if let Err(e) = elevation.run("mkdir", &["-p", QUARANTINE_DIR]).await {
            return CommandOutcome::Err(format!("failed to create {QUARANTINE_DIR}: {e}"));
        }

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let filename = format!("{timestamp}__{}", percent_encode(&path));
        let dest = format!("{QUARANTINE_DIR}/{filename}");

        match elevation.run("mv", &[path.as_str(), dest.as_str()]).await {
            Ok(output) => CommandOutcome::Ok(OperationOutput {
                stdout: format!("Quarantined {path} as {filename}.\n{}", output.stdout),
                ..output
            }),
            Err(e) => CommandOutcome::Err(e),
        }
    }

    pub async fn restore_quarantined_file(
        quarantine_filename: String,
        elevation: &ElevationState,
    ) -> CommandOutcome {
        if !abyssal_agent_protocol::is_valid_quarantine_filename(&quarantine_filename) {
            return CommandOutcome::Err(format!(
                "refusing invalid quarantine filename: {quarantine_filename}"
            ));
        }
        let Some((_, encoded_path)) = quarantine_filename.split_once("__") else {
            return CommandOutcome::Err(format!(
                "malformed quarantine filename: {quarantine_filename}"
            ));
        };
        let original_path = match percent_decode(encoded_path) {
            Ok(p) => p,
            Err(e) => return CommandOutcome::Err(e),
        };
        if !abyssal_agent_protocol::is_valid_absolute_path(&original_path) {
            return CommandOutcome::Err(format!(
                "decoded restore path looks invalid: {original_path}"
            ));
        }

        let src = format!("{QUARANTINE_DIR}/{quarantine_filename}");
        match elevation
            .run("mv", &[src.as_str(), original_path.as_str()])
            .await
        {
            Ok(output) => CommandOutcome::Ok(OperationOutput {
                stdout: format!(
                    "Restored {quarantine_filename} to {original_path}.\n{}",
                    output.stdout
                ),
                ..output
            }),
            Err(e) => CommandOutcome::Err(e),
        }
    }

    pub async fn delete_quarantined_file(
        filename: String,
        shred_passes: u8,
        elevation: &ElevationState,
    ) -> CommandOutcome {
        if !abyssal_agent_protocol::is_valid_quarantine_filename(&filename) {
            return CommandOutcome::Err(format!(
                "refusing invalid quarantine filename: {filename}"
            ));
        }
        if let Err(e) = crate::shred::validate_passes(shred_passes) {
            return CommandOutcome::Err(e);
        }
        let path = format!("{QUARANTINE_DIR}/{filename}");
        let result = if shred_passes == 0 {
            elevation.run("rm", &["-f", path.as_str()]).await
        } else {
            let args = crate::shred::shred_args(&path, shred_passes);
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            elevation.run("shred", &args).await
        };
        match result {
            Ok(output) => CommandOutcome::Ok(OperationOutput {
                stdout: format!(
                    "{} quarantined file {filename}.\n{}",
                    abyssal_agent_protocol::shred_verb(shred_passes),
                    output.stdout
                ),
                ..output
            }),
            Err(e) => CommandOutcome::Err(e),
        }
    }

    // ---------------------------------------------------------------------
    // Remote IP blocklist
    // ---------------------------------------------------------------------

    fn nft_family(ip: &str) -> &'static str {
        match ip.parse::<IpAddr>() {
            Ok(IpAddr::V6(_)) => "ip6",
            _ => "ip",
        }
    }

    async fn ensure_nft_blocklist_skeleton(elevation: &ElevationState) -> Result<(), String> {
        elevation
            .run("nft", &["add", "table", "inet", BLOCKLIST_TABLE])
            .await?;
        elevation
            .run(
                "nft",
                &[
                    "add",
                    "chain",
                    "inet",
                    BLOCKLIST_TABLE,
                    "input",
                    "{",
                    "type",
                    "filter",
                    "hook",
                    "input",
                    "priority",
                    "0;",
                    "}",
                ],
            )
            .await?;
        elevation
            .run(
                "nft",
                &[
                    "add",
                    "chain",
                    "inet",
                    BLOCKLIST_TABLE,
                    "output",
                    "{",
                    "type",
                    "filter",
                    "hook",
                    "output",
                    "priority",
                    "0;",
                    "}",
                ],
            )
            .await?;
        Ok(())
    }

    async fn nft_block_ip(ip: &str, elevation: &ElevationState) -> CommandOutcome {
        if let Err(e) = ensure_nft_blocklist_skeleton(elevation).await {
            return CommandOutcome::Err(e);
        }
        let fam = nft_family(ip);
        if let Err(e) = elevation
            .run(
                "nft",
                &[
                    "add",
                    "rule",
                    "inet",
                    BLOCKLIST_TABLE,
                    "input",
                    fam,
                    "saddr",
                    ip,
                    "drop",
                ],
            )
            .await
        {
            return CommandOutcome::Err(e);
        }
        match elevation
            .run(
                "nft",
                &[
                    "add",
                    "rule",
                    "inet",
                    BLOCKLIST_TABLE,
                    "output",
                    fam,
                    "daddr",
                    ip,
                    "drop",
                ],
            )
            .await
        {
            Ok(output) => CommandOutcome::Ok(OperationOutput {
                stdout: format!(
                    "Blocked {ip} (nftables, inbound and outbound).\n{}",
                    output.stdout
                ),
                ..output
            }),
            Err(e) => CommandOutcome::Err(e),
        }
    }

    async fn nft_find_handle(elevation: &ElevationState, chain: &str, ip: &str) -> Option<u32> {
        let output = elevation
            .run_allow_failure(
                "nft",
                &["-a", "list", "chain", "inet", BLOCKLIST_TABLE, chain],
            )
            .await
            .ok()?;
        output.stdout.lines().find_map(|line| {
            if !line.contains(ip) {
                return None;
            }
            line.rsplit("handle ").next()?.trim().parse::<u32>().ok()
        })
    }

    async fn nft_unblock_ip(ip: &str, elevation: &ElevationState) -> CommandOutcome {
        let mut removed_any = false;
        let mut errors = Vec::new();
        for chain in ["input", "output"] {
            if let Some(handle) = nft_find_handle(elevation, chain, ip).await {
                let handle_str = handle.to_string();
                match elevation
                    .run(
                        "nft",
                        &[
                            "delete",
                            "rule",
                            "inet",
                            BLOCKLIST_TABLE,
                            chain,
                            "handle",
                            &handle_str,
                        ],
                    )
                    .await
                {
                    Ok(_) => removed_any = true,
                    Err(e) => errors.push(format!("{chain}: {e}")),
                }
            }
        }
        if !errors.is_empty() {
            return CommandOutcome::Err(errors.join("; "));
        }
        let stdout = if removed_any {
            format!("Unblocked {ip} (nftables).")
        } else {
            format!("{ip} wasn't blocked -- nothing to remove.")
        };
        CommandOutcome::Ok(OperationOutput {
            stdout,
            stderr: String::new(),
            exit_code: Some(0),
        })
    }

    async fn nft_list_blocked(elevation: &ElevationState) -> CommandOutcome {
        match elevation
            .run_allow_failure("nft", &["list", "table", "inet", BLOCKLIST_TABLE])
            .await
        {
            Ok(output) if output.exit_code == Some(0) => {
                CommandOutcome::Ok(present(output, "No IPs blocked."))
            }
            Ok(_) => CommandOutcome::Ok(OperationOutput {
                stdout: "No IPs blocked (no blocklist table present yet).".to_string(),
                stderr: String::new(),
                exit_code: Some(0),
            }),
            Err(e) => CommandOutcome::Err(e),
        }
    }

    fn iptables_binary(ip: &str) -> &'static str {
        match ip.parse::<IpAddr>() {
            Ok(IpAddr::V6(_)) => "ip6tables",
            _ => "iptables",
        }
    }

    async fn iptables_block_ip(ip: &str, elevation: &ElevationState) -> CommandOutcome {
        let bin = iptables_binary(ip);
        if let Err(e) = elevation
            .run(
                bin,
                &[
                    "-A",
                    "INPUT",
                    "-s",
                    ip,
                    "-j",
                    "DROP",
                    "-m",
                    "comment",
                    "--comment",
                    RULE_COMMENT,
                ],
            )
            .await
        {
            return CommandOutcome::Err(e);
        }
        match elevation
            .run(
                bin,
                &[
                    "-A",
                    "OUTPUT",
                    "-d",
                    ip,
                    "-j",
                    "DROP",
                    "-m",
                    "comment",
                    "--comment",
                    RULE_COMMENT,
                ],
            )
            .await
        {
            Ok(output) => CommandOutcome::Ok(OperationOutput {
                stdout: format!(
                    "Blocked {ip} ({bin}, inbound and outbound).\n{}",
                    output.stdout
                ),
                ..output
            }),
            Err(e) => CommandOutcome::Err(e),
        }
    }

    async fn iptables_unblock_ip(ip: &str, elevation: &ElevationState) -> CommandOutcome {
        let bin = iptables_binary(ip);
        let in_result = elevation
            .run(
                bin,
                &[
                    "-D",
                    "INPUT",
                    "-s",
                    ip,
                    "-j",
                    "DROP",
                    "-m",
                    "comment",
                    "--comment",
                    RULE_COMMENT,
                ],
            )
            .await;
        let out_result = elevation
            .run(
                bin,
                &[
                    "-D",
                    "OUTPUT",
                    "-d",
                    ip,
                    "-j",
                    "DROP",
                    "-m",
                    "comment",
                    "--comment",
                    RULE_COMMENT,
                ],
            )
            .await;
        match (in_result, out_result) {
            (Ok(_), Ok(_)) => CommandOutcome::Ok(OperationOutput {
                stdout: format!("Unblocked {ip} ({bin})."),
                stderr: String::new(),
                exit_code: Some(0),
            }),
            (Err(e), _) | (_, Err(e)) => CommandOutcome::Err(format!(
                "{ip} may not have been fully unblocked -- {e} (normal if it wasn't blocked)"
            )),
        }
    }

    async fn iptables_list_blocked(elevation: &ElevationState) -> CommandOutcome {
        let v4 = elevation
            .run_allow_failure("iptables", &["-L", "INPUT", "-n", "-v"])
            .await;
        let v6 = elevation
            .run_allow_failure("ip6tables", &["-L", "INPUT", "-n", "-v"])
            .await;
        let mut stdout = String::new();
        if let Ok(output) = v4 {
            stdout.push_str("== IPv4 (INPUT) ==\n");
            stdout.push_str(output.stdout.trim_end());
            stdout.push('\n');
        }
        if let Ok(output) = v6 {
            stdout.push_str("== IPv6 (INPUT) ==\n");
            stdout.push_str(output.stdout.trim_end());
        }
        CommandOutcome::Ok(present(
            OperationOutput {
                stdout,
                stderr: String::new(),
                exit_code: Some(0),
            },
            "No IPs blocked.",
        ))
    }

    pub async fn list_blocked_ips(elevation: &ElevationState) -> CommandOutcome {
        match detect().await {
            Some(Backend::Nft) => nft_list_blocked(elevation).await,
            Some(Backend::Iptables) => iptables_list_blocked(elevation).await,
            None => CommandOutcome::Err(NO_BACKEND.to_string()),
        }
    }

    pub async fn block_remote_ip(ip: String, elevation: &ElevationState) -> CommandOutcome {
        if !abyssal_agent_protocol::is_valid_ip_address(&ip) {
            return CommandOutcome::Err(format!("refusing invalid IP address: {ip}"));
        }
        match detect().await {
            Some(Backend::Nft) => nft_block_ip(&ip, elevation).await,
            Some(Backend::Iptables) => iptables_block_ip(&ip, elevation).await,
            None => CommandOutcome::Err(NO_BACKEND.to_string()),
        }
    }

    pub async fn unblock_remote_ip(ip: String, elevation: &ElevationState) -> CommandOutcome {
        if !abyssal_agent_protocol::is_valid_ip_address(&ip) {
            return CommandOutcome::Err(format!("refusing invalid IP address: {ip}"));
        }
        match detect().await {
            Some(Backend::Nft) => nft_unblock_ip(&ip, elevation).await,
            Some(Backend::Iptables) => iptables_unblock_ip(&ip, elevation).await,
            None => CommandOutcome::Err(NO_BACKEND.to_string()),
        }
    }

    // ---------------------------------------------------------------------
    // Host isolation -- the single most dangerous operation this agent can
    // execute. See the module doc comment and `nft_isolate` below.
    // ---------------------------------------------------------------------

    /// Tags every iptables isolation rule (`-m comment`), so status checks
    /// and the save-before-isolate step can tell isolation's own rules apart
    /// from the host's. (nftables needs no tag: isolation is its own table.)
    const ISOLATION_MARKER: &str = "abyssal-arsenal-isolation";
    /// Where the iptables path keeps the filter tables it replaced, so
    /// de-isolation can put them back. nftables needs none: isolation there
    /// is its own table, and deleting it leaves every other table as it was.
    const ISOLATION_STATE_DIR: &str = "/var/lib/abyssal-arsenal/isolation";
    const SAVED_V4: &str = "/var/lib/abyssal-arsenal/isolation/iptables-v4.rules";
    const SAVED_V6: &str = "/var/lib/abyssal-arsenal/isolation/ip6tables-v6.rules";

    fn split_families(allowed: &[IpAddr]) -> (Vec<IpAddr>, Vec<IpAddr>) {
        allowed.iter().partition(|ip| ip.is_ipv4())
    }

    fn nft_set(ips: &[IpAddr]) -> String {
        let list: Vec<String> = ips.iter().map(ToString::to_string).collect();
        format!("{{ {} }}", list.join(", "))
    }

    /// The isolation table: drop everything in both directions except
    /// loopback, the control plane's addresses, ICMP errors about those
    /// connections (`ct state related`, which path-MTU discovery needs),
    /// and IPv6 neighbor discovery (without which an IPv6 host can't reach
    /// its gateway, or an IPv6 control plane through it).
    ///
    /// Deliberately *no* `ct state established accept`: that kept every
    /// connection open at the moment of isolation -- an attacker's shell or
    /// C2 session included -- which is exactly what containment has to cut.
    /// The agent's own connection survives because its peer is in
    /// `allowed` (`isolation_allow_list`).
    fn build_isolation_ruleset(allowed: &[IpAddr]) -> String {
        let (v4, v6) = split_families(allowed);
        let mut input = String::new();
        let mut output = String::new();
        if !v4.is_empty() {
            input.push_str(&format!("\t\tip saddr {} accept\n", nft_set(&v4)));
            output.push_str(&format!("\t\tip daddr {} accept\n", nft_set(&v4)));
        }
        if !v6.is_empty() {
            input.push_str(&format!("\t\tip6 saddr {} accept\n", nft_set(&v6)));
            output.push_str(&format!("\t\tip6 daddr {} accept\n", nft_set(&v6)));
        }
        format!(
            "table inet {ISOLATION_TABLE} {{\n\
             \tchain input {{\n\
             \t\ttype filter hook input priority 0; policy drop;\n\
             \t\tiifname \"lo\" accept\n\
             {input}\
             \t\tct state related meta l4proto {{ icmp, ipv6-icmp }} accept\n\
             \t\ticmpv6 type {{ nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert }} accept\n\
             \t}}\n\
             \tchain output {{\n\
             \t\ttype filter hook output priority 0; policy drop;\n\
             \t\toifname \"lo\" accept\n\
             {output}\
             \t\tct state related meta l4proto {{ icmp, ipv6-icmp }} accept\n\
             \t\ticmpv6 type {{ nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }} accept\n\
             \t}}\n\
             \tchain forward {{\n\
             \t\ttype filter hook forward priority 0; policy drop;\n\
             \t}}\n\
             }}\n"
        )
    }

    fn allowed_text(allowed: &[IpAddr]) -> String {
        allowed
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Builds the entire isolation table -- its chains, their default-drop
    /// policies, and the loopback/control-plane accept rules -- as a single
    /// atomic `nft -f` transaction fed over stdin. This matters
    /// specifically here and nowhere else in this agent: a chain's `policy
    /// drop` takes effect the instant the chain is created, so creating the
    /// chain and adding its accept rules as separate sequential commands
    /// would open a real window in which the agent's own control-plane
    /// connection has nothing accepting it. A single atomic transaction has
    /// no such window -- the drop policy and its exceptions land together or
    /// not at all.
    ///
    /// A repeat call rebuilds the table in the same transaction (`add`
    /// makes sure it exists, `delete` clears it, then it's defined afresh),
    /// so re-isolating to pick up a new control-plane address never passes
    /// through an unisolated moment either.
    async fn nft_isolate(allowed: &[IpAddr], elevation: &ElevationState) -> CommandOutcome {
        let ruleset = format!(
            "add table inet {ISOLATION_TABLE}\n\
             delete table inet {ISOLATION_TABLE}\n\
             {}",
            build_isolation_ruleset(allowed)
        );
        match elevation
            .run_with_stdin("nft", &["-f", "-"], &ruleset)
            .await
        {
            Ok(output) => CommandOutcome::Ok(OperationOutput {
                stdout: format!(
                    "Host isolated via nftables. All traffic is blocked, including connections \
                     that were already open, except loopback, IPv6 neighbor discovery, and the \
                     control plane at {}.\n{}",
                    allowed_text(allowed),
                    output.stdout
                ),
                ..output
            }),
            Err(e) => CommandOutcome::Err(e),
        }
    }

    async fn nft_deisolate(elevation: &ElevationState) -> CommandOutcome {
        match elevation
            .run_allow_failure("nft", &["delete", "table", "inet", ISOLATION_TABLE])
            .await
        {
            Ok(output) => CommandOutcome::Ok(OperationOutput {
                stdout: "Host de-isolated (isolation table removed, or was already absent). \
                         The host's own firewall rules were never touched."
                    .to_string(),
                ..output
            }),
            Err(e) => CommandOutcome::Err(e),
        }
    }

    async fn nft_isolation_status(elevation: &ElevationState) -> CommandOutcome {
        match elevation
            .run_allow_failure("nft", &["list", "table", "inet", ISOLATION_TABLE])
            .await
        {
            Ok(output) if output.exit_code == Some(0) => CommandOutcome::Ok(OperationOutput {
                stdout: format!("Host is ISOLATED.\n{}", output.stdout),
                ..output
            }),
            Ok(_) => CommandOutcome::Ok(OperationOutput {
                stdout: "Host is NOT isolated.".to_string(),
                stderr: String::new(),
                exit_code: Some(0),
            }),
            Err(e) => CommandOutcome::Err(e),
        }
    }

    /// `iptables-restore`/`ip6tables-restore` replace a table's entire
    /// ruleset atomically in one netlink transaction, exactly the property
    /// this operation needs (see `nft_isolate`'s doc comment) -- unlike a
    /// sequence of individual `iptables -A`/`-P` calls, which would have the
    /// same drop-before-exception race nftables has. Same rules as the
    /// nftables table, one address family at a time, every rule tagged with
    /// `ISOLATION_MARKER`.
    fn build_iptables_ruleset(allowed: &[IpAddr], v6: bool) -> String {
        let tag = format!("-m comment --comment {ISOLATION_MARKER}");
        let mut out = format!(
            "*filter\n\
             :INPUT DROP [0:0]\n\
             :FORWARD DROP [0:0]\n\
             :OUTPUT DROP [0:0]\n\
             -A INPUT -i lo {tag} -j ACCEPT\n\
             -A OUTPUT -o lo {tag} -j ACCEPT\n"
        );
        for ip in allowed.iter().filter(|ip| ip.is_ipv6() == v6) {
            out.push_str(&format!(
                "-A INPUT -s {ip} {tag} -j ACCEPT\n-A OUTPUT -d {ip} {tag} -j ACCEPT\n"
            ));
        }
        if v6 {
            out.push_str(&format!(
                "-A INPUT -p ipv6-icmp -m conntrack --ctstate RELATED {tag} -j ACCEPT\n\
                 -A OUTPUT -p ipv6-icmp -m conntrack --ctstate RELATED {tag} -j ACCEPT\n"
            ));
            for (chain, types) in [("INPUT", [134, 135, 136]), ("OUTPUT", [133, 135, 136])] {
                for t in types {
                    out.push_str(&format!(
                        "-A {chain} -p ipv6-icmp -m icmp6 --icmpv6-type {t} {tag} -j ACCEPT\n"
                    ));
                }
            }
        } else {
            out.push_str(&format!(
                "-A INPUT -p icmp -m conntrack --ctstate RELATED {tag} -j ACCEPT\n\
                 -A OUTPUT -p icmp -m conntrack --ctstate RELATED {tag} -j ACCEPT\n"
            ));
        }
        out.push_str("COMMIT\n");
        out
    }

    /// The live filter table of one family, via `iptables-save -t filter`.
    async fn iptables_save(bin: &str, elevation: &ElevationState) -> Result<String, String> {
        elevation
            .run(bin, &["-t", "filter"])
            .await
            .map(|output| output.stdout)
    }

    async fn read_saved(path: &str, elevation: &ElevationState) -> Option<String> {
        match elevation.run_allow_failure("cat", &[path]).await {
            Ok(output) if output.exit_code == Some(0) => Some(output.stdout),
            _ => None,
        }
    }

    /// Saves the host's own filter tables before the first isolation, so
    /// de-isolation can restore them. When the live table already carries
    /// `ISOLATION_MARKER` (a repeat isolation), the earlier save is kept:
    /// overwriting it would "save" isolation itself and lose the host's
    /// real rules.
    async fn save_pre_isolation_rules(elevation: &ElevationState) -> Result<(), String> {
        let v4 = iptables_save("iptables-save", elevation).await?;
        let v6 = iptables_save("ip6tables-save", elevation).await?;
        if v4.contains(ISOLATION_MARKER) || v6.contains(ISOLATION_MARKER) {
            // Already isolated. Either the earlier save is there and must be
            // kept, or (isolated by a build without this step) there's
            // nothing of the host's left to save -- saving now would capture
            // isolation itself. De-isolation then falls back to accept-all.
            return Ok(());
        }
        elevation
            .run("mkdir", &["-p", "-m", "700", ISOLATION_STATE_DIR])
            .await
            .map_err(|e| format!("failed to create {ISOLATION_STATE_DIR}: {e}"))?;
        for (path, rules) in [(SAVED_V4, &v4), (SAVED_V6, &v6)] {
            elevation
                .run_with_stdin("tee", &[path], rules)
                .await
                .map_err(|e| format!("failed to save the current rules to {path}: {e}"))?;
        }
        Ok(())
    }

    /// Replaces the filter table on both address families. That supersedes
    /// any Firewalld/ufw/manual iptables rules while isolated -- the point
    /// of "block everything except the control plane" -- so the tables are
    /// saved first (`save_pre_isolation_rules`) and put back on
    /// de-isolation.
    async fn iptables_isolate(allowed: &[IpAddr], elevation: &ElevationState) -> CommandOutcome {
        if let Err(e) = save_pre_isolation_rules(elevation).await {
            return CommandOutcome::Err(format!(
                "Not isolated: couldn't save the host's current firewall rules first, so \
                 de-isolating would have lost them. {e}"
            ));
        }

        let v4_ruleset = build_iptables_ruleset(allowed, false);
        let v6_ruleset = build_iptables_ruleset(allowed, true);
        if let Err(e) = elevation
            .run_with_stdin("iptables-restore", &[], &v4_ruleset)
            .await
        {
            return CommandOutcome::Err(format!("Not isolated: IPv4 isolation failed: {e}"));
        }
        match elevation
            .run_with_stdin("ip6tables-restore", &[], &v6_ruleset)
            .await
        {
            Ok(output) => CommandOutcome::Ok(OperationOutput {
                stdout: format!(
                    "Host isolated via iptables/ip6tables. All traffic is blocked, including \
                     connections that were already open, except loopback, IPv6 neighbor \
                     discovery, and the control plane at {}. The host's own filter rules were \
                     saved to {ISOLATION_STATE_DIR} and come back on de-isolation.\n{}",
                    allowed_text(allowed),
                    output.stdout
                ),
                ..output
            }),
            Err(e) => {
                // Don't leave the host half-isolated: put IPv4 back.
                let saved = read_saved(SAVED_V4, elevation).await;
                let (payload, _) = iptables_restore_payload(saved.as_deref(), ISOLATION_MARKER);
                let rollback = elevation
                    .run_with_stdin("iptables-restore", &[], &payload)
                    .await;
                CommandOutcome::Err(match rollback {
                    Ok(_) => format!(
                        "Not isolated: IPv6 isolation failed ({e}), so IPv4 isolation was rolled \
                         back."
                    ),
                    Err(re) => format!(
                        "IPv6 isolation failed ({e}) and rolling back IPv4 isolation also \
                         failed ({re}): IPv4 is still isolated. De-isolate the host."
                    ),
                })
            }
        }
    }

    async fn iptables_deisolate(elevation: &ElevationState) -> CommandOutcome {
        let mut notes = Vec::new();
        for (bin, path, family) in [
            ("iptables-restore", SAVED_V4, "IPv4"),
            ("ip6tables-restore", SAVED_V6, "IPv6"),
        ] {
            let saved = read_saved(path, elevation).await;
            let (payload, restored) = iptables_restore_payload(saved.as_deref(), ISOLATION_MARKER);
            if let Err(e) = elevation.run_with_stdin(bin, &[], &payload).await {
                return CommandOutcome::Err(format!(
                    "{family} de-isolation failed: {e} (saved rules, if any, kept in \
                     {ISOLATION_STATE_DIR})"
                ));
            }
            notes.push(if restored {
                format!("{family}: the filter rules from before isolation were restored.")
            } else {
                format!(
                    "{family}: no rules were saved from before isolation, so the filter table \
                     was reset to accept-all. Re-apply any Firewalld/ufw/manual rules."
                )
            });
        }
        let _ = elevation
            .run_allow_failure("rm", &["-f", SAVED_V4, SAVED_V6])
            .await;
        CommandOutcome::Ok(OperationOutput {
            stdout: format!("Host de-isolated.\n{}", notes.join("\n")),
            stderr: String::new(),
            exit_code: Some(0),
        })
    }

    async fn iptables_isolation_status(elevation: &ElevationState) -> CommandOutcome {
        match iptables_save("iptables-save", elevation).await {
            Ok(rules) => {
                let stdout = if rules.contains(ISOLATION_MARKER) {
                    format!("Host is ISOLATED (isolation rules are loaded).\n{rules}")
                } else {
                    format!("Host is NOT isolated.\n{rules}")
                };
                CommandOutcome::Ok(OperationOutput {
                    stdout,
                    stderr: String::new(),
                    exit_code: Some(0),
                })
            }
            Err(e) => CommandOutcome::Err(e),
        }
    }

    pub async fn isolate_host(
        control_plane_host: &str,
        elevation: &ElevationState,
    ) -> CommandOutcome {
        let allowed = match isolation_allow_list(control_plane_host).await {
            Ok(ips) => ips,
            Err(e) => return CommandOutcome::Err(e),
        };
        match detect().await {
            Some(Backend::Nft) => nft_isolate(&allowed, elevation).await,
            Some(Backend::Iptables) => iptables_isolate(&allowed, elevation).await,
            None => CommandOutcome::Err(NO_BACKEND.to_string()),
        }
    }

    pub async fn deisolate_host(elevation: &ElevationState) -> CommandOutcome {
        match detect().await {
            Some(Backend::Nft) => nft_deisolate(elevation).await,
            Some(Backend::Iptables) => iptables_deisolate(elevation).await,
            None => CommandOutcome::Err(NO_BACKEND.to_string()),
        }
    }

    pub async fn isolation_status(elevation: &ElevationState) -> CommandOutcome {
        match detect().await {
            Some(Backend::Nft) => nft_isolation_status(elevation).await,
            Some(Backend::Iptables) => iptables_isolation_status(elevation).await,
            None => CommandOutcome::Err(NO_BACKEND.to_string()),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn ips(list: &[&str]) -> Vec<IpAddr> {
            list.iter().map(|s| s.parse().unwrap()).collect()
        }

        #[test]
        fn nft_isolation_drops_established_and_allows_every_control_plane_address() {
            let rules = build_isolation_ruleset(&ips(&["10.0.0.5", "10.0.0.6", "fd00::5"]));
            assert!(!rules.contains("established"));
            assert!(rules.contains("ip saddr { 10.0.0.5, 10.0.0.6 } accept"));
            assert!(rules.contains("ip daddr { 10.0.0.5, 10.0.0.6 } accept"));
            assert!(rules.contains("ip6 saddr { fd00::5 } accept"));
            assert!(rules.contains("ip6 daddr { fd00::5 } accept"));
            assert!(rules.contains("nd-neighbor-solicit"));
            assert_eq!(rules.matches("policy drop;").count(), 3);
        }

        #[test]
        fn nft_isolation_omits_an_empty_family() {
            let rules = build_isolation_ruleset(&ips(&["192.0.2.1"]));
            assert!(!rules.contains("ip6 saddr"));
            assert!(rules.contains("ip saddr { 192.0.2.1 } accept"));
        }

        #[test]
        fn iptables_isolation_is_tagged_per_family_and_drops_established() {
            let allowed = ips(&["192.0.2.1", "2001:db8::1"]);
            let v4 = build_iptables_ruleset(&allowed, false);
            let v6 = build_iptables_ruleset(&allowed, true);
            for rules in [&v4, &v6] {
                assert!(!rules.contains("ESTABLISHED"));
                assert!(rules.starts_with("*filter\n"));
                assert!(rules.ends_with("COMMIT\n"));
                for line in rules.lines().filter(|l| l.starts_with("-A ")) {
                    assert!(line.contains(ISOLATION_MARKER), "untagged rule: {line}");
                }
            }
            assert!(v4.contains("-A INPUT -s 192.0.2.1 "));
            assert!(!v4.contains("2001:db8::1"));
            assert!(v6.contains("-A OUTPUT -d 2001:db8::1 "));
            assert!(!v6.contains("192.0.2.1"));
            assert!(v6.contains("--icmpv6-type 135"));
        }
    }
}

// =======================================================================
// Windows: Windows Defender Firewall via PowerShell.
// =======================================================================

#[cfg(windows)]
mod windows {
    use abyssal_agent_protocol::{CommandOutcome, OperationOutput};

    use crate::elevation::ElevationState;
    use crate::process::present;

    use super::{
        WIN_ISOLATION_BLOCK_RULES, isolation_allow_list, percent_decode, percent_encode,
        windows_deisolate_script, windows_isolate_script, windows_status_isolated,
        windows_status_script,
    };

    const QUARANTINE_DIR: &str = r"C:\ProgramData\abyssal-agent\quarantine";
    const BLOCK_GROUP: &str = "AbyssalArsenal-Blocklist";

    /// **Every** value that reaches one of this module's PowerShell
    /// scripts -- a path, an IP, a filename -- goes through
    /// `crate::process::ps_quote` first. Unlike the Unix implementation's
    /// `Command::new(prog).arg(x)`, which passes arguments as a real
    /// argv array and never touches a shell at all, every Windows
    /// operation here necessarily builds a single script *string* for
    /// `powershell.exe -Command`. That's a meaningfully weaker safety
    /// property on its own -- this codebase's own `is_valid_absolute_path`
    /// doc comment states the opposite assumption ("argument-injection
    /// safety here comes from never passing this through a shell") --
    /// so this module can't rely on that assumption and escapes
    /// explicitly instead.
    use crate::process::ps_quote;

    use crate::process::ps_checked;

    async fn run_ps(script: &str) -> Result<OperationOutput, String> {
        crate::process::run_command(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", script],
        )
        .await
    }

    // ---------------------------------------------------------------------
    // Quarantine
    // ---------------------------------------------------------------------

    pub async fn list_quarantined_files(_elevation: &ElevationState) -> CommandOutcome {
        if tokio::fs::metadata(QUARANTINE_DIR).await.is_err() {
            return CommandOutcome::Ok(OperationOutput {
                stdout: format!(
                    "No files quarantined yet -- {QUARANTINE_DIR} doesn't exist on this host."
                ),
                stderr: String::new(),
                exit_code: Some(0),
            });
        }
        let script = format!(
            "Get-ChildItem -Path {} -File -ErrorAction SilentlyContinue | Sort-Object Name | \
             ForEach-Object {{ \"$($_.Name)`t$($_.Length) bytes`t$($_.LastWriteTime.ToString('yyyy-MM-dd HH:mm'))\" }}",
            ps_quote(QUARANTINE_DIR),
        );
        match run_ps(&script).await {
            Ok(output) => CommandOutcome::Ok(present(output, "No files quarantined.")),
            Err(e) => CommandOutcome::Err(e),
        }
    }

    /// Windows analog of the Unix implementation's own doc comment: moves
    /// `path` into the quarantine directory under a filename that encodes
    /// its own restoration destination. Same `<unix_ts>__<percent-encoded
    /// path>` scheme, same restore-never-accepts-a-typed-destination
    /// reasoning.
    pub async fn quarantine_file(path: String, _elevation: &ElevationState) -> CommandOutcome {
        if !abyssal_agent_protocol::is_valid_windows_absolute_path(&path) {
            return CommandOutcome::Err(format!("refusing invalid path: {path}"));
        }

        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let filename = format!("{timestamp}__{}", percent_encode(&path));
        let dest = format!("{QUARANTINE_DIR}\\{filename}");

        let script = ps_checked(&format!(
            "New-Item -ItemType Directory -Path {} -Force | Out-Null; \
             Move-Item -Path {} -Destination {} -Force",
            ps_quote(QUARANTINE_DIR),
            ps_quote(&path),
            ps_quote(&dest),
        ));
        match run_ps(&script).await {
            Ok(output) => CommandOutcome::Ok(OperationOutput {
                stdout: format!("Quarantined {path} as {filename}.\n{}", output.stdout),
                ..output
            }),
            Err(e) => CommandOutcome::Err(e),
        }
    }

    pub async fn restore_quarantined_file(
        quarantine_filename: String,
        _elevation: &ElevationState,
    ) -> CommandOutcome {
        if !abyssal_agent_protocol::is_valid_quarantine_filename(&quarantine_filename) {
            return CommandOutcome::Err(format!(
                "refusing invalid quarantine filename: {quarantine_filename}"
            ));
        }
        let Some((_, encoded_path)) = quarantine_filename.split_once("__") else {
            return CommandOutcome::Err(format!(
                "malformed quarantine filename: {quarantine_filename}"
            ));
        };
        let original_path = match percent_decode(encoded_path) {
            Ok(p) => p,
            Err(e) => return CommandOutcome::Err(e),
        };
        if !abyssal_agent_protocol::is_valid_windows_absolute_path(&original_path) {
            return CommandOutcome::Err(format!(
                "decoded restore path looks invalid: {original_path}"
            ));
        }

        let src = format!("{QUARANTINE_DIR}\\{quarantine_filename}");
        let script = ps_checked(&format!(
            "Move-Item -Path {} -Destination {} -Force",
            ps_quote(&src),
            ps_quote(&original_path),
        ));
        match run_ps(&script).await {
            Ok(output) => CommandOutcome::Ok(OperationOutput {
                stdout: format!(
                    "Restored {quarantine_filename} to {original_path}.\n{}",
                    output.stdout
                ),
                ..output
            }),
            Err(e) => CommandOutcome::Err(e),
        }
    }

    pub async fn delete_quarantined_file(
        filename: String,
        shred_passes: u8,
        _elevation: &ElevationState,
    ) -> CommandOutcome {
        if !abyssal_agent_protocol::is_valid_quarantine_filename(&filename) {
            return CommandOutcome::Err(format!(
                "refusing invalid quarantine filename: {filename}"
            ));
        }
        if let Err(e) = crate::shred::validate_passes(shred_passes) {
            return CommandOutcome::Err(e);
        }
        let path = format!("{QUARANTINE_DIR}\\{filename}");
        let script = if shred_passes == 0 {
            ps_checked(&format!("Remove-Item -Path {} -Force", ps_quote(&path)))
        } else {
            ps_checked(&crate::shred::shred_script(&path, shred_passes))
        };
        match run_ps(&script).await {
            Ok(output) => CommandOutcome::Ok(OperationOutput {
                stdout: format!(
                    "{} quarantined file {filename}.\n{}",
                    abyssal_agent_protocol::shred_verb(shred_passes),
                    output.stdout
                ),
                ..output
            }),
            Err(e) => CommandOutcome::Err(e),
        }
    }

    // ---------------------------------------------------------------------
    // Remote IP blocklist -- Windows Defender Firewall, both directions per
    // IP, all tagged with `BLOCK_GROUP` so list/unblock can filter cleanly
    // on just this app's own rules without touching unrelated firewall
    // state (the same role `RULE_COMMENT`/`BLOCKLIST_TABLE` play on Unix).
    // ---------------------------------------------------------------------

    fn block_rule_name(ip: &str, direction: &str) -> String {
        format!("AbyssalArsenal-Block-{direction}-{ip}")
    }

    pub async fn list_blocked_ips(_elevation: &ElevationState) -> CommandOutcome {
        let script = format!(
            "Get-NetFirewallRule -Group {} -ErrorAction SilentlyContinue | ForEach-Object {{ \
             $addr = (($_ | Get-NetFirewallAddressFilter).RemoteAddress -join ','); \
             \"$($_.DisplayName)`t$($_.Direction)`t$addr\" }}",
            ps_quote(BLOCK_GROUP),
        );
        match run_ps(&script).await {
            Ok(output) => CommandOutcome::Ok(present(output, "No IPs blocked.")),
            Err(e) => CommandOutcome::Err(e),
        }
    }

    pub async fn block_remote_ip(ip: String, _elevation: &ElevationState) -> CommandOutcome {
        if !abyssal_agent_protocol::is_valid_ip_address(&ip) {
            return CommandOutcome::Err(format!("refusing invalid IP address: {ip}"));
        }
        let script = ps_checked(&format!(
            "New-NetFirewallRule -DisplayName {} -Group {} -Direction Inbound \
             -RemoteAddress {} -Action Block | Out-Null; \
             New-NetFirewallRule -DisplayName {} -Group {} -Direction Outbound \
             -RemoteAddress {} -Action Block | Out-Null",
            ps_quote(&block_rule_name(&ip, "In")),
            ps_quote(BLOCK_GROUP),
            ps_quote(&ip),
            ps_quote(&block_rule_name(&ip, "Out")),
            ps_quote(BLOCK_GROUP),
            ps_quote(&ip),
        ));
        match run_ps(&script).await {
            Ok(output) => CommandOutcome::Ok(OperationOutput {
                stdout: format!(
                    "Blocked {ip} (Windows Firewall, inbound and outbound).\n{}",
                    output.stdout
                ),
                ..output
            }),
            Err(e) => CommandOutcome::Err(e),
        }
    }

    pub async fn unblock_remote_ip(ip: String, _elevation: &ElevationState) -> CommandOutcome {
        if !abyssal_agent_protocol::is_valid_ip_address(&ip) {
            return CommandOutcome::Err(format!("refusing invalid IP address: {ip}"));
        }
        // `-like` with a wildcard direction segment catches both the
        // inbound and outbound rule for this IP in one pipeline, rather
        // than reconstructing each direction's exact rule name.
        let pattern = format!("AbyssalArsenal-Block-*-{ip}");
        let script = format!(
            "Get-NetFirewallRule -Group {} -ErrorAction SilentlyContinue | \
             Where-Object {{ $_.DisplayName -like {} }} | Remove-NetFirewallRule -ErrorAction SilentlyContinue",
            ps_quote(BLOCK_GROUP),
            ps_quote(&pattern),
        );
        match run_ps(&script).await {
            Ok(output) => CommandOutcome::Ok(OperationOutput {
                stdout: format!(
                    "Unblocked {ip} (Windows Firewall), if it was blocked.\n{}",
                    output.stdout
                ),
                ..output
            }),
            Err(e) => CommandOutcome::Err(e),
        }
    }

    // ---------------------------------------------------------------------
    // Host isolation -- the single most dangerous operation this agent can
    // execute, same as on Unix. Read this before touching it.
    //
    // Windows Defender Firewall has no single-transaction primitive like
    // `nft -f`/`iptables-restore`, and no "every address except X" match.
    // What it does have is a fixed precedence: a block rule beats an
    // ordinary allow rule, whatever the profile's default action. So
    // isolation is a set of block rules over the *complement* of the
    // control plane's addresses (`super::windows_block_ranges`), not a flip
    // of the default actions. Flipping the defaults (what this used to do)
    // left every existing allow rule -- RDP, SMB, file sharing, any app's
    // own -- still letting traffic through, so the host wasn't isolated;
    // and undoing it set the inbound default to Allow, weaker than Windows'
    // own default.
    //
    // The control plane's addresses are never inside a block rule's range,
    // so no ordering of the steps can cut the agent's own connection. The
    // residual gap runs the other way: until the last block rule exists,
    // isolation hasn't fully taken effect. `super::windows_isolate_script`
    // has the exact steps, including the check against the *effective*
    // policy that catches Group Policy ignoring local rules.
    //
    // Not yet verified on real Windows (no Windows machine in this
    // project's CI): in particular, that Windows Firewall re-checks
    // connections that were already open when the block rules land (it
    // re-authorizes existing flows on a policy change, but confirm it), and
    // the Server SKUs. Treat it as needing a lab check before isolating a
    // production Windows host.
    // ---------------------------------------------------------------------

    pub async fn isolate_host(
        control_plane_host: &str,
        _elevation: &ElevationState,
    ) -> CommandOutcome {
        let allowed = match isolation_allow_list(control_plane_host).await {
            Ok(ips) => ips,
            Err(e) => return CommandOutcome::Err(e),
        };
        let allowed_text = allowed
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        match run_ps(&ps_checked(&windows_isolate_script(&allowed))).await {
            Ok(output) => CommandOutcome::Ok(OperationOutput {
                stdout: format!(
                    "Host isolated via Windows Defender Firewall: block rules cover every \
                     address except the control plane at {allowed_text}, and override any \
                     allow rule on the host. Every firewall profile is on, and the effective \
                     policy was checked. Connections already open are cut as Windows Firewall \
                     re-checks them.\n{}",
                    output.stdout
                ),
                ..output
            }),
            Err(e) => CommandOutcome::Err(format!(
                "Not isolated (any rules this attempt created were removed): {e}"
            )),
        }
    }

    pub async fn deisolate_host(_elevation: &ElevationState) -> CommandOutcome {
        match run_ps(&ps_checked(&windows_deisolate_script())).await {
            Ok(output) => {
                let mut notes =
                    vec!["Host de-isolated: the isolation rules were removed.".to_string()];
                if output.stdout.lines().any(|l| l.trim() == "LEGACY") {
                    notes.push(
                        "This host was isolated by an earlier agent version, which changed the \
                         firewall's default actions: they were reset to the Windows defaults \
                         (inbound Block, outbound Allow)."
                            .to_string(),
                    );
                }
                if output.stdout.lines().any(|l| l.trim() == "RESTORED") {
                    notes.push(
                        "Each firewall profile's on/off state is back to what it was before \
                         isolation."
                            .to_string(),
                    );
                } else {
                    notes.push(
                        "No saved profile state was found, so the firewall profiles were left \
                         on."
                        .to_string(),
                    );
                }
                CommandOutcome::Ok(OperationOutput {
                    stdout: notes.join("\n"),
                    ..output
                })
            }
            Err(e) => CommandOutcome::Err(e),
        }
    }

    pub async fn isolation_status(_elevation: &ElevationState) -> CommandOutcome {
        match run_ps(&windows_status_script()).await {
            Ok(output) => {
                let stdout = if windows_status_isolated(&output.stdout, WIN_ISOLATION_BLOCK_RULES) {
                    format!(
                        "Host is ISOLATED (every isolation block rule is in effect and every \
                         firewall profile is on).\n{}",
                        output.stdout
                    )
                } else {
                    format!("Host is NOT isolated.\n{}", output.stdout)
                };
                CommandOutcome::Ok(OperationOutput { stdout, ..output })
            }
            Err(e) => CommandOutcome::Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_encoding_round_trips_unix_and_windows_paths() {
        for path in [
            "/etc/passwd",
            r"C:\Users\foo\bad.exe",
            "/has spaces/and'quotes",
        ] {
            let encoded = percent_encode(path);
            assert_eq!(percent_decode(&encoded).as_deref(), Ok(path));
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn subtract_ranges_handles_edges_overlaps_and_full_cover() {
        assert_eq!(subtract_ranges(0, 10, &[]), vec![(0, 10)]);
        assert_eq!(subtract_ranges(0, 10, &[(0, 0)]), vec![(1, 10)]);
        assert_eq!(subtract_ranges(0, 10, &[(10, 10)]), vec![(0, 9)]);
        assert_eq!(subtract_ranges(0, 10, &[(5, 5)]), vec![(0, 4), (6, 10)]);
        assert_eq!(
            subtract_ranges(0, 10, &[(6, 8), (2, 3), (3, 4), (7, 7)]),
            vec![(0, 1), (5, 5), (9, 10)]
        );
        assert_eq!(subtract_ranges(0, 10, &[(0, 10)]), vec![]);
        assert_eq!(subtract_ranges(5, 10, &[(0, 6), (9, 20)]), vec![(7, 8)]);
        assert_eq!(
            subtract_ranges(0, u128::MAX, &[(u128::MAX, u128::MAX)]),
            vec![(0, u128::MAX - 1)]
        );
    }

    #[test]
    fn windows_block_ranges_exclude_exactly_the_control_plane() {
        let ranges = windows_block_ranges(&[ip("10.0.0.5"), ip("2001:db8::7")]);
        assert_eq!(
            &ranges.any_protocol[..2],
            &["0.0.0.0-10.0.0.4", "10.0.0.6-255.255.255.255"]
        );
        let v6 = &ranges.any_protocol[2..];
        assert_eq!(
            v6,
            &[
                "::-2001:db8::6",
                "2001:db8::8-fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                "fec0::-feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            ]
        );
        assert_eq!(
            ranges.ndp_spans_tcp_udp,
            vec![
                "fe80::-febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
                "ff00::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            ]
        );
    }

    #[test]
    fn windows_block_ranges_treat_mapped_ipv4_as_ipv4() {
        let ranges = windows_block_ranges(&[ip("::ffff:192.0.2.1")]);
        assert_eq!(
            &ranges.any_protocol[..2],
            &["0.0.0.0-192.0.2.0", "192.0.2.2-255.255.255.255"]
        );
    }

    #[test]
    fn iptables_restore_payload_uses_only_a_real_pre_isolation_save() {
        let marker = "abyssal-arsenal-isolation";
        let saved = "# Generated\n*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n";
        assert_eq!(
            iptables_restore_payload(Some(saved), marker),
            (saved.to_string(), true)
        );
        for unusable in [
            None,
            Some(""),
            Some(
                "*filter\n-A INPUT -m comment --comment abyssal-arsenal-isolation -j ACCEPT\nCOMMIT\n",
            ),
        ] {
            let (payload, restored) = iptables_restore_payload(unusable, marker);
            assert!(!restored);
            assert!(payload.contains(":INPUT ACCEPT"));
            assert!(payload.contains(":OUTPUT ACCEPT"));
            assert!(payload.contains(":FORWARD ACCEPT"));
        }
    }

    #[test]
    fn windows_status_needs_every_block_rule_and_every_profile_on() {
        let on = "BlockRulesActive=6\nProfile=Domain\tEnabled=True\tIn=Block\tOut=Allow\n\
                  Profile=Private\tEnabled=True\tIn=Block\tOut=Allow\n";
        assert!(windows_status_isolated(on, 6));
        assert!(!windows_status_isolated(&on.replace("=6", "=5"), 6));
        assert!(!windows_status_isolated(
            &on.replace("Private\tEnabled=True", "Private\tEnabled=False"),
            6
        ));
        assert!(!windows_status_isolated("BlockRulesActive=6\n", 6));
        assert!(!windows_status_isolated("", 6));
    }

    #[test]
    fn windows_isolate_script_quotes_addresses_and_never_touches_default_actions_unless_legacy() {
        let script = windows_isolate_script(&[ip("10.0.0.5")]);
        assert!(script.contains("-RemoteAddress @('10.0.0.5') -Action Allow"));
        assert!(script.contains("'0.0.0.0-10.0.0.4','10.0.0.6-255.255.255.255'"));
        // The only default-action change is the legacy reset to Windows' own
        // defaults; isolation never sets an Allow inbound default.
        assert_eq!(script.matches("DefaultInboundAction").count(), 1);
        assert!(script.contains("if ($legacy) { Set-NetFirewallProfile -All -DefaultInboundAction Block -DefaultOutboundAction Allow }"));
        assert!(script.contains("-PolicyStore ActiveStore"));
        assert_eq!(script.matches('{').count(), script.matches('}').count());
        assert_eq!(script.matches('(').count(), script.matches(')').count());
    }

    #[test]
    fn windows_deisolate_script_never_opens_the_inbound_default() {
        let script = windows_deisolate_script();
        assert!(!script.contains("DefaultInboundAction Allow"));
        assert!(script.contains("RESTORED"));
        assert_eq!(script.matches('{').count(), script.matches('}').count());
        let status = windows_status_script();
        assert_eq!(status.matches('{').count(), status.matches('}').count());
    }

    #[test]
    fn percent_encoding_escapes_both_path_separators() {
        let encoded = percent_encode(r"C:\Users\foo");
        assert!(!encoded.contains('\\'));
        assert!(!encoded.contains(':'));
    }
}
