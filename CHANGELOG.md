# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows [Semantic Versioning](https://semver.org/). The
`main` branch is the active development line; tagged releases (`vX.Y.Z`) are
the stable checkpoints built from it. See [README.md](README.md#releases-and-branches)
for what that means for cloning and updating.

## [Unreleased]

## [0.3.0] - 2026-12-17

This release fixes Inquest's host isolation, on both Linux and Windows. It
now cuts connections that were already open, and on Windows it overrides the
host's own allow rules. De-isolation puts the host's firewall back as it
was, instead of leaving it more open than before isolation. Agents need
updating; see **Upgrading** at the end. No agent protocol change.

### Fixed

- **Inquest host isolation now actually contains the host, and de-isolation
  puts the host's firewall back as it was.** Agent change; update agents.
  - **Open connections are cut.** Isolation used to accept every connection
    already open when it was applied, so an attacker's live session kept
    working. Now only loopback, the control plane, ICMP errors about the
    control-plane connection and IPv6 neighbor discovery get through. The
    agent's own connection stays up because isolation allows every address
    the control-plane name resolves to, plus the address the agent is
    actually connected to.
  - **Windows isolation blocked nothing an allow rule allowed.** It only
    flipped the firewall's default actions to Block, so existing allow
    rules (RDP, SMB, file sharing, any app's own) still let traffic
    through, and a profile that was turned off enforced nothing. It now
    adds block rules over every address except the control plane (block
    rules override allow rules), turns every profile on, and checks the
    effective policy afterwards: if Group Policy keeps local rules or a
    profile from taking effect, it undoes itself and reports why instead
    of claiming success.
  - **Windows de-isolation opened the host up.** It set the default
    inbound action to Allow on every profile, weaker than the Windows
    default. It now leaves the default actions alone (isolation no longer
    changes them) and restores each profile's on/off state. A host isolated
    by an earlier agent gets the Windows defaults back (inbound Block,
    outbound Allow) when it is de-isolated.
  - **De-isolation on the iptables path erased the host's own rules.**
    Isolation replaces the whole filter table, and de-isolation used to
    reset it to accept-all. The host's filter rules are now saved (in
    `/var/lib/abyssal-arsenal/isolation/`) before isolation and restored
    afterwards. Isolating twice keeps the first save. If the iptables
    `IPv6` step fails, IPv4 is rolled back instead of being left
    half-isolated. The nftables path was already non-destructive (its own
    table).
  - Windows isolation is still unverified on real Windows; try it on a lab
    host first.

### Upgrading

- **Update the agents.** The fixes are all in `abyssal-agent`; the control
  plane only changes its warning text. Until a host's agent is updated,
  isolating that host behaves as it did in 0.2.9.
- **Windows hosts de-isolated by an earlier agent still have an inbound
  default of Allow.** Set it back on each one with
  `Set-NetFirewallProfile -All -DefaultInboundAction Block`.
- **A host isolated right now** can be de-isolated after its agent is
  updated. On Windows the defaults go back to the Windows ones. On the
  iptables path there's no saved copy of its earlier rules, so they're
  reset to accept-all, as before; re-apply them afterwards.
- **No migrations**, and no configuration changes.

## [0.2.9] - 2026-11-13

This release closes the loop on Panopticon's NAC decisions: what each one
was based on is recorded and shown, live sessions follow security signals
and policy changes through CoA instead of waiting for the next login, and
two detections arrive (rogue DHCP servers, SNMP traps). The plan and its
decisions are in [docs/roadmap/0.2.9.md](docs/roadmap/0.2.9.md). Everything
new that acts is off until configured; decisions are recorded from the
start. See **Upgrading** at the end. No agent protocol change.

### Added

- **SNMP traps.** Switches can now tell Panopticon at once when a port goes
  up or down, or (Cisco) when a MAC appears or leaves: the switch is polled
  straight away and the policy runs, so a device plugged in is seen and
  checked within seconds instead of at the next five-minute poll. Only traps
  from a switch Panopticon polls over SNMP v1/v2c, with that switch's
  community, are believed; a burst is folded into two polls. Off by default
  (switches page, applies on restart; publish UDP 162 behind Docker's
  bridge). The switches page shows each switch's last trap. Plan:
  [docs/roadmap/0.2.9.md](docs/roadmap/0.2.9.md) (Q5).

- **Rogue DHCP server detection.** Panopticon's capture now also notes
  which DHCP server each client chose (from its requests, which also arrive
  through relays) and server replies on the captured segment. List your
  real DHCP servers on the DHCP page, and any other one is reported as a
  rogue: an alert to the rogue-device recipients and the audit log, once a
  day per server, and a new policy trigger, *Rogue DHCP server*, that can
  quarantine the device that answered, matched by the MAC its replies came
  from (never by an address a packet names, which any device can forge; a
  rogue only named by clients is shown as unconfirmed and never enforced).
  The page lists every server seen, with Allow and Forget. Off until the allowed list is filled in. Plan:
  [docs/roadmap/0.2.9.md](docs/roadmap/0.2.9.md) (Q4).

- **Live re-evaluation of RADIUS sessions.** With it on (RADIUS page, off
  by default), Panopticon works out every open session's decision again
  each minute, and where the outcome, VLAN or role would change, because a
  security signal started or cleared, or a VLAN, role or AD group rule
  changed, it re-authorizes the session through the NAS client's CoA
  setting. A compromised machine leaves its VLAN within a minute instead of
  at its next login, and a fixed one leaves quarantine as fast. Guards: a
  per-session cooldown, a cap per sweep, NAS clients without CoA left to the
  Session-Timeout, and this server itself never touched. Each CoA is audited
  with what changed. Plan: [docs/roadmap/0.2.9.md](docs/roadmap/0.2.9.md) (Q3).

- **RADIUS decisions, and why.** Every RADIUS login and re-authentication
  (embedded server or FreeRADIUS) is recorded with what Panopticon decided
  (accept or reject, VLAN, role, Session-Timeout) and what it was based on:
  trust state, enforcement, a security signal, an AD group rule. A new
  **Decisions** page lists them with filters and has **test a login**, which
  shows what a MAC would get through a given NAS client, without recording
  it or touching a switch. The RADIUS sessions table shows each session's
  decision, and inventory MACs link to theirs. Kept 30 days by default
  (RADIUS page). Plan: [docs/roadmap/0.2.9.md](docs/roadmap/0.2.9.md) (Q2).
- **Policy Simulate results on the policy page.** In Simulate mode, what
  each rule would have done to each device (through its switch port, through
  RADIUS, or why not) is listed on the policy page instead of only in the
  server log.

- **RADIUS end-to-end test**, `deploy/test/radius-e2e.sh`: the real app and
  a real MariaDB, configured through the app's own forms, then asked by a
  real RADIUS client through the embedded server and through the
  FreeRADIUS API. It checks VLANs, roles per NAS client, Session-Timeout,
  security signals, guests, the rejects, decision records, policy
  simulation, live re-evaluation against a stand-in switch, rogue DHCP
  servers and SNMP traps (105 checks). Needs Docker and cargo; run it
  before a release.

### Changed

- **Accounted RADIUS sessions are now pruned** after the decision retention
  (30 days by default). Nothing pruned them before.
- Unused dependencies removed (`crates/hosts`), and `chrono` is now a
  Windows-only dependency of the agent, so the build is warning-free.

### Upgrading

- **Migrations 0064 to 0066** (decision records and policy simulations,
  DHCP servers seen, each switch's last trap) run at startup.
- **Decisions are recorded from the first start**, every login and
  re-authentication, kept 30 days (RADIUS page). Accounted RADIUS sessions
  are now pruned after the same time; nothing pruned them before.
- **The FreeRADIUS configuration is unchanged**: no rebuild needed for it.
- **SNMP traps** need the listener turned on (Switches page, then a
  restart) and UDP 162 published: uncomment `"162:162/udp"` in
  `docker-compose.yml`, unless the host runs `snmptrapd` on it.
- **Live re-evaluation** only acts through NAS clients with CoA on, and
  only once turned on (RADIUS page). Turn on login signals first and watch
  the Decisions page before turning it on.

## [0.2.8] - 2026-11-13

This release is about **identity and policy** in Panopticon's NAC: who
logged in, what a device may reach once admitted, and what the other
arsenals know about it. The plan and its decisions are in
[docs/roadmap/0.2.8.md](docs/roadmap/0.2.8.md). Everything new is off until
configured: with no AD settings, group rules, roles, login signals or
timeouts set, every RADIUS decision is exactly what 0.2.7 gives. See
**Upgrading** at the end. No agent protocol change.

### Added

- **802.1X with Active Directory passwords (PEAP/MSCHAPv2).** FreeRADIUS
  can now check usernames and passwords against your domain, so Windows
  machines can do 802.1X with their domain login (or their computer
  account, before anyone logs on) without client certificates. Set
  `AD_REALM`, plus a join account for the first start (`AD_JOIN_USER`,
  `AD_JOIN_PASSWORD`). The FreeRADIUS container then joins the domain once,
  as `AD_NETBIOS_NAME` (default `ABYSSAL-RADIUS`), and checks every login
  with the domain controller through Samba's winbind. `AD_REQUIRE_GROUP`
  limits logins to members of one group. Panopticon still decides each
  device's VLAN, quarantine or reject by its MAC, exactly as for EAP-TLS,
  and now logs the real login instead of the anonymous outer identity.
  EAP-TLS and MAB are unchanged, and PEAP is rejected while `AD_REALM` is
  empty. Setup: [deploy/freeradius/README.md](deploy/freeradius/README.md#peap-against-active-directory);
  `deploy/freeradius/test/run-ad.sh` tests it against a real Samba AD
  domain controller.

- **VLAN by AD group.** On the RADIUS page, an ordered list of rules maps
  Active Directory groups to VLANs (`CORP\Finance` → VLAN 30). For a
  login that passed PEAP against AD, the first rule whose group the user
  or computer is in (nested membership included) chooses the VLAN. It
  only ever chooses the VLAN of a device that would be admitted anyway:
  port or device enforcement, an *Untrusted* device and an unknown device
  under *Reject* are unaffected. FreeRADIUS checks membership of just the
  groups the rules name, inside the PEAP tunnel, and Panopticon's log
  names the rule that applied. No rules: nothing changes. Plan:
  [docs/roadmap/0.2.8.md](docs/roadmap/0.2.8.md) (P1).

- **Roles and ACLs, not just VLANs.** An Accept can now name a role: an ACL
  or user role already defined on the switch or controller. Each NAS client
  has a *role attribute*: **Filter-Id** (Cisco named ACLs as `NAME.in`, and
  most vendors), **Aruba-User-Role**, or **None**, the default, so existing
  clients see no change. Roles are set per outcome (trusted, quarantine,
  unknown, guest, registration) and per AD group rule, whose VLAN can now be
  left blank. With a **quarantine role**, quarantine works without a
  quarantine VLAN on NAS clients that apply roles: the device keeps its VLAN,
  restricted by the role. On other NAS clients, quarantine without a VLAN
  still rejects. Plan: [docs/roadmap/0.2.8.md](docs/roadmap/0.2.8.md) (P2).
- **Security signals at login.** Every RADIUS login (MAB, EAP-TLS, PEAP) can
  now check what the other arsenals know about the machine: its latest
  **Cadavault posture score** below a threshold, an **open Thanatos event**,
  or a **Scourge alert** from its address, each at a severity you choose.
  Each signal quarantines or rejects the device, so a failing machine never
  reaches its normal VLAN; the log names the signal. All three are off
  until set on the RADIUS page. A signal only ever tightens a decision, port
  and device enforcement still come first, and the control plane's own
  server is never restricted. Plan:
  [docs/roadmap/0.2.8.md](docs/roadmap/0.2.8.md) (P3).
- **Periodic re-authentication.** Each RADIUS outcome (trusted,
  quarantine, unknown, guest, registration) can now carry a
  **Session-Timeout**, sent with *Termination-Action = RADIUS-Request*, so
  the switch or AP re-authenticates the session without dropping the link
  and picks up a trust change, a lifted quarantine or a fixed posture, even
  where CoA isn't available. An approved guest's session also ends when its
  registration does. Off (0) until set on the RADIUS page. Plan:
  [docs/roadmap/0.2.8.md](docs/roadmap/0.2.8.md) (P4).

### Changed

- **The FreeRADIUS service is now built locally** from
  `deploy/freeradius/image` (the official 3.2.7 image plus Samba winbind)
  instead of pulled. `docker compose --profile freeradius up -d --build`
  builds it; it adds the `abyssal_freeradius_samba` volume, which holds the
  domain join.

### Upgrading

- **Migrations 0062 and 0063** (AD group rules; role attribute per NAS
  client and role per group rule) run at startup. Existing NAS clients get
  role attribute *None*, so their replies don't change.
- **If you run the FreeRADIUS front end**, rebuild it:
  `docker compose --profile freeradius up -d --build`. It's now built from
  `deploy/freeradius/image`, and its config now passes the NAS's address to
  Panopticon (`?src=`) and asks for AD groups, so the new config and the new
  control plane go together. PEAP stays rejected until `AD_REALM` is set
  (see `.env.example`).
- **Session-Timeout** only takes effect where the NAS re-authenticates on
  it (Cisco: `authentication periodic` and
  `authentication timer reauthenticate server` on the port).

## [0.2.7] - 2026-11-12

This release is about Panopticon's network access control (NAC); the plan
and its decisions are in
[docs/roadmap/0.2.7.md](docs/roadmap/0.2.7.md). Everything new is off until
you turn it on, but see **Upgrading** at the end first if your
auto-enforcement policy is already *Active*. No agent protocol change.

### Added

- **Security findings can quarantine a device.** The NAC auto-enforcement
  policy has three new triggers, each with its own threshold:
  - **IDS alert (Scourge):** an alert at or above a minimum severity
    (default *high*) with the device as the flow's **source**. Never the
    destination, which is the victim of an inbound attack.
  - **Open security event (Thanatos):** an *open* event at or above a
    minimum severity on the managed host the device belongs to.
    Acknowledging or resolving the event stands the rule down.
  - **Failing posture (Cadavault):** the host's latest posture score is
    below a threshold (default 60).

  The IDS and Thanatos triggers look back over a configurable window
  (default 60 minutes). The enforcement reason names the finding (e.g.
  `Scourge high alert "ET MALWARE ..."`), so the audit log and enforcement
  history say why a port was cut. To link Thanatos events and posture runs to
  network devices, Panopticon now records which managed host owns each
  device (from the agent's own interface addresses), and drops the link if
  the device's MAC changes. Migration `0057_panopticon_signals`.

- **RADIUS Change of Authorization (CoA).** A device's trust or quarantine
  change now takes effect at once, instead of at its next login. Each NAS
  client on the RADIUS page has a **CoA** setting:
  - **Off:** what existing clients get on upgrade.
  - **Disconnect (RFC 5176):** works on most switches and controllers; the
    device drops briefly. The default for new clients.
  - **Reauthenticate (Cisco CoA):** no drop.

  Panopticon re-authorizes a device's sessions when its trust changes, and
  every device on a port when a quarantine is applied to or released from
  it. It also adds a **Reauthorize** button per active session. Replies are
  checked against the request and the NAS's secret, with up to 3 tries. The
  result shows in a new *Last CoA* column and is audited
  (`NETWORK_RADIUS_REAUTHORIZED`). The NAS must accept dynamic authorization
  from the control plane's address (Cisco: `aaa server radius
  dynamic-author`), and must send accounting. Migration
  `0058_panopticon_radius_coa`.

- **Automatic device classification.** Panopticon suggests each device's
  type, OS family and a confidence, from evidence it already has: its DHCP
  fingerprint, open ports, MAC vendor, hostname, and the OS its agent
  reports. The **Classify** page shows the suggestion, the reasons and the
  raw fingerprint. A new **Settings → Panopticon automatic classification**
  toggle (off by default, `network.manage`) applies medium-or-better
  suggestions every 10 minutes, but only to devices still *Unknown* or
  classified automatically. **A type a person chose is never changed.**
  Automatic types show as "(auto)" in the inventory.

  DHCP fingerprints come from the ARP listener, which now also reads DHCP
  client packets: those broadcast on its segment, and any relayed to the
  control plane (add it as an extra `ip helper-address`; behind Docker's
  bridge network, also publish UDP 67, commented in `docker-compose.yml`).
  Migration `0059_panopticon_classification`.

- **802.1X logins through FreeRADIUS.** An optional FreeRADIUS 3.2.7
  container (`docker compose --profile freeradius up -d`) runs in front of
  Panopticon's RADIUS server for **EAP-TLS** with your own CA, plus MAC
  authentication for devices without a supplicant. **FreeRADIUS
  authenticates; Panopticon still decides** each device's VLAN, quarantine
  or reject. NAS clients stay on Panopticon's RADIUS page (FreeRADIUS
  fetches their secrets), and accounting still lands in Panopticon, so CoA
  keeps working. Set `FREERADIUS_API_TOKEN` (32+ characters) to turn it on;
  the built-in server then stands down. The RADIUS page shows when
  FreeRADIUS last called in. Setup:
  [deploy/freeradius/README.md](deploy/freeradius/README.md);
  `deploy/freeradius/test/run.sh` tests the configuration against the real
  FreeRADIUS image. PEAP/MSCHAPv2 against Active Directory isn't included.

- **Guest registration portal.** With **RADIUS → Unknown device action →
  Registration portal**, an unknown device goes to a *registration VLAN*.
  There, Panopticon runs its own DHCP server, a captive DNS server, and a
  portal page, so phones and laptops pop up their sign-in sheet. Guests
  enter their name and accept your terms, and are approved either at once
  (*self-service*) or by staff on **Panopticon → Registration portal**
  (*sponsor*, the default). Panopticon then moves the device to the guest
  VLAN with a CoA until the approval expires (24 hours by default). Staff can
  approve, deny or revoke; a denial sticks. Devices that passed 802.1X never
  go through the portal. Audited as `NETWORK_GUEST_REGISTERED` and
  `NETWORK_GUEST_REGISTRATION_DECIDED`.

  The app reaches the registration VLAN through an opt-in compose override
  (`deploy/registration/docker-compose.registration.yml`, a macvlan network,
  with four `REGISTRATION_*` settings in `.env`). Setup:
  [deploy/registration/README.md](deploy/registration/README.md);
  `deploy/registration/test/run.sh` tests the DHCP and DNS servers against
  real clients. Migration `0060_panopticon_registrations`.

- **Enforcement through RADIUS, with no switch write.** A device can be
  quarantined (quarantine VLAN) or blocked (rejected) through the RADIUS
  decision, applied by CoA, on switches Panopticon has no SNMP write access
  to:
  - **By hand:** an *Enforce through RADIUS* card on a device's Classify
    page.
  - **Automatically:** the policy engine still enforces a port over SNMP
    where it can. Otherwise it records a device action, if the device has an
    open RADIUS session. A device seen behind an uplink can now be enforced
    this way, without touching the uplink.

  Device actions have their own section on the enforcement dashboard
  (Release, Make permanent, history), expire in the same revert sweep, and
  are audited as `NETWORK_DEVICE_ENFORCED` and `NETWORK_DEVICE_RELEASED`.
  Migration `0061_panopticon_device_enforcement`.

- **Scourge sets up a new sensor.** **Install sensor** no longer stops at
  the package:
  - it downloads rules;
  - it clears systemd's start limit;
  - it points Suricata at the NIC with the default route (skipping Docker
    bridges, veths, tunnels and VPNs), unless a working interface is already
    configured;
  - it starts and enables the service, and reports what's left to do.

  Re-running it repairs a sensor stuck on the packaged `eth0`, and Sensor
  Status suggests it, naming the interface it would pick. Needs the 0.2.7
  agent on the sensor.

- **Docs:** the README's arsenal tables have a **Host OS** column, and
  `docs/sepulchre.md` says it's Linux-only.

### Changed

- **The policy engine considers every recent device with a MAC,** not only
  those located on a switch port, so it can use enforcement through RADIUS.
  It still prefers a port it can enforce over SNMP. In *Simulate* mode it
  logs which way it would enforce, or why it can't.
- **Two guards apply to every auto-enforcement rule,** including existing
  ones. The **control plane's own server** is never auto-enforced: it would
  lose the switch access needed to undo the action. Neither is a **port that
  looks like an uplink**: one facing another polled switch (LLDP/CDP), or
  with more located devices than *Max devices per port* (default 4, on the
  Policy page). Manual enforcement isn't limited by either.
- **The RADIUS decision honors enforcement.** A device on a quarantined port
  (or under a device action) gets the quarantine VLAN, or a reject if no
  quarantine VLAN is set, whatever its trust; a disabled port's device is
  rejected.
- The Classify page no longer says classification is "purely advisory":
  trust decides access when NAC is in use.

### Fixed

- **A port quarantine on a RADIUS-controlled (MAB) port didn't last.** When
  the device next authenticated, RADIUS assigned its normal VLAN, which
  replaced the quarantine. It now stays quarantined (see *Changed*).
- **Flaky Windows-script parse tests.** The six PowerShell parse tests
  started `pwsh` in parallel, and `pwsh` sometimes crashed while starting
  up, which failed the v0.2.6 Release run. They now share one helper that
  runs `pwsh` one at a time and retries a crash, but never a real parse
  error.

### Security

- **The admin UI ignores the registration VLAN.** Guests can reach the
  container's address there, so every request from that subnet gets a 404.
  The portal itself is a separate web server serving only the registration
  pages, and DHCP and DNS are bound to the registration interface only.
- **The FreeRADIUS API answers only loopback and the token**
  (HTTP Basic, compared in constant time), and exists only when
  `FREERADIUS_API_TOKEN` is set. Passwords are stripped before FreeRADIUS
  calls it. Values it returns are sent literally, so a NAS client's name or
  secret containing `%{...}` can't be expanded by FreeRADIUS.
- The app binary gains `cap_net_bind_service` (alongside `cap_net_raw`) for
  the registration portal's ports 53, 67 and 80. Nothing binds them unless
  the portal is enabled.

### Upgrading

- **Back up first:** migrations `0057` to `0061` run at startup.
- **If your auto-enforcement policy is *Active*,** set it to **Simulate**
  after upgrading and watch the server log before setting it back. It can
  now act on devices it used to skip (devices with a RADIUS session on
  switches it can't write over SNMP). Ports that look like uplinks are no
  longer auto-enforced.
- **Update the agents** for the Scourge install changes. There's no protocol
  change, so older agents keep working.

## [0.2.6] - 2026-11-10

### Added

- **Download packet captures from Scourge.** **Packet Captures** on a
  sensor's page lists each capture with a **Download** button
  (`scourge.manage`): a standard `.pcap` that Wireshark opens. The control
  plane fetches it from the agent in 512 KB pieces and streams it to the
  browser without storing it; every download is audited. Needs a 0.2.6
  agent on the sensor (agent protocol **49**).
- **Export alerts as CSV or JSON** from Scourge's alert page and Thanatos's
  event search: every row matching the current filters (up to 50,000), with
  spreadsheet formulas defused. Exports are audited.
- **Docs: shipping Suricata's EVE log to a SIEM** (Filebeat, Splunk
  Universal Forwarder, Fluent Bit, rsyslog) in `docs/scourge.md`.

- **Push the agent to Windows hosts from Panopticon.** **Add hosts** for
  Windows hosts now offers **Push over SSH** (needs the new `hosts.deploy`
  permission, granted to System Admin) beside the install commands. It uses
  the same credentials, host-key and live status pages as Linux. The
  control plane installs the agent MSI on each host over SSH: it checks the account is
  an administrator, uses a locked-down `%ProgramData%\Abyssal` staging
  folder, copies the MSI over SFTP and checks its SHA-256 (and its signer,
  when `AGENT_MSI_SIGNER_THUMBPRINT` is set), writes a per-host install
  token to a file (revoked when the deploy ends), runs `msiexec` with
  `AAT_FILE=`, handles its exit codes, cleans up, and waits for the agent to
  check in. WinRM isn't available yet.

- **Hosts are told apart by OS.** A Windows host is no longer offered
  Linux-only arsenals or actions, and a Linux host no longer sees
  Windows-only ones (Gravekeeper, Haruspex):
  - Arsenal host lists and the host switcher on host pages show only hosts
    the arsenal is for, with a note saying how many were left out and why.
    An old link to an unsupported host's page goes back to the list.
  - With a host selected at the top, the Arsenals menu and the dashboard show
    only the arsenals for its OS.
  - On the arsenals that work on both (Cadavault, Cystoolbox, Mortiscope,
    Parish, Reanimation, Resurrection), a Windows host's page hides the
    Linux-only actions; Reanimation offers only TERM and KILL. Windows host
    pages drop the sudo elevation controls (the agent runs as SYSTEM).
  - Workflow suggestion buttons no longer point at an arsenal the host can't
    use.

  The control plane also refuses such an operation outright ("... isn't
  supported on Windows hosts ... Nothing was sent to the host."), and
  background sweeps skip those hosts quietly. Hosts with no OS on record
  (very old agents) and macOS hosts are treated as before: everything shown,
  nothing refused.

- **Unlock in Gravekeeper from a Thanatos lockout.** A *Windows account locked
  out* event now has an **Unlock in Gravekeeper** button (for viewers with
  `directory.view`). It finds the locked-out account, starting with the domain
  whose DC logged the event, and opens it where **Unlock** is; if the name
  matches no user, or more than one, it lands on Find with the name filled in.
  No agent update needed.

- **Gravekeeper warns before the service account's password expires, and can
  rotate it.** Each delegation check reads the account's password expiry; the
  domain page shows it, and the domain and landing pages warn from 14 days
  before. *Rotate password* has the account change its own password to a new
  random one that nobody sees, and replaces the stored copy in the same step.
  The new password is stored as pending before AD is asked, so a rotation that
  times out never loses the password AD accepted. Needs a 0.2.6 agent on the
  write DC (agent protocol **48**); migration `0056_gravekeeper_sa_password`.

- **`AAT_FILE=` for the agent installers** (`--aat-file` on Linux). Names a
  file holding the install token instead of putting the token itself on the
  command line, where process-creation auditing (event ID 4688) and RMM job
  logs record it. The agent reads the file and deletes it before doing
  anything else. Works with the MSI (`msiexec /i AbyssalAgent.msi /qn
  SERVER=... AAT_FILE=...`) and the exe's `/install`; `AAT=` is unchanged.
  Can't be combined with `AAT=`. This is the first step of Windows push
  deploy ([docs/roadmap/windows-push-deploy.md](docs/roadmap/windows-push-deploy.md)).

### Changed

- **Scourge Sensor Status explains a sensor that won't run.** It lists the
  configured capture interfaces correctly (it used to include commented-out
  examples and template entries, e.g. "eth0, default, default, 0000, ..."),
  flags any the host doesn't have and lists the ones it does, says whether
  rules were never downloaded or are unreadable, shows the service's last
  log lines when it has failed, and ends with what to fix.

- **Add hosts limits** (Linux and Windows): only hosts in Panopticon's
  inventory can be targeted, a job takes at most 50 hosts, "Hosts at once"
  can be set from 1 to 10 (default 5), and one person can start at most 5
  deploy jobs in 10 minutes.

- **The agent refuses operations its OS can't run** before running any of
  them, instead of trying a Linux tool on Windows. Thermal sensors and memory
  pressure no longer report success on Windows without having checked.
  The agent update is needed for this part only; no protocol change.

- **SSH deploy (Panopticon's Add hosts) says which stage a host failed at**
  (connect, authenticate, preflight, download, install or check-in) on the
  status page and in the `HostDeployFailed` audit record. The
  transport-neutral parts of deploying moved to `host_deploy.rs`, ready for
  Windows push deploy.
- **Gravekeeper enforces "disable before delete" and the deletion grace
  period.** A user can only be deleted once it's disabled, and a user
  Gravekeeper offboarded only once the domain's grace period (30 days by
  default) has passed, so the offboarding can still be undone until then.
  The object page shows when Delete becomes available, and the server checks
  again against a fresh read of the object. Previously the grace period was
  shown but not enforced. Computers aren't affected.
- **Gravekeeper onboarding preview** no longer marks the mailbox step "not
  wired yet"; it notes that the mailbox is set up after the account, and can
  be retried from the job page if it fails.

### Fixed

- **A connected agent could show offline until it was restarted.** Two
  causes, both fixed:
  - When an agent reconnected, the control plane registered the new
    connection before noticing the old one was dead. Cleaning up the old one
    (which can take many minutes on a silently dropped connection) then
    removed the *new* one, so a healthy, connected agent was listed offline
    and, its own connection being fine, never reconnected. A connection now
    only removes itself while it's still the current one.
  - The agent waited forever on a connection that had died silently (a
    router or firewall dropping an idle connection, the machine sleeping or
    changing networks, the control plane restarting without closing it). It
    now reconnects after 95 seconds without hearing from the control plane
    (which pings every 30), gives up on a connection attempt after 30
    seconds, and starts its retry delay short again after a connection that
    worked. The control plane likewise drops an agent connection that's been
    silent for 95 seconds instead of showing it online. The agent half needs
    the updated agent; no protocol change.

- **Scourge config and rule changes on a stopped sensor.** Applying a sensor
  config or updating rules ended with `systemctl reload`, which fails when
  Suricata isn't running, so on a sensor that had never started the change
  was rolled back (or reported as failed). They now use
  `reload-or-restart`.

### Security

- **SSH deploy (Panopticon's Add hosts) keeps the enrollment token off the
  target's command line.** It's sent over stdin into a file the install
  reads with `--enrollment-token-file`, instead of `--enrollment-token
  <token>`, which the target's process list and `auditd` could record.
- **SSH deploy stages in a private, random directory** (created with
  `mkdir -m 700`, so it can't be pre-created) instead of the fixed
  `/tmp/abyssal-agent-deploy`. Another local user on the target could have
  created that path first and replaced the agent binary before `sudo` ran
  it as root.

### Removed

- **Legacy deployment tokens.** Tokens from before 0.2.4's install tokens no
  longer enroll hosts, and their list and Revoke button are gone from
  `/admin/hosts`. Use an install token instead. Hosts they already enrolled
  are unaffected, and still show "Deployment token (legacy)" as how they
  enrolled.

## [0.2.5] - 2026-10-21

### Added

- **Gravekeeper: Active Directory management.** A new domain-scoped arsenal
  (`/arsenals/gravekeeper`, in the Operate group) that does the day-to-day of
  ADUC from the web UI across a domain or forest. Directory changes run on each
  domain's write DC through the existing **Haruspex** DC agent, under a
  **required, delegated service account** validated for least privilege -- the
  agent's SYSTEM identity is never used for writes. Windows-only (anything else
  returns `platform_unsupported()`); agent protocol **47**. See
  [docs/gravekeeper.md](docs/gravekeeper.md).
  - **Setup & delegation.** Pick a connected DC, discover the forest, add the
    domains to manage, and enter a service account that is validated with a
    delegation check (refused if it can't bind or is a member of the privileged
    groups). The account's password is sealed with `ENCRYPTION_KEY`. A daily
    background re-check keeps each domain's writable/read-only state honest.
  - **Browse & help desk.** OU tree, cross-domain search, user/group/computer
    detail; unlock, reset password (shown once, must change at next logon),
    enable/disable -- with the privileged-object guardrails (built-in accounts
    untouchable; `adminCount=1` objects need `directory.privileged`).
  - **Onboarding.** Department/role templates, create-a-user-from-template with
    a change-set **preview**, and all four mail modes with Test connection:
    none, Exchange on-premises/hybrid (remote PowerShell), and Microsoft 365
    (Graph, certificate auth, group-based or direct licensing). Onboarding runs
    as a job with a per-step **retry** (retry the mail step without re-creating
    the account). **Bulk CSV** onboarding with a preview, a per-run cap and
    retry-failed-rows.
  - **Groups, moves, offboarding.** Create/delete groups and manage membership
    (group-scope rules + privileged guard); move objects; delete under
    `directory.delete` (respects *protect from accidental deletion*, reports the
    Recycle Bin state); a one-flow **offboard** (disable, strip groups, move to
    the disabled OU, hide the mailbox) with **undo**; and a **stale-accounts**
    report with disable.
  - **Permissions & roles.** Six new permissions
    (`directory.view/helpdesk/manage/delete/privileged/configure`), a new
    built-in **Help Desk** role (view + helpdesk), and role-defaults **v4** so
    existing installs get sensible grants once (System Admin:
    view/helpdesk/manage; Security / OPSEC Admin: view/configure;
    `delete`/`privileged` are explicit grants). A Thanatos security alert now
    offers an "Open in directory" button into Gravekeeper.

## [0.2.4] - 2026-10-12

### Added

- **Cadavault's posture report checks each setting.** It replaces the six
  category rows with 58 Linux and 47 Windows checks. Each has:
  - a stable ID (`AA-LNX-SSH-002`, `AA-WIN-SMB-001`);
  - a title and why it matters;
  - what was actually found on the host;
  - passed, failed or not applicable, with the reason;
  - how to fix it, with a command or Group Policy path to copy (shown,
    never run);
  - MITRE ATT&CK references where one fits.

  Coverage:
  - **Linux:** SSH (root login, passwords, MaxAuthTries, weak ciphers, MACs
    and key exchange, and more); kernel parameters; the firewall and its
    default policy; password ageing, length and lockout; UID 0 and
    empty-password accounts; file permissions on `/etc/passwd` and
    `/etc/shadow`; world-writable files; SELinux/AppArmor; automatic
    updates; `/tmp` and `/dev/shm` mounts; legacy services; auditd; time
    sync.
  - **Windows:** password and lockout policy; audit policy, read by
    subcategory GUID so the display language doesn't matter; SMBv1 and SMB
    signing; firewall profiles; Defender; BitLocker; UAC; LSA protection,
    WDigest and NTLM settings; LLMNR and NetBIOS; RDP NLA; AutoPlay;
    PowerShell logging; Windows Update; the Security log size.

  The page:
  - A summary shows the score, the counts, and what changed since the
    previous run.
  - Filter by status and search. Each check expands, with a Copy button
    for its command.
  - Where Cadavault already has a safe fix (SSH hardening, the kernel
    baseline, enabling the firewall), the failed check links to it. On the
    control plane's own server, a fix the guard would refuse says so.
  - Runs are kept, so earlier runs can be opened.
  - **Download CSV** exports a run.
  - A new **fleet view** (`/arsenals/cadavault/posture`) shows each host's
    score and trend, and the checks failing on the most hosts.
  - Settings › Security Posture can run the checks **once a day** (off by
    default).
  - With the audit syslog export on, every failed check is also sent to
    syslog with `scope=posture`.

  The checks run on the control plane from facts the agent reports
  through a new read-only operation, `PostureFacts` (protocol 46). Hosts
  need agent 0.2.4, and improving a check later needs no agent update.
  Migration 0048.

### Changed

- **Windows hosts report failed services.** Until now the health check
  counted every Windows host as 0 failed, because "failed units" meant
  systemd. A failed service on Windows is an automatic-start service that's
  stopped. Normal stops aren't counted:
  - trigger-start services;
  - delayed-start ones in their first ten minutes after boot;
  - services that exited cleanly (exit code 0);
  - per-user services;
  - a built-in list of services that are routinely stopped (`sppsvc`,
    Google and Edge updaters, `MapsBroker`, `RemoteRegistry`,
    `TrustedInstaller` and the like).

  What this changes:
  - The dashboard says "N failed services" for Windows hosts, and its link
    opens **Resurrection**, which lists each service with its exit code and
    the latest System-log failure event (7000, 7009, 7011, 7023 or 7031) as
    "why it stopped".
  - **Recover** starts the service and waits for it to run.
  - **Settings › Failed Services (Resurrection)** has an ignore list for
    services or units meant to be stopped at your site. It applies to Linux
    units too, and a trailing `*` matches a prefix. It needs
    `systems.manage`, is audited, and is applied on the control plane, so it
    takes effect for every agent at once.
  - No protocol change. Windows agents older than 0.2.4 keep reporting 0
    until they're updated.

- **Install tokens replace deployment tokens.** The AAT becomes the
  **default install token**, and you can add **additional install tokens**
  beside it ("New install token" under Hosts › Add hosts). Each additional
  token has:
  - a label;
  - an expiry of 1, 7, 30 or 90 days, a year, or never;
  - a use count;
  - its own "require approval" setting;
  - its own **Revoke**.

  They work everywhere the AAT does: the exe and MSI `AAT=`,
  `abyssal-agent install --aat`, and the one-liners. They also prove the
  control plane's CA to a new host, like the AAT. Like the AAT, they're
  encrypted at rest with `ENCRYPTION_KEY`, and **Show** is audited. Rotating
  the default token doesn't affect them, and revoking one doesn't affect the
  others.
  - Existing deployment tokens keep working until they expire or are
    revoked. They're listed as "Legacy (one-liner only)", and new ones can't
    be created.
  - Each host records which token enrolled it. The host list shows it ("via
    Install token “Finance”"), and so does the `HOST_ENROLLED` audit record.
  - Panopticon's "add Windows hosts" now creates a one-day install token
    instead of a deployment token.
  - Agents send a short, non-secret key ID with their CA request so the
    control plane knows which token to prove the CA with. An agent from
    before 0.2.4 sends none, so it can only use the default token where the
    CA proof is needed (an `https://` control plane with an internal CA and
    no `--ca-cert`).
  - Migration 0047.
- **The Hosts page puts the host list first.**
  - The list opens with a summary ("N hosts · N online · N out of date ·
    N pending approval") and the "Update all out-of-date agents" button.
  - Filter tabs with counts: All, Online, Offline, Out of date, Pending
    approval. Plus a search by name, and sorting by name, status or last
    seen.
  - Each row has **one button** picked by the host's state: Approve
    (pending), Update agent (out of date and online), otherwise Run System
    Info. The rest sit under **More**, with Revoke and Remove last, in red.
  - "Out of date" now also covers an older agent version, not only a
    protocol mismatch, matching "Update all".
  - The enrollment, AAT and deployment-token cards are now one **Add hosts**
    section: the install tokens, their commands, and the one-time token. It
    starts collapsed, and opens when there are no hosts yet or a token was
    just shown.
  - On phones, each host is a stacked card with its buttons underneath.

- **An Arsenals menu in the top bar.** Every arsenal is one click away from
  any page. It's grouped like the dashboard (Pinned first, then Operate,
  Observe, Defend, Preserve / Recover) and lists only the arsenals you can
  open: disabled ones, ones you lack the permission for, and ones hidden
  from your role are left out. On phones it opens inside the **Menu** list.
  The top bar still fits on one row down to 1201px wide.
- **Breadcrumbs.** Every per-host page starts with
  `Arsenals › <Arsenal> › <host>` instead of "Back to host list". The host
  name is a menu that opens the same arsenal for another host. An arsenal's
  other pages (fleet views, Panopticon topology and DHCP, Thanatos search,
  rules and indicators, and others) show `Arsenals › <Arsenal> › <page>`.
- The top bar's menus (Arsenals, Apotheosis, the user menu) and the
  breadcrumb's host menu close on a click elsewhere or Escape, and opening
  one closes the others.

- **The dashboard explains itself.**
  - The hero badge ("Degraded", "Fleet offline", "All systems healthy") is a
    link to a new **Fleet status** page (`/dashboard/status`). It says
    exactly what makes the fleet degraded and how to fix each part: offline
    hosts (with what to check, on Linux and Windows), connected hosts that
    didn't answer the health check, failed units, and open Thanatos alerts.
  - **Fleet health** rows are links. "N failed units" opens that host's
    Resurrection page with the failed units listed and a **Recover** button
    each (`?show=failed-units`). "Not responding" opens its explanation.
  - The **Open alerts** tile links to Thanatos's recent alerts.
- **Mark a host "known offline".** On the Fleet status page, an offline host
  (or one not answering the health check) can be marked known offline. It
  then stops counting as degraded and leaves Needs attention, and the mark
  clears by itself when the host connects or answers again. It needs
  `hosts.manage` and is audited (`HOST_OFFLINE_ACKNOWLEDGED`). Migration
  0046.
- **Buttons show that they're working.** Submitting any form that changes
  something (a scan, a Recover, a remote command) disables its buttons and
  shows "Working…" with a spinner until the page loads. A second click no
  longer sends the action twice.
- **The top nav works on phones and smaller windows.**
  - At 1200px wide and below, the links fold into a **Menu** button.
  - Above that, the links wrap rather than scroll sideways behind a
    scrollbar, and on laptop widths "Apotheosis" and "Signed in as" shorten
    to the icon and the username.
  - "Obituary (Audit Log)" is now "Obituary", with the full name as a
    tooltip. **Style Guide** moved into the user menu.
  - Wide tables scroll inside their card on a phone instead of pushing the
    whole page sideways.
- **Command output is readable.** Arsenal results keep their columns: lines
  no longer wrap mid-column, and long lines scroll inside the output box.
  Each output has **Wrap lines** (the choice is remembered) and **Copy**
  buttons.
- **No empty "Results" toggle.** Arsenal host pages show "No output yet"
  until something has run, rather than a collapsed, empty Results panel.
- **Arsenal host lists show every host, with its status and OS.**
  - Each arsenal's landing page lists every enrolled host as a tile with
    Online/Offline, OS and Control plane badges. Offline hosts used to be
    left out without a word. They're now shown with when they were last
    seen, but aren't clickable.
  - When the fleet is a single online host, the pure host-picker arsenals go
    straight to it. Grimoire, Mortiscope, Reanimation, Reliquary and
    Resurrection keep their landing page, since it also holds their fleet
    views.
  - `?all=1` always shows the list, skipping both that and the nav's
    selected-host redirect. "Back to host list" links use it, so they no
    longer bounce straight back to the same host.
- **Dashboard:** "Last backup" in Fleet health has a history icon instead of
  the "+" one.

### Fixed

- **The control plane's CPU, memory and disk trend lines** drew as steep
  diagonals across the dashboard card. They were scaled to the series' own
  minimum and maximum, so a 48.00% → 48.01% disk change filled the whole
  height. They're now on a fixed 0–100% scale, in a framed box with a
  "trend, last N min" caption. They appear once there are five minutes of
  samples. The fleet table's per-host CPU sparklines use the same scale.
- **A host that's gone offline no longer lingers as "unreachable".** The
  health check only runs on connected hosts, so a host that timed out and
  then dropped off kept its old error until it came back. Its stale result
  is now ignored, and it's listed as offline instead.
- **Reinstalling an agent on a machine whose host was removed now enrolls
  it again.** Before, `install` reused the old `credentials.json` without
  asking the control plane. The service then "ran" while the server
  answered `401` forever, and the machine never showed up on
  `/admin/hosts`. Now `install` checks existing credentials first, using
  the new agent-authenticated `GET /api/agent/whoami`. If the control plane
  no longer knows them, the old file is kept as
  `credentials.json.rejected-<time>` and the host enrolls again with the
  token given. An unattended install with no token stops and says to rerun
  it with one. A host that's pending approval or revoked keeps its
  credentials, with a note. An older control plane without the endpoint
  keeps today's behaviour. The `uninstall --purge` workaround is no longer
  needed.
- **The agent's log says why a removed host can't connect.** A `401` used
  to be logged as a generic "connection error; retrying". It now says the
  control plane doesn't recognize this host's credential, that the host was
  probably removed on `/admin/hosts`, and to reinstall with a new token.
  Both the `401` and the existing `403` message now go by the handshake's
  actual status, not by looking for "403" in the error text.
- **Installer wording.** A re-run that keeps the existing enrollment says
  "Using existing enrollment as host …" instead of "Enrolled as host …".
  The `install.sh` and `install.ps1` one-liners no longer print a second
  "Done." after the agent's own. `install.sh` also no longer claimed the
  agent was "enrolled and running" on a host without systemd, where the
  agent skips service setup.
- **Reinstalling right after uninstalling on Windows** no longer races the
  uninstall's delayed removal of `C:\Program Files\AbyssalAgent`, which
  could delete the new install's folder a few seconds later. The removal
  now only runs if its marker file is still there, and `install` deletes
  the marker to cancel it.

## [0.2.3] - 2026-10-09

### Added

- **Panopticon topology from LLDP and CDP.**
  - The SNMP poll also reads each switch's LLDP neighbors (LLDP-MIB
    `lldpRemTable`, with management addresses and the switch's own port
    descriptions) and Cisco's CDP cache. They're stored per switch
    (migration 0045).
  - The new **Topology** page lists every port's neighbor: name, port,
    address and platform. It recognizes neighbors that are managed
    switches, and lists switch-to-switch links at the top. It recognizes
    neighbors that are inventory devices.
  - A neighbor seen over both protocols is shown once, with CDP filling in
    what LLDP left out.
  - The walks are best-effort, and a failed walk keeps the last neighbors.
- **DHCP lease import, for hostnames on networks without reverse DNS.**
  Leases come in two ways:
  - **From a managed DHCP server.** New `AgentOperation::DhcpLeases`;
    protocol 45. On Windows DHCP Server it reads every scope, with ISO
    times so locale doesn't matter. On Linux it reads the dnsmasq, ISC or
    Kea lease file.
  - **By pasting a lease file.** The format is auto-detected: ISC, dnsmasq,
    Kea CSV, or a Windows `Get-DhcpServerv4Lease` CSV export.

  Current leases are stored and fill in missing hostnames and MACs on
  inventory devices; existing ones are never overwritten. Discovery scans
  use them as a further hostname source. Imports are audited.

- **Control-plane refusals show before the click.** On the control plane's
  own server:
  - Every arsenal host page shows what's refused there, generated from the
    guard's own lists: ports, services, processes, and Docker's device.
  - Isolate, Enable firewall, inline IPS and Bring interface down are
    disabled, with the guard's reason as the tooltip and a note.
  - The port, service, container, process, package, disk and quarantine
    forms say what's protected.
  - The Reanimation process list disables Pause, Resume and Signal for the
    control plane's processes.
- **Signals by PID are checked on the control plane's server.** Reanimation
  and Inquest's Kill Process look the PID up first (`ProcessDetail`) and
  refuse dockerd, containerd and its shims, MariaDB, Caddy and the abyssal
  processes. That includes SIGSTOP, which freezes them just as surely. The
  refusal is audited, and if the PID can't be identified the signal isn't
  sent. This was a documented gap: the guard alone can't know what a PID
  is.

- **Real-time Windows security events for Thanatos.** While monitoring is
  on, each connected 0.2.3+ Windows agent subscribes to the high-signal
  Event Log channels and pushes matching events within seconds, instead of
  at the next poll. New `AgentOperation::ThanatosStream`; protocol 44.
  - **Channels:** Security (log cleared, audit policy, explicit-credential
    logons, process creation, failed logons, lockouts, account, group,
    service and task creation), Sysmon 1/8/25, and Defender.
  - **How:** a supervised, long-lived PowerShell process holds an
    `EventLogWatcher` per channel. That's .NET's wrapper over `EvtSubscribe`,
    so this is real push, not polling. Each event is formatted by the same
    PowerShell the scans use (now one shared `WINDOWS_EVENT_LINE`, verified
    byte-identical to before), so a streamed event classifies exactly like a
    polled one.
  - **On the agent:** it classifies with the scans' rules and pushes only
    matches, batched once a second. It holds up to 1000 matches while
    disconnected, and restarts the subscriber with backoff if it exits.
    Channels that don't exist (no Sysmon) are skipped and reported.
  - **On the control plane:**
    - It starts streaming once per connection, and again if the C2 port
      list changes.
    - It stops streaming when monitoring is turned off.
    - A failed start isn't counted as streaming: that host keeps its fast
      poll, and the start is retried after 5 minutes.
    - A streaming host skips the fast poll; the full sweep keeps running as
      the complete record.
    - Pushed telemetry, which ingest already accepted but no agent sent, is
      now rate limited per host (30 messages a minute).
  - The Thanatos host page shows "Real-time" with the channels being
    streamed, or why it's unavailable.

- **"Update all out-of-date agents" on `/admin/hosts`.** It shows how many
  connected hosts it would update, and starts a job with a progress page
  that refreshes itself.
  - Each host goes through the same steps as its own "Update agent": the
    same permission check, audit record, version gate, no-downgrade rule,
    and control-plane download for 0.2.3+ agents. Four run at a time.
  - Each host is followed until its agent reconnects on a new connection.
    The registry now counts connections (`connection_epoch`), so this works
    even when an agent comes back on the same version number. The page
    reports the version it came back on, and says so if its protocol still
    doesn't match.
  - These hosts are listed but skipped, with the reason:
    - offline hosts;
    - agents too old to update themselves (re-deploy those);
    - GitHub-only agents already on the newest published release (nothing
      newer to install). Without this, a control plane ahead of every
      release offered the same reinstall forever.

- **Operations are gated by agent version, in one place.**
  `AgentOperation::min_protocol` records the protocol version each
  operation needs, taken from the git history: the lowest version from which
  every build has had it. Two operations need more depending on their
  fields: a shredding delete needs 39, and a control-plane self-update
  needs 43.
  - `HostConnectionRegistry::dispatch` refuses anything newer than the
    connected agent before sending it. The admin gets e.g. "this needs
    protocol 40 (agent 0.2.2 or later)... Nothing was sent", and the audit
    trail records it. Agents before 0.2.2 used to drop their connection over
    an unknown message.
  - The table has no catch-all, so a new operation doesn't compile until
    it's given a version.
  - The per-feature checks are gone: Scourge's sweep, Panopticon's neighbor
    tables, uninstall-on-remove, control-plane self-update and the CA push
    all use `supports()`.
  - Shredding now needs only an agent that can shred (protocol 39). It used
    to need an exact version match, so a 0.2.2 agent couldn't shred behind a
    0.2.3 control plane.
  - The Scourge host page says "Scourge needs agent 0.2.2 or later" and
    hides its actions for an agent that's too old. Every host page's "out
    of date" banner now says what actually happens: refused before sending,
    and "Update agent" fixes it. The old text said the agent "may disconnect
    unexpectedly" and to rebuild it from source.
  - "Update agent" on an agent too old even for that says to re-deploy,
    instead of sending it something it can't parse.

- **Agents update from the control plane, not GitHub.** "Update agent" on a
  0.2.3+ agent hands it exactly the build `/agent/<os>` serves:
  - the build in the control plane's image, for Linux;
  - for Windows, the release the control plane fetched once from GitHub,
    or one placed in its agent folder.

  So hosts without internet access can update. The control plane sends the
  file's SHA-256 over the authenticated WebSocket; the agent downloads over
  TLS pinned to the control plane's CA and refuses a mismatch. Before
  swapping, the agent runs the new binary's `--version` from where it's
  staged next to the installed one, which proves it runs on this host
  (staging there also avoids `noexec` `/tmp`). The agent refuses a build
  older than itself. Older agents keep updating from GitHub.
  `SelfUpdate` gains `from_control_plane` and `sha256`; protocol 43.

- **Agents run read-only work in parallel.** An agent used to handle one
  command at a time, so a slow PowerShell call (a big Thanatos scan) made
  every other action on that host wait or time out.
  - Operations that only read run in parallel, up to 8 at a time.
    `AgentOperation::runs_concurrently` is an explicit allowlist of 108.
  - Everything else runs alone, one at a time, in arrival order, while no
    read is running. That covers every write, and any operation not on the
    list, including future ones. So package installs, disk changes and
    firewall edits still never collide, and no read sees a half-applied
    change.
  - Pings are answered immediately, even mid-operation.
  - If the connection drops, queued work that hasn't started is dropped
    rather than run late, since the control plane has already reported the
    host disconnected.
  - The lock is shared across reconnects, so an old connection's write
    can't overlap a new connection's work.

  Needs agent 0.2.3. No protocol change, so older agents keep working,
  one command at a time.

- **CI and the release are stricter.**
  - CI shellchecks `install.sh` and `scripts/*.sh`. The `/install.sh` and
    Linux one-liners the control plane serves are shellchecked by the
    bootstrap tests, which require shellcheck in CI. `sh -n` / `bash -n`
    only parse, which is how 0.2.2's `install.sh` shipped a substitution
    that broke at the end of a real install.
  - The Windows CI job also lints test code and runs the protocol crate's
    tests on Windows.
  - The Release workflow refuses to build a tag unless CI passed on that
    exact commit. It waits for a CI run still in progress.
  - CI runs the real `install.sh` end to end (`tests/install-sh/run.sh`,
    about a second). It uses a fake `docker`, `sudo` and agent, and covers
    11 scenarios:
    - every reverse-proxy choice;
    - SMTP passwords that need quoting;
    - re-runs that must not prompt or change `.env`;
    - the legacy internal-TLS upgrade;
    - the agent on this server (installed, unavailable, failing, opted
      out);
    - option parsing, and a missing Compose plugin.

    It checks the generated `.env`, the Caddyfile, the exact agent
    arguments and the printed install commands. The 0.2.2 bad
    substitution only errored on some bash versions and silently dropped
    the MSI line on others. A line can't vanish unnoticed now.
  - `install.sh` reads the agent's credentials path from
    `ABYSSAL_AGENT_CREDENTIALS` (default `/etc/abyssal-agent/credentials.json`),
    for these tests.

## [0.2.2] - 2026-10-09

### Added

- **Removing a host uninstalls its agent.** If the agent is connected and on
  0.2.2 or later, Remove on `/admin/hosts` has it uninstall itself, purging
  its service, binary and credentials. It replies first and then
  uninstalls from a detached process: `systemd-run` on Linux, or a
  detached `cmd` on Windows that runs `msiexec /x` for an MSI install.
  Otherwise the host is still removed, and the page says why and gives the
  right command for its OS. New `AgentOperation::UninstallAgent`; protocol
  42.
- **Panopticon finds MACs, vendors and more hostnames.** Discovery's nmap
  runs inside Docker's NAT and never saw a MAC, so MAC and vendor were
  almost always blank. Now:
  - Every scan asks connected 0.2.2+ agents for their neighbor tables
    (new `AgentOperation::NeighborTable`). The control plane's own server
    sees every device the scan touched on its segment.
  - The 60-second passive refresh reads that server's table.
  - A connecting agent fills in its own device's MAC and hostname.
  - nmap's `nbstat` script adds NetBIOS names and MACs for Windows and
    Samba hosts on any subnet.
  - Vendor lookup falls back from the curated table to nmap's full IEEE
    registry (about 30k prefixes).

  See `docs/device-inventory.md`.
- **Switch ports show their names.** The SNMP poll reads `ifAlias`, the name
  given to the port on the switch, and uses it as the port's label. It
  falls back to `ifDescr` ("Slot: 0 Port: 3 Gigabit - Level") for an
  unnamed port. On the Ports page a named port shows its hardware port
  underneath. A name used on several ports gets the hardware port
  appended, so each label stays unique for device matching and NAC
  enforcement. Migration 0044.

- **The control plane monitors itself.** `install.sh` now also installs
  and enrolls an agent on the server it runs on, the way Puppet, Salt and
  Wazuh manage their own server. To skip it, pass `--no-agent`, answer
  **n**, or set `CONTROL_PLANE_AGENT=no`. The agent comes from the app
  image, so its version matches. It enrolls with a single-use token from
  the new `abyssal-arsenal control-plane enrollment-token`, trusts the CA
  from `control-plane ca-bundle`, and connects through `PUBLIC_URL` like
  every other agent, not through loopback.
  - The host is flagged `is_control_plane` (migration 0043). It gets a
    **Control plane** badge and is listed first on `/admin/hosts`, in the
    top-nav host switcher, and in every arsenal's host picker.
  - On `/admin/hosts`, **Mark as control plane** and **Not the control
    plane** (`hosts.manage`, audited as `HOST_CONTROL_PLANE_CHANGED`) set
    or clear the flag by hand.
  - **Guardrails.** `HostConnectionRegistry::dispatch` refuses operations
    that would take the control plane down, so they're never sent. Because
    it sits in `dispatch`, sweeps and Thanatos inline responses are covered
    too. The refused operations are:
    - host isolation and Scourge inline IPS;
    - closing its ports (SSH, 80, 443, `HTTP_PORT`, the `PUBLIC_URL` port,
      RADIUS, `CONTROL_PLANE_PORTS`), or turning the firewall on;
    - downing an interface;
    - stopping, restarting or disabling Docker, containerd or the agent;
    - stopping, restarting or removing `abyssal*` containers, or containers
      named only by ID;
    - signalling them by name or pattern;
    - upgrading or removing the container runtime;
    - quarantining Docker's files;
    - unmounting or reformatting the disk holding `/var/lib/docker`. That
      device is probed from the agent's `df` on each connect. If it's
      unknown, LVM or RAID, every destructive disk operation on the server
      is refused.

    The admin sees why, and the audit trail records the attempt. IDS mode
    and packet captures stay allowed. See `docs/control-plane-host.md`.
  - `docs/scourge.md` covers using that host as a network sensor with a
    switch mirror (SPAN) port.

- **Scourge (network IDS/IPS): a Suricata sensor for the Defend lifecycle.**
  A new host-agent Arsenal that answers *"what is actually happening on my
  network?"* -- the inspection point between Cadavault (harden) and Inquest
  (respond). Linux-only (Windows returns `platform_unsupported()`); installs
  Suricata via Apothecary; privilege via Apotheosis (`sudo -n`); engine
  detection prefers file probing over `PATH` like `firewall.rs`. Capabilities:
  sensor status, ruleset management (list/enable/disable/suppress SIDs,
  `suricata-update`), validate-before-apply config deploy with backup +
  rollback (the Sepulchre model), a read-only alert-inspection cache swept
  from each sensor on an interval (with a 5s live-poll option) and pruned on a
  retention timer, and bounded host-local packet capture (stop-at-N-MB; pcaps
  never cross the agent channel; delete offers shred + witness sign-off). The
  unattended sweep works from file permissions alone and surfaces a clear
  "unreadable, needs permissions" state when the EVE log isn't agent-readable.
  Alerts at/above `scourge.min_forward_severity` forward to Thanatos over the
  existing push-telemetry ingest (never writing `thanatos_events` directly).
  Two permissions (`scourge.view` / `scourge.manage`); higher-risk actions sit
  behind second-gate settings re-checked at both confirm and dispatch. The
  alert page renders cross-Arsenal "Suggested Next Steps" (Inquest to block the
  source IP, Thanatos to correlate, Postmortem to investigate, Cadavault to
  harden on scan/brute-force). See [docs/scourge.md](docs/scourge.md).
  - **Inline IPS (gated, conservative).** `scourge.ips_enabled` unlocks
    switching a sensor to NFQUEUE inline mode and setting per-SID
    `drop`/`reject` actions (`alert`/`drop`/`reject` allowlisted;
    `drop`/`reject` are type-to-confirm Destructive). Lockout protection is
    mandatory and non-negotiable: both the `iptables` `SCOURGE_IPS` chain
    (loopback, established, control-plane, and SSH ACCEPT'd before a
    `--queue-bypass` NFQUEUE target) and prepended Suricata `pass` rules always
    permit the control-plane connection and SSH, and the control-plane address
    is auto-derived the way Inquest isolation derives it -- not operator-
    editable. Mode and rule changes validate-before-reload and roll back to
    passive on any failure; a dead Suricata fails open. Agent protocol 41.

- **Scourge (network IDS/IPS) -- review fixes before merge.** Packet capture
  now stops at its size cap and keeps the *first* N MB (it was a one-file
  ring buffer that silently overwrote the start of the capture); the agent
  stops tcpdump when it rotates and drops the overflow, and capture status /
  cleanup do the same if the agent restarted mid-capture. Deleting a pcap
  offers shredding (default 3 passes) and the witness sign-off, like other
  sensitive deletions. The Scourge settings are their own section, managed
  with `scourge.manage`; Security Admin gets `scourge.view`/`.manage`, and
  Network Admin and Regular User `scourge.view`, on existing installs too
  (role defaults v3). Agent protocol 40; Scourge's migration is 0042.

- **Shred instead of delete.** Deleting a Reliquary backup, a quarantined
  file (Inquest/Thanatos) or an SSH keypair (Cryptkeeper) now takes a
  "shred passes" count, defaulting to 3 (the minimum CJIS Security Policy
  v6.0 asks for when sanitizing magnetic media by overwriting): 0 is an
  ordinary delete, 1-35 overwrites the file with random data that many times
  first. On a host whose agent can't shred yet, the field starts at 0 and
  says why. Linux hosts and the control plane
  run GNU `shred -f -n <passes> -u`; Windows (no `shred`) gets an equivalent
  overwrite-and-flush loop. A shred is all-or-nothing -- if it can't run,
  nothing is deleted -- and is never sent to an out-of-date agent, which
  would ignore it and plain-delete (needs a v0.2.2 agent). Backups on a remote
  Sepulchre connection (SFTP/SMB) can't be shredded and say so. The pass
  count is in the audit trail. As with any overwrite, SSDs, copy-on-write
  filesystems and snapshots can retain older copies.
  - **Witness sign-off**, for sanitization that must be witnessed or
    performed by authorized personnel (e.g. CJIS): every shred has a
    clearly marked "Witness sign-off" box -- the witness signs in with their
    own username and password (verified; a different, active user who holds
    the permission that deletion needs; rate-limited like the login page)
    -- plus an optional sign-off note. Optional by default; **Settings >
    Data Sanitization > Require witness sign-off** (`security.manage`)
    makes it mandatory for every shred. Each shred is recorded as
    `SANITIZATION_SIGNED_OFF` with the requester, witness, passes, target
    and note. Reliquary backup deletion moved to its own confirm page to
    hold it.

- **Something stirs after dark.** The old codes still work, some words are
  better left unsaid, and the logo doesn't like being poked. When the dead
  rise -- or are laid to rest -- you may not be alone. (`static/bats.js`, for
  the impatient; it honors `prefers-reduced-motion`.)

### Changed

- **Changing your password now confirms it.** You land on the dashboard with
  a "Password changed successfully." banner instead of back on the Account
  page with no feedback (including after the forced first-login change).
- **Panopticon's sweep target and ARP interface take comma-separated
  lists.** The active sweep scans each IP, CIDR range or hostname in turn
  (`10.0.10.0/24, 10.0.20.0/24, printer.corp.lan`; one failing doesn't stop
  the rest), and the ARP listener captures on each interface listed
  (`eth0, eth1`). Each entry is validated, and the stored value is
  normalized and de-duplicated.

- **`/admin/settings` is now per-role instead of Super Admin only.** Each
  setting is owned by the role that runs what it controls, gated by the same
  permission as the domain itself, and the page shows each admin only their
  own: Network Admin gets Panopticon's sweep, alerts, passive discovery and
  bandwidth history (`network.manage`) and the NAC enforcement switch
  (`network.nac`); Security / OPSEC Admin gets every Thanatos setting
  (`security.manage`) and Inquest host isolation (`incidents.respond`);
  System Admin gets the Apotheosis elevation window (`hosts.manage`) and
  Ossuary's high-risk storage operations (`storage.manage`). Public
  registration stays Super Admin only (`settings.manage`). Audit trail syslog
  export belongs to Security Admin (`audit.export`), so the people being
  audited can't switch off their own audit stream. Roles without any setting don't see the page
  or its nav link; `/admin/health` is unchanged (`settings.manage`).

### Fixed

- **Agents no longer disconnect over a message they don't understand.**
  Before, an agent that got an operation newer than its build dropped its
  WebSocket and reconnected. From 0.2.2 it answers with "this agent doesn't
  support this operation -- update it" and stays connected, so a future
  control plane can't knock 0.2.2+ agents offline.
- **Scourge monitoring kept pre-0.2.2 Linux agents offline.** Its sweep sent
  the new collect operation to every Linux host every few seconds. Agents
  older than Scourge dropped their connection over it, again and again. It
  now skips agents older than protocol 40; they keep their "Agent out of
  date" badge until updated.
- **"Update agent" could downgrade an agent.** An agent from the control
  plane's own bundle (SSH quick-add, `/agent/linux`, the control plane's own
  agent) is newer than the newest release until that release is published.
  Before the hourly check noticed the release, "Update agent" would have
  sent such an agent back to the older version. The control plane now
  refuses to offer an older version. From 0.2.2, the agent itself also
  refuses a self-update to an older version (the same version is still
  allowed).
- **The "Saved macro" dropdown disappeared when you had no macros, and the
  Account page never had one.** It's now always shown wherever the macro
  name / community string boxes are: Panopticon's add and edit switch forms
  (with "no saved macros yet" when empty), and the Account page's SNMP
  Community String Macros section, which lists every macro you can use --
  your own and ones shared with your role, whoever created them -- with an
  Edit button (macros you can use but didn't create say so instead).

- **Scourge inline IPS bypassed the host's own firewall.** Its netfilter
  chain sat at the top of the `filter` table with ACCEPT bypasses, and in
  `filter` an ACCEPT is final -- so enabling IPS opened SSH past firewall
  rules restricting it, kept established sessions alive through an Inquest
  isolation, and let everything Suricata allowed skip the host firewall. The
  chain now lives in the `mangle` table, where an ACCEPT only ends that table
  and every `filter` rule still applies (verified with network namespaces:
  a firewall-blocked SSH client stays blocked with IPS on). Re-enabling also
  removes a chain left in `filter` by the earlier build.
- **Scourge inline IPS silently stopped seeing IPv6.** Only `iptables` was
  hooked, and in NFQUEUE mode Suricata sees only queued packets, so IPv6 was
  neither blocked nor alerted on -- and with an IPv6 control plane nothing
  was queued at all while the UI reported IPS enabled. `ip6tables` is now
  hooked the same way; a family that can't be hooked is reported in the
  result, and if neither can be, inline mode isn't enabled.
- **Scourge "IPS Status" is a read** and now needs only `scourge.view`, in
  the host page's Read card, like the other Scourge reads.

- **Confirmation dialogs and the AAT approval toggle silently did nothing.**
  The Content-Security-Policy (`script-src 'self'`) blocks inline `onsubmit=`/
  `onchange=` handlers, so "Delete this backup permanently?" never appeared
  (one click deleted a backup), neither did the confirmations for updating an
  agent or rotating the install token, and ticking "Require approval" didn't
  save. They're now `data-confirm` / `data-autosubmit` attributes handled by
  `static/confirm.js`, and a test fails the build if any template uses inline
  JavaScript again.

- **Saved SNMP community-string macros weren't offered when adding a
  switch.** The add-switch and edit-switch forms now have a "Saved macro"
  dropdown listing your personal and role macros together; picking one is
  enough, no retyping. The server resolves and decrypts the macro itself,
  only if it's one you can see, so the secret never reaches the browser.
  This replaces the old "Load" button, which put the plaintext community
  string into the page.

- **A switch's Ports page failed with "Internal Server Error" once the
  switch had been polled.** The port admin/oper status columns are
  `TINYINT UNSIGNED` but were read as a signed integer, which the database
  driver refuses to decode; it only surfaced once a poll had stored a status.
  An audit of every other unsigned/signed column found no other instance.

- **A control plane built from `main` after a version bump broke Windows agent
  installs and "Update agent".** It asked GitHub for its own version's
  release (e.g. v0.2.2) before that release existed. Agent downloads
  (`/agent/windows`, `-exe`, `-msi`, and the Linux GitHub one-liner) and
  self-updates now use this build's version when it's published, else the
  newest published release (logged when it falls back), so anyone running
  `main` between releases can still enroll and update hosts.

- **New-account and admin password-reset emails had no link to the control
  plane.** Both now say where to sign in (`<url>/login`): `PUBLIC_URL` when
  set, otherwise the address the admin was using -- the same address the
  agent install commands use. The self-service "forgot password" email still
  links only via `PUBLIC_URL`: that request is unauthenticated, so its Host
  header can't be trusted (password-reset poisoning).
- **"Generate strong password" only said "Please fill out this field".** The
  browser enforced the form's required fields for every submit button,
  generating included; it's now exempt (`formnovalidate`) on the create-user,
  reset-password, register and setup forms, and the selected role survives
  generating a password.

- **No email was ever delivered through a port-587 server such as Office
  365.** The SMTP transport used implicit TLS (lettre's `relay()`, a TLS
  handshake on connect -- port 465's convention), while 587, this app's
  default, speaks STARTTLS; every send failed at the handshake with
  `received corrupt message of type InvalidContentType`, so password resets,
  new-account emails and email alerts silently never went out. The mode now
  follows the port (STARTTLS, or implicit TLS on 465), and the new `SMTP_TLS`
  setting (`starttls` / `tls` / `none`) overrides it. An empty
  `SMTP_USERNAME` now means an unauthenticated relay, and sends time out after
  20 s instead of stalling the request.
- **Password-reset and new-account emails were also sent to syslog and chat
  webhooks.** The dispatcher handed every message to every provider, so a
  reset token or temporary password went out over syslog (plaintext UDP), and
  to Slack/Teams when their threshold was `info`. Personal messages now go to
  email only.
- **Email failures were invisible.** Creating a user or resetting a password
  now says whether the email went out -- and if not, why (no address, email
  not configured, or the SMTP server's own error) -- so the admin knows to
  hand the temporary password over themselves. Settings has a new "Email
  (SMTP)" section (`settings.manage`) to send a test email -- a word from
  Nietzsche -- to any address and see whether it went out, or the server's
  reply when it didn't, with hints for the common Microsoft 365 failures (SMTP
  AUTH disabled, Send As, MFA); `/admin/health` shows whether email is
  configured. The startup log says what SMTP was configured with or why it
  wasn't.
- **`install.sh` mangled SMTP passwords containing `$`, `#` or quotes** by
  writing them to `.env` unquoted (Docker Compose interpolates `$`). It now
  quotes the value, and asks for the TLS mode.
- **A new release took up to 6 hours to show on the dashboard.** The update
  check now runs hourly, admins (`settings.manage`) get a "Check now"
  button next to the version, and hovering the version shows when it last
  checked (and why the check failed, if it did).

## [0.2.1] - 2026-10-08

### Added

- **Agent install token (AAT) and Windows exe/MSI installers, for
  CrowdStrike-style mass deployment.** Each control plane has one reusable
  install token, like a CrowdStrike CID: `install.sh` prints it, and
  `/admin/hosts` shows it (each view audit-logged) with Rotate and a "Require
  approval" switch (off by default). The release now ships the Windows agent
  as a bare exe and an MSI as well as the zip, also served at
  `/agent/windows-exe` and `/agent/windows-msi`:
  `abyssal-agent.exe /install /quiet /norestart SERVER=<url> AAT=<token>` or
  `msiexec /i AbyssalAgent.msi /qn SERVER=<url> AAT=<token>`, ready for a PDQ
  Deploy package. No CA fingerprint is needed: the agent has the control plane
  prove its CA with an HMAC keyed by the AAT (`GET /api/agent/ca`) before
  trusting it, which keeps working across CA rotations. Hosts enrolled with
  the AAT while approval is required wait as "Pending approval" (migration
  0041) and are refused on the agent connection until approved. An AAT
  enrollment never replaces an existing host of the same name. New agent
  options: `--aat`, `--non-interactive`, and an `uninstall` command
  (`/uninstall /quiet [PURGE=1]`), which keeps the enrollment unless purged so
  a reinstall reconnects as the same host. An enrolled agent remembers its
  control plane, so an upgrade needs no parameters. CI now builds the Windows
  agent and MSI on every push.
  - The AAT is encrypted at rest with `ENCRYPTION_KEY` (AES-256-GCM, like SNMP
    and Sepulchre secrets), so database dumps and Reliquary backups don't
    carry a usable token. A plaintext one is encrypted on the first start with
    a key; without a key it stays plaintext with a startup warning. A token
    that can't be decrypted (key changed) doesn't stop the server -- rotate it.
  - The exe install adds an Apps & features entry (uninstall string
    `abyssal-agent.exe /uninstall`), removed on uninstall; MSI installs are
    listed as the MSI only, and `/uninstall` refuses to remove an MSI install
    out from under Windows Installer.
  - Linux: the AAT card offers a one-liner that downloads the control plane's
    version of the agent from the GitHub release (publicly trusted HTTPS) and
    installs it, alongside the offline "agent already on the host" command.

### Changed

- **Built-in roles re-examined for least privilege.** Two new permissions:
  `hosts.enroll` (single-use enrollment tokens and Panopticon's "Add hosts",
  split from `hosts.manage`, which keeps removal/revocation, reusable
  deployment tokens, the install token and approvals) and `network.nac`
  (NAC enforcement, policy rules and RADIUS, split from `network.manage`,
  since it can take any device off the network). Existing installs are
  updated once at startup: every role, custom ones included, that held
  `hosts.manage` / `network.manage` also gets the new permission, and the
  built-in roles get these changes, leaving any other customization alone:
  - **Network Admin**: + `network.scan` (discovery scans and switch polls,
    previously impossible for it), `hosts.view`, `hosts.enroll` (add hosts
    through Panopticon), `hosts.elevate`; keeps `network.nac`.
  - **System Admin**: + Sepulchre (`storage_connections.view/.manage`, the
    storage connectivity Reliquary backs up to) and `hosts.elevate`; loses
    `users.view` (the control plane's own login accounts aren't systems
    work). Managing Sepulchre key material still also needs
    `security.manage`.
  - **Security / OPSEC Admin**: + read-only `systems.view`, `network.view`
    and `host_users.view` for investigations, `hosts.view`, `hosts.elevate`.
  - **Regular User**: + `hosts.view` (the read-only host list).
  - `hosts.elevate` still requires the host's sudo password, and is only
    needed for agents running unprivileged.
  - `/admin/hosts` now shows each action only to roles that can use it.

### Fixed

- **A read-only role could read any file on a managed host.** Cryptkeeper's
  "View File" (full contents of an arbitrary path, read by an agent that
  usually runs as root -- `/etc/shadow`, private keys) required only
  `security.view`, which Regular User holds. It now requires
  `security.manage`, and the form is hidden without it.
- **Resurrection was shown to the wrong roles.** It was gated on
  `backups.view` while every page in it requires `systems.view` (it restores
  failed services, which is systems work); it now uses `systems.view`.
- **The Windows install script failed with `Exception calling ".ctor" with
  "1" argument(s): "The system cannot find the path specified."`** PowerShell
  unrolled the downloaded CA's `byte[]` when the helper returned it, and
  `X509Certificate2` then read the resulting `object[]` as a file path.
  `install.ps1` now returns it intact and casts it explicitly.
- **The Windows service stopped immediately after install (`sc query`:
  `STOPPED`, `WIN32_EXIT_CODE 1067`).** The service parsed the SCM's *start
  parameters* (just the service name) as its command line instead of the
  registered `run --control-plane-url ...` one; clap rejected
  `abyssal-agent abyssal-agent` by exiting the process before it ever
  reported to the SCM. It now parses its real command line, never lets clap
  exit, reports a setup failure as a service-specific exit code, and logs to
  `C:\ProgramData\abyssal-agent\agent.log` (a service has no console).

## [0.2.0] - 2026-10-08 

> **Action needed for internal (self-signed) installs.** Pull and re-run
> `./install.sh` once: it moves the install onto the new web-managed private
> CA (the app creates it on its next start) and updates the Caddyfile.
> Every machine that trusted the old self-signed certificate must then trust
> the **new CA** -- the agent commands on `/admin/hosts` do that
> automatically; for GPO/browsers download it from `/ca.crt`. Existing
> agents need re-installing with the new command (they couldn't connect to
> the old certificate anyway). Agents report protocol version 38, so older
> builds show "Agent out of date". Let's Encrypt and own-proxy installs are
> unaffected.

### Added

- **5-second live-updates refresh option.** The dashboard family's "Live
  updates" control (and every arsenal page that reuses the shared
  `live_updates_control`/`refresh_head` macros) now offers **5s** alongside
  Off/15s/30s/60s. The 5s cadence only applies with the opt-in htmx partial
  refresh on; in the no-JavaScript `<meta refresh>` fallback a 5s selection is
  clamped up to 15s, since a full-page reload every 5 seconds is jarring (the
  option is labelled accordingly). The allowed set stays enforced server-side
  (`dashboard_prefs::REFRESH_CHOICES`), so a hand-edited cookie or out-of-set form
  value still falls back to off.
- **Thanatos Windows EDR/SIEM depth, phase 1 (telemetry breadth, process
  ancestry & MITRE ATT&CK).** A broad deepening of what the Windows security
  scan detects, with every finding now tagged to an ATT&CK technique:
  - **MITRE ATT&CK mapping.** Each finding that maps to a technique records the
    technique ID (new `technique` column on `thanatos_events`, migration 0034),
    shown as a badge in the Thanatos dashboard and per-host views that links to
    the technique on attack.mitre.org. The rule-to-technique map lives
    control-plane-side (`thanatos_ops::technique_for`), so techniques can be
    refined without rebuilding agents; findings with no mapped technique (health
    /reliability events) simply show none.
  - **Credential-theft detection: LSASS memory access** (Sysmon event 10,
    T1003.001) -- a dedicated, tightly-scoped query flags handles opened to
    `lsass.exe` with memory-reading access masks (the Mimikatz-style signal),
    naming the accessing process; benign process-access is never collected.
  - **Process ancestry** (T1059) -- flags suspicious parent->child chains from a
    live process snapshot: an Office app or browser spawning a shell/script
    host/LOLBin, or a service host (WMI) spawning a command shell, with the
    specific chain named.
  - **Command-line LOLBin detection** (multi-substring rules, case-insensitive):
    ingress tool transfer via `certutil`/`bitsadmin` (T1105), proxied execution
    via `mshta`/`regsvr32`/`rundll32` (T1218), shadow-copy/backup deletion
    (`vssadmin`/`wmic`/`wbadmin`/`bcdedit`, T1490 -- a ransomware precursor),
    event-log clearing via `wevtutil` (T1070.001), Run-key persistence via
    `reg.exe` (T1547.001), and local-account creation via `net.exe` (T1136.001).
  - **Known command-and-control named pipes** (Sysmon 17/18, T1071) -- default
    pipe-name patterns from offensive C2 frameworks.
  - **Host posture expansion** -- WDigest cleartext credential caching
    (T1003.001), Credential Guard not running (T1003), SMB signing not required
    (T1557), LLMNR enabled (T1557.001), PowerShell v2 engine present (T1059.001),
    and BitLocker off, alongside the existing SMBv1/UAC/RDP-NLA/RunAsPPL checks.
  - **Persistence surfaces** added to the file-integrity watch-list: Startup
    folders (all-users + per-user), LSA Security/Authentication/Notification
    packages, and netsh helper DLLs -- plus (from the preceding quick-win pass)
    per-user `Run`/`RunOnce` keys of every loaded user hive.
  No protocol or wire-format change: the richer detections produce more of the
  same classified-line shape, and techniques are annotated on ingest.
- **Thanatos SIEM store: investigation console & retention (phase 3).** The
  event store graduates from per-host lists to a searchable SIEM:
  - **Investigation console** (Thanatos &rarr; Search, `/arsenals/thanatos/search`,
    `security.view`) -- a cross-host, faceted search over every stored event:
    free-text over the finding detail/label (pivot on a source IP, username,
    process or pipe name), plus filters by host, severity, source, ATT&CK
    technique and date range, paginated, with the same acknowledge/resolve/
    suppress lifecycle actions the per-host page has. Builds on the technique
    column added in phase 1.
  - **Retention policy** -- a background job (every 6 h) prunes events older than
    `THANATOS_EVENT_RETENTION_DAYS` (Settings &rarr; Thanatos event retention,
    default 90 days; `0` keeps everything), so `thanatos_events` no longer grows
    unbounded. Pruning is strictly by age, independent of the detection sweep.
  New repo queries (`search_events`/`count_events`/`distinct_sources`/
  `distinct_techniques`/`prune_older_than`); a `technique` index already backs
  the technique filter (migration 0034).
- **Thanatos response & tuning: suppression/allowlist rules + inline response
  (phase 4) -- closing the EDR "R" loop.**
  - **Suppression & allowlist rules** (Thanatos &rarr; Suppression & allowlist
    rules, `security.manage`). A rule drops a matching finding at ingest (never
    stored, never alerted) -- silence a noisy-but-benign finding class (match by
    source/label/technique/host) or allowlist a known-good indicator (match by
    text: a monitoring host's IP, a service account). Criteria are ANDed; a blank
    field is a wildcard; rules can expire. Text is matched on **whole-token**
    boundaries, not as a raw substring, so an allowlisted `10.0.0.5` can't be
    satisfied by an attacker embedding it in `210.0.0.59` or arbitrary log text
    (a detection-evasion bypass); a suppressed `authorized_keys` change also
    skips its auto-quarantine response. Migration 0035; new `SuppressionRule`
    type + repo.
  - **Inline response.** Thanatos findings and host views now deep-link an
    operator (with `incidents.respond`) straight into the existing Inquest
    response toolkit for that host -- a "Respond" link to the host's response
    console and a one-click "Isolate host" to its confirm page -- so detection
    pivots to response in one click instead of manual cross-navigation, reusing
    Inquest's existing RBAC, type-to-confirm and audit. (Windows process
    termination already works via `SendSignal{KILL}` &rarr; `Stop-Process -Force`,
    surfaced in Inquest's kill-process action; no new operation was needed.)
- **Thanatos alerting channels + threat intel (phase 5).**
  - **Chat / webhook notifications.** New Slack, Microsoft Teams, and generic
    JSON webhook notification providers, alongside the existing SMTP and syslog.
    Configured by environment variable (`SLACK_WEBHOOK_URL`, `TEAMS_WEBHOOK_URL`,
    `WEBHOOK_URL`), each with an optional **minimum severity**
    (`*_MIN_SEVERITY`, default `warning`) so the per-finding firehose doesn't
    flood a channel -- set `critical` for alerts only. A finding at/above the
    threshold is posted to the channel; below it is a silent no-op. (Notification
    `Severity` gained a `rank()`/`parse()` for the gate.)
  - **Threat-intel IOC matching** (Thanatos &rarr; Threat-intel IOCs,
    `security.manage`). Import indicators -- IPs, domains, file hashes -- by
    pasting a list; a stored finding whose text contains one (matched on whole
    tokens: a domain also matches its subdomains, an IP/hash matches exactly)
    raises a dedicated high-signal `ioc` finding at the indicator's configured
    severity, which then alerts through the channels above. Matches run over
    classified findings and FIM hashes at ingest. Migration 0036; new
    `Ioc`/`IocType` core types + repo.
- **Thanatos low-latency fast sweep (phase 6, Option A) + real-time push
  scaffold.**
  - **Fast "act-now" sweep.** An optional short-interval sweep
    (`THANATOS_FAST_SWEEP_SECONDS`, Settings &rarr; Thanatos correlation & sweep
    tuning; `0` = off by default, else 5-60s) polls every connected host for
    only a small curated set of high-signal events -- ransomware/LOLBin command
    lines, log clearing (1102), audit-policy change (4719), lateral logon
    (4648), process injection/tampering (Sysmon 8/25), Defender off (5001), and
    on Linux running-process command lines -- to cut detection latency between
    the 60s full sweeps. It's best-effort and offset-free (never touches the
    full sweep's high-water marks), flows through the same ingest/suppression/
    IOC/correlation/alert path, and content-hash dedup collapses the overlap.
    Adds `ScanSecurityEvents.fast_only` (protocol version 38).
  - **Real-time push scaffold (Option B).** The protocol and control plane now
    carry an agent-initiated `AgentMessage::Telemetry` frame that lands in the
    same ingest path as a poll; the agent does not yet produce it, so enabling
    true sub-second push later is purely agent-side work (a Windows
    `EvtSubscribe`/ETW or Linux auditd/eBPF producer) with no control-plane
    re-architecture.
- **Panopticon NAC phase 1: rogue-device awareness.** Panopticon's discovery
  already emitted audit-log events for a new device or a reappearing untrusted
  one, but nothing acted on them. Now, when enabled (Settings &rarr; Panopticon
  rogue-device alerts; off by default, with a recipient list), a sighting pushes
  a notification through the same dispatcher Thanatos uses
  (email/syslog/Slack/Teams/webhook): a **genuinely new device** (a MAC never
  seen before -- a known device merely picking up a new DHCP IP does **not**
  alert) at warning severity, or an **Untrusted device reappearing** after going
  stale at critical. The alert carries the device's IP/MAC/vendor/hostname/subnet
  and switch-port location when known. Fires from every discovery path (active
  sweep, passive neighbor refresh, ARP, mDNS); the on-demand operator scan stays
  quiet (the operator is already watching). Audit events are unchanged and fire
  regardless of the toggle. No protocol/agent change -- entirely control-plane.
  (New `panopticon.rogue_alert_enabled`/`_recipients` settings; `TrustState`
  remains the manual review/approval label. Enforcement -- SNMP SET port disable
  / VLAN quarantine -- is a later NAC phase, deliberately not part of this
  awareness-only step.)
- **Panopticon NAC phase 2: switch port-state visibility.** The SNMP poll now
  also reads (read-only) each port's operational state (`ifOperStatus` -- is a
  link live right now), administrative state (`ifAdminStatus` -- whether a human
  has shut the port), and negotiated link speed (`ifHighSpeed`, falling back to
  `ifSpeed`), all from the same session that already walks BRIDGE-MIB and the
  octet counters -- no extra poll cadence. The per-switch page (renamed from
  "Bandwidth" to "Ports") now shows each port's status/admin/speed alongside its
  throughput, plus the devices the last poll mapped behind it (with their trust
  badge), so an admin can see at a glance which ports are up, down, or
  administratively disabled and what's plugged into each. Knowing a port's
  current admin state is also the baseline a later enforcement phase needs before
  it could safely toggle a port, which is why this lands first. All read-only --
  no SNMP SET is ever issued; no protocol/agent change -- entirely control-plane.
  (Status codes are stored raw and mapped to labels by new
  `abyssal_core::IfAdminStatus`/`IfOperStatus`; a non-standard code is shown
  verbatim rather than rejected. Migration `0037_panopticon_port_status.sql`.)
- **Panopticon NAC phase 3: SNMP-SET enforcement (port disable / VLAN
  quarantine).** The first Panopticon feature that *writes* to live network
  gear: an operator can disable a switch port (SNMP SET `ifAdminStatus` = down)
  or quarantine it onto an isolation VLAN (Q-BRIDGE `dot1qPvid` + static
  egress/untagged port maps) straight from the per-switch Ports page. Every write
  is gated three ways -- a global kill-switch (**off by default**), a per-switch
  opt-in, and the operator's `network.manage` permission -- and funnels through a
  single orchestration layer so none of those gates can be bypassed. Before
  applying, a confirm page shows the **exact SNMP write** that will be issued (a
  dry-run preview) and the devices currently behind the port (the blast radius).
  Each action snapshots the port's prior state (admin status / PVID) so a revert
  restores it exactly, and carries a configurable **auto-revert timeout** -- a
  background sweep restores the port automatically when it expires unless the
  operator made the action permanent, so a forgotten quarantine self-heals. A
  revert that fails is marked and retried until the port is confirmed back in
  service; turning the global switch off never strands a port (reverts ignore it).
  Every apply/release is written to the audit log (`NETWORK_PORT_ENFORCED` /
  `NETWORK_PORT_RELEASED`, operator- or auto-attributed), and a new enforcement
  dashboard (`/arsenals/panopticon/enforcement`) lists in-effect actions and
  history with release / make-permanent controls. The SNMP layer checks each
  SET's response `error-status`, so a switch refusing a write (read-only
  community, noAccess) surfaces as a clear error rather than a silent no-op.
  VLAN-quarantine's Q-BRIDGE writes are vendor-dependent; a switch that refuses
  any step records the action as failed with an explanatory message. No
  protocol/agent change -- entirely control-plane. (New settings
  `panopticon.enforcement_enabled` / `panopticon.quarantine_vlan` /
  `panopticon.enforcement_revert_minutes`, per-switch `enforcement_enabled`, core
  `EnforcementAction`/`EnforcementKind`/`EnforcementState`, migration
  `0038_panopticon_enforcement.sql`, and a `panopticon_enforcement_revert`
  background task.)
- **Panopticon NAC phase 4: auto-enforcement policy engine.** Enforcement can
  now fire *without a human in the loop*, driven by an ordered list of policy
  rules (`/arsenals/panopticon/policy`). Each rule pairs a **trigger** -- a
  device is `Untrusted`, or newly-appeared and still unclassified (`new/unknown`,
  bounded to a configurable first-seen window) -- with an **action** (quarantine
  or disable) and optional **scope** filters (subnet / switch / device type),
  evaluated in priority order with first-match-wins; rules are reorderable and
  individually enable/disable-able. A decoupled background sweep (every ~2 min)
  looks at every device the SNMP poll has located behind a port and acts on
  matches, rather than hooking the discovery hot path. Safety composes strictly
  on top of phase 3: the engine has a three-way **mode** -- `off` (default),
  `simulate` (logs would-be actions to the server log, writes nothing -- the
  recommended way to watch a policy before arming it), and `active` (applies for
  real) -- and even in `active` every write still passes the M3 gates (global
  kill-switch, per-switch opt-in, a resolvable port). An already-enforced port is
  never re-enforced, and a **cooldown** after any action on a port (including a
  manual release) stops the engine instantly re-applying something an operator
  just released. Policy actions auto-revert, are audited, and appear on the
  enforcement dashboard exactly like manual ones, attributed to the rule that
  fired. No protocol/agent change -- entirely control-plane. (New
  `PolicyRule`/`PolicyTrigger`/`PolicyMode` in core, settings
  `panopticon.auto_enforce_mode` / `_new_window_minutes` / `_cooldown_minutes`,
  migration `0039_panopticon_policy_rules.sql`, and a `panopticon_policy_sweep`
  background task.)
- **Panopticon NAC phase 5: embedded RADIUS server (802.1X MAB + dynamic VLAN).**
  Panopticon can now be the network's access-control *decision point*, not just
  act after the fact. A built-in RADIUS server (UDP 1812 auth + 1813 accounting,
  off by default) answers MAC Auth Bypass requests: a **Trusted** device gets
  Access-Accept (optionally onto a trusted VLAN), an **Untrusted** device is
  rejected or quarantined onto the isolation VLAN (RFC 3580 tunnel attributes),
  and an unknown/unclassified device follows a configurable action -- default
  **accept** (so turning RADIUS on gives identity/accounting visibility without
  locking anyone out; tighten to guest-VLAN or reject once the fleet is
  classified). Accounting packets populate a sessions view -- the "who
  authenticated where" (MAC / identity / NAS / port / since) that gives the
  inventory richer identity. NAS clients (switches/APs) are managed with
  per-client shared secrets stored encrypted at rest; the server matches a NAS by
  IP or CIDR. The RADIUS wire codec is a small, directly-tested implementation of
  the needed subset (RFC 2865/2866, RFC 3579 Message-Authenticator, RFC 3580 VLAN
  attributes): every response is signed with the Response Authenticator, and a
  request's Message-Authenticator / accounting authenticator is verified against
  the shared secret, so a wrong-secret NAS is rejected rather than trusted. Scope
  is **MAB only**: there is no RADIUS credential store, so a request carrying a
  password (User-Password/CHAP-Password) or `EAP-Message` is *rejected* rather
  than authorized on its MAC alone (authorizing a credentialed request without
  verifying the credential would be an auth bypass), and a request must present a
  consistent, identifiable MAC (User-Name, if a MAC, must match Calling-Station-Id)
  -- full user auth (PAP against a store, or EAP-TLS/PEAP) belongs with a
  dedicated stack like FreeRADIUS. Admin UI at
  `/arsenals/panopticon/radius`. No protocol/agent change -- entirely
  control-plane. (New `RadiusClient`/`RadiusSession` in core, a batch of
  `panopticon.radius_*` settings, migration `0040_panopticon_radius.sql`, and the
  `md-5`/`hmac` dependencies for the two keyed hashes.)

### Fixed

- **Every agent install path failed with `error: unexpected argument
  '--ca-cert' found`.** `GET /agent/linux` and Panopticon's SSH deploy both
  handed out the last *published* release agent, which predates
  `--ca-cert`/`--ca-fingerprint`, while the install commands came from the
  newer control plane. The Docker image now builds the Linux agent from the
  same source and `/agent/linux` serves that build first (an operator-placed
  `abyssal-agent-linux.tar.gz` in the dist dir still wins). The SSH deploy
  now downloads from the control plane's `/agent/linux`, pinned to its CA,
  instead of GitHub, so targets need no internet access either.
- **A failed SSH-deploy install was reported as "succeeded, but the agent
  never connected back".** The remote command's exit status was the trailing
  cleanup's (`rm`, always 0); it's now the install's own.
- **Running `abyssal-agent` interactively against an internal-CA control
  plane failed with `invalid peer certificate: UnknownIssuer`.** Interactive
  setup now asks for the CA fingerprint from `/admin/hosts` (blank skips it,
  for a publicly trusted certificate), then fetches `/ca.crt` and pins it
  only if the fingerprint matches.
- **Agents couldn't enroll against an internal (self-signed) control plane:
  `invalid peer certificate: Other(OtherError(CaUsedAsEndEntity))`.** Root
  cause: `install.sh` generated its certificate with `openssl req -x509`,
  which marks it `basicConstraints: CA:TRUE`, and Caddy served that CA
  certificate as the TLS server certificate. Windows SChannel (browsers,
  `Invoke-WebRequest`) tolerates that, so importing the cert looked like it
  worked; rustls/webpki -- the agent's TLS stack -- correctly refuses a CA
  certificate in the end-entity position. The control plane now runs a small
  private CA (`CA:TRUE, pathlen:0`, name-constrained to its own addresses,
  10 years, ECDSA P-256) and serves a certificate issued by it (`CA:FALSE`,
  `serverAuth`, SANs = the addresses, 825 days) -- see "Web-managed internal
  TLS" below.
- **The Windows manual-install command didn't run** (`.\$a\abyssal-agent.exe`
  is not something PowerShell expands as a command path: "term is not
  recognized"). It now calls the exe with `&`, and finds it whether the zip
  extracts into a folder or flat.
- **Installer failures were invisible under RMM tools** (PDQ, Intune, SYSTEM
  account): truncated output, no exit code. The agent and both bootstrap
  scripts now print `ERROR:`/`HINT:` on stdout and exit with distinct codes
  (certificate untrusted / CA used as leaf / name mismatch / fingerprint
  mismatch / token rejected / unreachable / service registration -- see
  `crates/agent/README.md`). The agent's enrollment error now includes the
  control plane's explanation instead of a bare status.
- The Linux internal-CA one-liner no longer reports success when a download
  fails partway (`curl | sh` with an empty script exits 0).

### Added

- **Web-managed internal TLS** (`/admin/health/tls`, summarized on
  `/admin/health`). For installs with no public domain, the app owns the
  private CA and Caddy's server certificate (new `abyssal-internal-ca`
  crate); `install.sh` only records the address(es)
  (`INTERNAL_TLS_ADDRESSES`) and the app creates everything on first start,
  before Caddy starts. After that, nothing on the server needs touching:
  - the server certificate **renews automatically** 30 days before expiry
    (background task, every 6 h) and Caddy loads it live through its admin
    API on a Unix socket shared only by the two containers -- no restart, no
    re-trust; *Renew now* / *Reload Caddy* buttons too;
  - **changing addresses or rotating the CA** is two-phase: a pending CA is
    pushed with the current one to every connected agent (new protocol
    operation `UpdateTrustedCa`, also sent on every agent connect), the page
    shows which agents confirm it and offers it for download (GPO,
    browsers), then *Activate* switches the server over;
  - self-monitoring alerts when renewal is failing or the CA nears expiry;
  - every action is audited; `docker compose exec app /app/abyssal-arsenal
    tls status|renew|reload|ensure` is the break-glass CLI.
  Storage moved to Docker volumes owned by the app (`abyssal_tls_ca`, app
  only -- it holds the CA key; `abyssal_tls_server`, read-only in Caddy;
  `abyssal_caddy_admin`). Caddy now waits for the app to be healthy.
- **No-manual-step bootstrap against an internal CA.** The control plane
  serves its CA certificate (public half only) at `/ca.crt` / `/ca.pem`, and
  every command `/admin/hosts` generates -- single-use, deployment-token,
  Linux and Windows -- embeds the CA's SHA-256 fingerprint: it fetches the
  CA without trusting the connection, refuses to continue on a mismatch,
  then trusts it and installs. One command on a fresh machine; nothing to
  copy, rename, or import first.
- **Agent `--ca-cert` / `--ca-fingerprint`.** The agent trusts an
  operator-supplied CA in addition to the OS store for enrollment and the
  control-channel WebSocket (including reconnects), using one shared rustls
  configuration. `install` persists it next to the credentials and in the
  service definition, and the control plane keeps it current
  (`UpdateTrustedCa`); the agent re-reads it on every reconnect. Never
  auto-discovered from disk; certificate validation is never relaxed.
  Self-update downloads (from GitHub) deliberately use only the OS store, so
  the control plane's CA can never vouch for the agent's next binary.
- **`install.ps1`**: `-CaFingerprint`, `-Uninstall`, `-RemoveTrust`,
  `-ExitCode` (exit with the documented codes, for RMM tools),
  `-EnrollmentTokenFile` / `$env:ABYSSAL_ENROLLMENT_TOKEN`; the token is
  passed to the agent by environment variable and redacted from output.
  **`install.sh`**: `--ca-cert`, `--ca-fingerprint`, `--trust-system`,
  `--remove-trust`, `--uninstall`, `--enrollment-token-file` /
  `ABYSSAL_ENROLLMENT_TOKEN`.
- **Unattended Windows deployment script** on `/admin/hosts` for PDQ /
  Intune / GPO running as SYSTEM: no dependence on the working directory or
  an interactive session, token kept off the command line, non-zero exit on
  failure. It's now the primary command for Windows deployment tokens.
- SSH deploy hands the control plane's CA bundle to the agent
  (`--ca-cert`) as part of the remote install.
- `PUBLIC_CA_FILE`: an operator with their own proxy and their own internal
  CA can publish it at `/ca.crt` and get the same pinned install commands.
- Tests: the internal CA (constraints, SANs, renewal/rotation lifecycle,
  OpenSSL cross-check of the chain and extensions); agent tests that
  complete a real TLS handshake with the agent's own rustls client against
  those certificates trusting only the CA -- IP, FQDN, both, and an
  old+new rotation bundle -- and show the old installer's cert failing with
  `CaUsedAsEndEntity`; pushed CA bundles (atomic replace, key refused); the
  served `install.ps1` and every generated Windows command through the
  PowerShell parser and PSScriptAnalyzer.

### Added

- **Control plane serves the agent binary (self-contained / air-gapped
  rollout).** Hosts now download the agent from this control plane
  (`/agent/windows`, `/agent/linux`) rather than from GitHub, so an internal or
  air-gapped network only needs to reach the control plane -- and the control
  plane can distribute an agent build newer than the latest public release.
  Served from a volume an operator populates with a built archive (installer
  finds the binary anywhere inside it); if the volume is empty, the control plane
  fetches the matching release from GitHub once and caches it. The bootstrap
  one-liners and the deployment-token command both use this path.
- **Reusable deployment tokens for mass agent rollout (Wazuh/PDQ-style).**
  Alongside the existing single-use, short-lived enrollment token, `/admin/hosts`
  can now mint a **reusable deployment token** with a chosen OS, lifetime, and
  label. It generates a single install command to drop into PDQ Deploy, a GPO
  startup script, or Intune; every machine that runs it enrolls automatically
  under its own hostname, until the token expires or is revoked. Active
  deployment tokens are listed with their host-enrollment counts and a revoke
  button. (New `host_enrollment_tokens` columns; the single-use path is
  unchanged.)
- **Panopticon "Add Host" now covers Windows, not just Linux/SSH.** The
  post-scan picker and the Device Inventory's "Quick add" gained a target-OS
  selector. Linux is unchanged (pushed to over SSH). Choosing Windows -- which
  has no SSH to push over -- mints a reusable deployment token and shows a
  ready-to-run install command (interactive, plus an unattended variant for PDQ
  Deploy / Intune / GPO) that downloads the agent from the control plane, trusts
  its CA by pinned fingerprint, and enrolls; each machine registers
  automatically under its own hostname. The bulk picker lets you add several at
  once; "Quick add" adds one at a time (its OS choice now persists across the
  picker's "select all"/"none" refresh).

### Changed

- **Agent TLS now validates against the OS trust store (native roots)** instead
  of a bundled CA list, for both the enrollment request and the WebSocket
  control channel. This lets the agent connect to a control plane behind an
  internal CA or a self-signed certificate once that certificate is trusted on
  the host (e.g. imported via Group Policy / `update-ca-certificates`) -- the
  on-prem/internal case; publicly-trusted certificates (Let's Encrypt) keep
  working via the OS's own public roots. Previously an internal/self-signed
  control plane could not be enrolled against at all. **Agents must be rebuilt
  to pick this up.**

### Added

- **Haruspex: Active Directory DNS & domain-controller health diagnostics (new
  arsenal).** A new Observe-category arsenal for Windows domain controllers that
  runs the classic AD health toolchain on demand through the agent and returns a
  sectioned report in the UI. Two read-only reports against a given domain FQDN:
  an **AD DNS check** (`dcdiag /test:dns`, a domain lookup, and the
  `_ldap._tcp.dc._msdcs.<domain>` SRV lookup) and an **AD health check**
  (`dcdiag /v`, `repadmin /replsummary` + `/showrepl`, `nltest /dsgetdc` +
  `/dclist`, `ipconfig /all`, time status, the core AD services, and the
  SYSVOL/NETLOGON shares). The domain FQDN is validated control-plane-side and
  again on the agent; a tool that isn't present (i.e. the host isn't a DC)
  becomes a note in its section rather than failing the report. Adds the
  `AdDnsReport` / `AdHealthReport` operations (protocol version 35); Windows-only
  (a clean "not supported on this platform" elsewhere).
- **Thanatos on Windows: log-offset tracking + high-volume event streams.** The
  Windows scan no longer re-reads a fixed 200-event window each sweep. The
  control plane now stores a per-host, per-channel Event Log high-water mark
  (`EventRecordID`) and hands it back to each scan, so the agent reads only
  events *newer* than it last saw -- via a server-side `FilterXml`
  `EventRecordID > offset` query -- with a first-scan bounded baseline and a
  per-scan safety cap. No burst is lost between sweeps and nothing is
  re-processed. That makes the high-volume streams affordable, so the scan now
  also covers native **4688 process creation** and, where Sysmon is deployed,
  **Sysmon process creation (event 1)** -- both classified only by the shared
  LOLBin/obfuscation command-line rules (the "specific signal, not the whole
  category" approach), never a blanket per-event finding. Adds a
  `channel_offsets` field to the `ScanSecurityEvents` operation (protocol
  version 34) and a `thanatos_windows_log_offsets` table; the Unix scan ignores
  it (Linux tails by log position, not record id).
- **Thanatos: Sysmon (Windows), host posture, and Linux persistence parity.**
  When Sysmon is deployed on a Windows host, Thanatos now ingests its
  low-volume/high-signal events (process injection, process tampering) -- opt-in,
  nothing assumed if Sysmon is absent. Windows hosts also get host-posture
  findings (SMBv1 enabled, UAC disabled, RDP without Network Level
  Authentication, LSASS not running protected). On Linux, the file-integrity
  watch list gains the persistence-sensitive files it was missing
  (`/etc/ld.so.preload`, `/etc/crontab`, `/etc/rc.local`, root and system shell
  rc files), so tampering or a rootkit preload appearing raises a finding.
  (Per-channel log-offset tracking, 4688 process-creation auditing, and the
  high-volume Kerberos/Sysmon streams are a documented follow-up.)
- **Thanatos on Windows: persistence, config-drift & posture detection.** The
  Windows Thanatos scan now baselines and change-alerts on the persistence and
  configuration surfaces a real EDR watches: service configuration (binary path,
  start mode, account), scheduled tasks, WMI event-subscription persistence,
  firewall profile state, machine-wide autorun locations beyond Run keys
  (Winlogon, Image File Execution Options, AppInit_DLLs), and Windows Defender
  exclusions -- all via the existing file-integrity hash-diff mechanism, so a
  change from a host's baseline raises a finding. It also emits direct findings
  for unquoted service paths and for Defender protection being off/tampered or
  its signatures stale.
- **Thanatos on Windows: auth fidelity & correlation parity.** The scan now
  covers the account-lifecycle and Kerberos-preauth event IDs the earlier set
  was missing (4722/4725/4726/4738/4728/4756/4733/4757/4771), and each Windows
  logon event now carries explicit source-IP and account fields extracted from
  the event (surviving the message-length cap). With that, the control plane's
  account-targeting correlation and the auto-disable-account response -- which
  were effectively Linux-only because the username couldn't be parsed from a
  Windows event -- now fire for Windows hosts too.
- **Windows agent: cross-platform telemetry foundation.** The core
  observability operations now have real Windows implementations instead of
  erroring on Linux-only shell-outs, so a Windows host reports genuine data on
  the fleet dashboard and in Mortiscope: `SystemInfo` (OS/version/uptime via
  CIM), `ResourceUsage` (memory + fixed-disk summary), `LoggedInUsers`
  (`query user`), `ListeningPorts` (`Get-NetTCPConnection`/`Get-NetUDPEndpoint`),
  `RecentAuthLog` (Security-log logon/failed-logon events), and the Mortiscope
  metric feeds `CpuUtilization`, `MemoryDetail`, and `DiskSpaceCritical` -- each
  emitting output the existing control-plane parsers read unchanged, so per-host
  CPU / memory / disk meters and sparklines populate for Windows hosts with no
  control-plane change. `LoadAverage` (a Unix concept) now returns a clean "not
  supported on this platform" rather than a fabricated value or a raw error,
  via a shared helper that later milestones reuse. No new protocol operations. The server running Abyssal
  Arsenal now watches, alerts on, and diagnoses itself. Real health endpoints:
  `/healthz` (liveness -- always 200 while serving, even mid-restore) and
  `/readyz` (readiness -- database reachable, migrations clean, not
  mid-restore; 200/503 with a compact component report), both unauthenticated
  for external monitors and load balancers. Every background sweep now records
  a liveness beat, so a stalled or panicked task becomes visible instead of
  failing silently. A new **Control-plane health** admin page (`/admin/health`,
  `SettingsManage`) shows readiness, per-task freshness/last-error, preflight/DR
  advisories (encryption key, public URL, cookie security, notification
  providers, backup destination writability and recency), and a self-monitoring
  config form. The control plane's own CPU/memory/disk are now kept as history
  (trend sparklines on the Control Plane card), and an opt-in self-monitor can
  alert -- through the existing notification providers -- on sustained resource
  pressure, a stalled background task, or overdue backups, firing once on the
  way into a bad state and clearing on recovery. No JavaScript required; all
  self-monitoring is off by default.
- **Dashboard: opt-in live updates (auto-refresh + optional htmx).** The
  dashboard, fleet, and activity views gained a per-browser "Live updates"
  control to pick an auto-refresh interval (off / 15s / 30s / 60s), stored as a
  cookie like the theme and selected-host preferences. By default this drives a
  plain `<meta http-equiv="refresh">` that reloads the current URL (query string
  preserved) -- **no JavaScript required**. A "Partial updates" checkbox
  additionally opts into a **vendored copy of htmx** (served same-origin, never
  a CDN) that polls per-section fragment endpoints and swaps just the changed
  region instead of reloading the whole page. New fragment routes
  `/dashboard/fragments/{control-plane,overview,hosts,activity}` render the same
  partials the full pages embed, enforce the same permission checks, carry the
  current filter/sort/page, and read only cached data -- never a live agent
  dispatch. Everything stays off by default and degrades cleanly to full-page
  reloads (or nothing) when JS is blocked. Documented in ARCHITECTURE.md.
- **Dashboard: activity feed.** A new Activity view (`/dashboard/activity`,
  reached from the dashboard's Recent activity card) shows the audit history
  grouped by day (Today / Yesterday / date, in the viewer's timezone), newest
  first, with numbered pagination. A **Show/Hide system events** toggle filters
  out background-job rows (those with no human actor) so the feed can focus on
  what people did; routine reads are always excluded. Filtering happens in SQL
  so pagination totals stay correct, and an out-of-range page clamps to the last
  real page rather than erroring. Gated on `AuditView`, with a link through to
  the full audit log. No JavaScript required.
- **Dashboard: fleet hosts table.** A new Fleet view (`/dashboard/hosts`,
  reached from the dashboard's Hosts tile) lists every managed host with its
  cached CPU / memory / disk usage (compact in-cell meters), a recent-CPU
  sparkline, online/offline state, and any health flag (unreachable, or N
  failed units). It supports name search, a status filter (all / online /
  offline / needs attention) with live counts, sortable columns, and
  pagination -- an out-of-range page clamps to the last real page rather than
  erroring. Each host has an **Open** action that sets it as the active host
  context so the next arsenal you open is scoped to it. Reads only cached data:
  the metrics sweep's latest sample and one batched query for the visible
  page's sparklines (no per-host queries, no live agent dispatch on load). The
  metrics sweep now also records each host's busiest-filesystem disk usage
  (`disk_used_percent`), so the disk meter and a disk threshold have data. No
  JavaScript required.
- **Dashboard: at-a-glance operations overview.** The dashboard now opens with
  a hero banner stating overall fleet state in a word (all systems healthy /
  degraded / fleet offline) plus a one-line summary, followed by five summary
  tiles (hosts online/offline, elevated hosts, open alerts, active sessions,
  recent audit failures) and a **Control plane** card showing the server's own
  CPU / memory / disk meters, uptime, build version, database reachability and
  active-session count. Every status uses a word + icon alongside colour, never
  colour alone, and reads only cached or cheaply-aggregated data -- no live
  agent dispatch on page load. The control-plane resources come from a new
  60-second background sampler (`sysinfo`); its card shows "collecting…" until
  the first sample lands and marks the reading stale if the sampler falls
  behind. All of it stays behind the existing `HostsView` check, and each tile
  drills into a fuller view only where the viewer has permission (the recent-
  failures tile links to the audit log only for `AuditView` holders). No
  JavaScript required.
- **Resurrection: fleet recovery console.** A new overview page (linked from
  the Resurrection landing and host pages) runs a light recovery poll of
  every connected host (system state, failed units, read-only filesystems,
  disk space) and shows them worst-first with a fleet summary -- "which hosts
  need rescuing right now," complementing the dashboard's needing-attention
  list. Each host links to its full triage, and the console aggregates the
  suggested next steps across every host with a problem. Built from the
  existing recovery reads; no new agent operations.
- **Resurrection: recoverability triage report.** A single "Triage this
  host" action runs every recovery check at once (system state, failed
  units, read-only filesystems, previous-boot errors, disk space, fstab) and
  presents one scored rollup: each check as ok / warning / critical /
  unavailable, with a weighted overall score (a warning counts as half;
  checks that couldn't run are excluded rather than dragging the grade
  down). It's built by reusing the individual recovery reads -- no new agent
  operation -- and aggregates and de-duplicates the suggested next steps
  from every sub-check, so one report can point at Incarnation, Postmortem,
  Defleshing, Ossuary and more together.
- **Resurrection: disk-full and fstab recovery checks.** Two more triage
  reads for the classic "won't come back cleanly" causes. **Disk Space**
  (`df -Ph`) surfaces filesystem usage, and a filesystem at or above 90%
  offers to free space with Defleshing, manage logs with Obituary, or
  inspect storage with Ossuary. **Fstab Check** validates `/etc/fstab`
  (`findmnt --verify`) to catch mount problems that would break the next
  boot, reporting a reliable ok/problems status derived from the tool's exit
  code. Adds `DiskSpaceCritical` and `FstabCheck` operations; bumps
  `PROTOCOL_VERSION` to 33.
- **Resurrection: failed-unit recovery.** A new **Failed Units** read lists
  the host's failed systemd units with their state and description (richer
  than a bare count, and distinct from the blunt "reset all failed state"),
  rendered as a table with a per-unit **Recover** button. Recovering a unit
  clears its failed state and restarts it (`reset-failed` + `restart`) --
  targeted recovery of one already-failed unit rather than an all-or-nothing
  clear. When any units are failed, the check offers "Manage services with
  Incarnation" and "Investigate the failures with Postmortem". Adds
  `ListFailedUnits` and `RecoverUnit` operations; bumps `PROTOCOL_VERSION`
  to 32.
- **Resurrection: structured recovery reads and a broader workflow graph.**
  The two recovery reads that were plain text now parse into structured
  results, so Resurrection can suggest next steps beyond its
  read-only-filesystem axis. **System Running State** reports whether the
  host is degraded and, when it is, offers "Investigate degraded state with
  Postmortem" and "Manage services with Incarnation". **Previous Boot
  Errors** counts real error lines (skipping journalctl markers) and offers
  "Investigate the previous boot with Postmortem" when any are present. All
  three recovery reads now share one structured-read path. No new agent
  operations; the parsing is on the control plane.

- **Grimoire: fleet config-drift hub.** A new overview page (linked from the
  Grimoire landing and host pages) polls every connected host's managed
  sysctl drift at once and shows, per host, whether its managed overrides
  still match their live values -- in sync / drifted / no-managed-config --
  sorted worst-first with a fleet summary. It's the "is the fleet in its
  desired state?" console, and the richest config source: hosts that have
  drifted aggregate the "Investigate config drift with Postmortem"
  suggestion. Built from the existing drift read, so no new agent operations.
  (Detecting hosts *missing* an expected profile is left for a future
  host-to-profile assignment.)
- **Grimoire: apply a config profile across the fleet.** A profile can now
  be applied to every connected host at once, not just one -- the
  "enforce it everywhere" force-multiplier. Because the blast radius is
  broad, it goes through a confirmation that lists exactly which hosts will
  be affected and requires typing the profile name, then applies each
  setting to each host and reports a per-host applied/failed summary
  (a failure on one host or setting never aborts the rest). Reuses the same
  per-host apply path as single-host apply, so a fleet apply is just that,
  fanned out. No new agent operations.
- **Grimoire: config profiles (config-as-code).** A profile is a named,
  reusable bundle of declarative settings -- any mix of sysctl, kernel
  module blacklist, and journald retention entries -- created on a new
  Config Profiles page and applied to a host as a unit, with per-entry
  results. Profiles reuse the Macros scoping model: **Personal** (visible
  only to you) or **Role** (shared with a role's members), and only the
  owner or an admin with `macros.manage_all` can edit or delete one.
  Applying dispatches each entry through the same operations the individual
  Grimoire actions use, so a profile is just those actions bundled. Adds a
  `grimoire_profiles`/`grimoire_profile_entries` schema (migration `0029`);
  no new agent operations.
- **Grimoire: two new managed config surfaces.** Grimoire's managed-drop-in
  idiom now extends beyond sysctl and cron to two more domains. **Kernel
  module blacklist** manages `/etc/modprobe.d/99-abyssal-arsenal.conf` --
  view, blacklist a module (so it isn't auto-loaded), un-blacklist, or clear
  the list; blacklisting takes effect on the next load/boot and never
  touches an already-loaded module. **Journald retention** manages a
  `/etc/systemd/journald.conf.d/` drop-in with a closed set of retention
  settings (SystemMaxUse, SystemKeepFree, MaxRetentionSec, MaxFileSec),
  applied by restarting `systemd-journald`. Both follow the same
  tool-owns-the-file, never-edit-in-place, validate-both-sides pattern
  sysctl/cron already use, with the destructive "clear" actions behind the
  usual typed confirmation. Adds seven `AgentOperation`s and bumps
  `PROTOCOL_VERSION` to 31.
- **Grimoire: managed-sysctl drift detection.** A new Check Sysctl Drift
  action compares every key in Grimoire's managed sysctl file against the
  host's live value and shows, per key, declared vs live with an in-sync /
  drifted / unavailable status -- answering "did my managed config actually
  take effect, or was it overridden out of band?", which Grimoire couldn't
  ask before. When any key has drifted it offers "Investigate config drift
  with Postmortem", Grimoire's first turn as a workflow source rather than
  only a target. Adds one read-only `AgentOperation::SysctlManagedDrift`
  (bumps `PROTOCOL_VERSION` to 30); the drift comparison is on the control
  plane.

- **Reanimation: fleet process hub.** A new overview page (linked from the
  Reanimation landing and host pages) polls every connected host for its
  top CPU-consuming process and shows them in one table -- process, PID,
  %CPU, %MEM per host -- each row linking straight to that host's
  Reanimation page with the PID pre-filled, ready to inspect, tame, or
  signal. It's the act-side complement to Mortiscope's observe overview:
  see the fleet's hottest processes and jump to acting on any of them. No
  new agent operations (it reuses the existing top-processes read).
- **Reanimation: deep process introspection.** Three new read-only checks
  for understanding a process before acting on it. **Open Files** lists a
  process's descriptors (`lsof -p` when present, else `/proc/<pid>/fd`) --
  sockets, held files, deleted-but-open files. **Limits & Info** shows a
  process's resource limits (`/proc/<pid>/limits`) plus its executable,
  working directory, and thread count; it deliberately omits the environment,
  which routinely holds secrets. **Zombie Report** scans every process on the
  host (not the truncated list) for defunct/`Z`-state ones and names the
  parent that hasn't reaped each, with guidance that signaling a zombie won't
  help -- and offers "Investigate defunct processes with Postmortem" when any
  are found. Bumps `PROTOCOL_VERSION` to 29.
- **Reanimation: resource control ("tame, don't kill").** Two reversible
  tuning controls for a running process, so a resource hog can be reined in
  instead of terminated. **I/O priority** (`ionice`) sets a process's I/O
  scheduling class and level -- e.g. drop a backup job to the idle class so
  it only uses disk when nothing else needs it. **OOM score adjustment**
  writes `/proc/<pid>/oom_score_adj` to bias the kernel's out-of-memory
  killer, protecting a critical process (down to -1000) or volunteering a
  disposable one (up to 1000) -- the direct lever for a Mortiscope
  memory-pressure finding. Both are Write (reversible), Linux-only (clear
  "unsupported" on Windows), and refuse the agent's own PID and PID 1.
  Bumps `PROTOCOL_VERSION` to 28. (cgroup CPU/memory *caps* are deliberately
  left to a future Incarnation change: capping an arbitrary PID means moving
  it between cgroups, which is fragile and better expressed per-service via
  `systemctl set-property`, respecting the Reanimation/Incarnation boundary.)
- **Reanimation: signal-by-name and graduated signal risk.** A new
  signal-by-name flow signals every process matching a name (pgrep-style),
  after a mandatory **preview** that dispatches a dry run and shows exactly
  which PIDs would be hit -- the agent always excludes itself and PID 1, so
  a by-name action can never take out the agent. Signals are now graded by
  risk instead of all going through the same gate: terminating or
  interrupting signals (TERM/KILL/QUIT/INT) still require typing the PID (or
  the name, for by-name) to confirm, while reversible ones
  (HUP/CONT/STOP/USR1/USR2) are a plain Write -- so the process table's new
  per-row **Pause** (SIGSTOP) and **Resume** (SIGCONT) buttons are one
  click. Adds `AgentOperation::SignalByName` (Unix only -- Windows has no
  pgrep/POSIX signals) and bumps `PROTOCOL_VERSION` to 27; existing agents
  need one redeploy or self-update to gain it.
- **Reanimation: structured process table and its first workflow
  suggestions.** Listing processes now returns a structured, highest-CPU-
  first view (`ps -eo pid,ppid,user,stat,pcpu,pmem,comm`, with the process
  state) instead of a flat text dump, rendered as a table with per-row
  Detail and Signal actions -- so a process picked out by a Mortiscope
  hand-off (which already pre-fills its PID) lands somewhere you can act.
  Zombie/defunct processes are flagged inline, and a list that contains any
  now offers "Investigate defunct processes with Postmortem" -- Reanimation's
  first turn as a workflow source rather than only a target. No new agent
  operations; the parsing is on the control plane.

## [0.1.3] - 2026-09-28

### Added

- **Mortiscope: fleet monitoring overview.** A new overview page (linked
  from the Mortiscope landing and host pages) shows every active host's
  latest core metrics -- load per core, CPU busy, memory used, swap used --
  in one table, each cell coloured against the configured thresholds and
  each host rolled up to its worst status, sorted worst-first, with a
  fleet summary (critical / warning / ok / no-data counts). It's built from
  the swept history in a single query rather than re-polling, works whether
  or not alerting is enabled, and aggregates the workflow suggestions for
  every host whose latest values cross a registry threshold -- so one page
  can point at Vivisection, Reanimation, and Necropsy across the whole
  fleet, making Mortiscope the richest workflow source in the app. No new
  agent operations.
- **Mortiscope: metric thresholds and alerting.** A new Monitoring &
  Thresholds page (linked from each host's Mortiscope page) lets an
  operator configure per-metric thresholds (a metric, a `>=`/`<=`
  condition, a value, and a severity), set alert recipients, and choose
  how many consecutive breaching samples count as sustained. When alerting
  is enabled -- opt-in, off by default, since trend history is collected
  regardless -- the metrics sweep compares each connected host's recent
  samples against the thresholds and dispatches a notification through the
  existing provider(s) on the transition into a sustained breach, then a
  recovery notice when it clears, tracking per-host/metric firing state so
  it never re-alerts every tick. Requiring N consecutive breaching samples
  guards against flapping and against alerting on a single spike. An
  "Evaluate now" action runs the same evaluation on demand. Reuses the
  Thanatos sweep/alert pattern and recipient format; adds migration
  `0028_mortiscope_thresholds` and the `mortiscope.monitoring_enabled` /
  `mortiscope.alert_recipients` / `mortiscope.sustained_samples` settings.
  No new agent operations.
- **Mortiscope: metric history and trends.** A new unattended metrics
  sweep polls a small core set (load per core, CPU busy %, memory used %,
  swap used %) across connected hosts every few minutes and records a
  time series in a new `host_metric_samples` table, pruned to a rolling
  seven-day window so it stays bounded. The Mortiscope host page now shows
  a "Recent trends" card with the latest value and an inline sparkline for
  each metric, drawn from that history rather than a fresh poll on every
  load. The sweep reuses the same parsers the on-demand read handlers use,
  so a swept sample and an on-demand reading are computed identically, and
  it follows the established system-initiated sweep pattern
  (`health_ops`/`thanatos_ops`). Adds migration `0027_mortiscope_metrics`;
  no new agent operations.
- **Mortiscope: broader metric coverage.** Four new read-only checks fill
  the gaps left by the point-in-time snapshots. **CPU Utilization** reports
  real busy % and iowait % from the delta between two `/proc/stat`
  snapshots (distinct from load average, which counts runnable tasks) --
  high busy offers profiling with Vivisection, and high iowait points at
  storage with Necropsy's disk-health check. **Network Throughput** reports
  per-interface receive/transmit rates from a `/proc/net/dev` delta.
  **Thermal Sensors** reads temperatures via `lm-sensors` when present and
  falls back to `/sys/class/thermal` otherwise (detected, not assumed),
  offering Necropsy hardware inspection when a zone crosses 80 °C.
  **Memory Pressure** reports the kernel's Pressure Stall Information for
  memory, IO, and CPU, offering Vivisection's VM statistics under sustained
  memory pressure (and reporting plainly when PSI isn't available on the
  host's kernel). `PROTOCOL_VERSION` bumps to 26 for the new operations --
  existing agents need one redeploy (or a self-update) to pick them up.
- **Mortiscope: structured readings and metric-driven workflows.** The
  monitoring reads now parse their output into numbers instead of only
  showing text, so a high reading can suggest where to act. Load Average
  reports load-per-core (the agent now appends the CPU core count, so raw
  load can be normalized; an older agent that doesn't just omits the
  per-core figure rather than misreporting it) and offers "Profile with
  Vivisection" when load exceeds two per core. Memory Detail computes
  used-memory and swap-used percentages from `/proc/meminfo` and offers
  Vivisection's VM statistics at >=90% memory and swappiness tuning at
  >=50% swap. Top Processes by Memory now, like Top Processes by CPU,
  offers "Investigate PID ... with Reanimation" for a process over half
  of RAM. No new agent operations -- the parsing is on the control plane,
  and the rendered text output is unchanged.

- **Cadavault: aggregate Security Posture Report.** A single **Run
  Security Posture Report** action runs every Cadavault check at once
  (firewall, SSH hardening, kernel/sysctl baseline, account policy,
  mandatory access control, automatic updates) and presents one scored
  rollup: each category as pass / warning / failing / unavailable, with a
  weighted overall score (a warning counts as half a pass; checks that
  couldn't run -- e.g. because the host isn't elevated -- are excluded
  from the denominator rather than dragging the grade down). It's built
  entirely by reusing the individual read operations, so it adds no new
  agent operation, and it's the richest workflow source in the app: it
  aggregates and de-duplicates the suggested next steps from every
  sub-check it ran, so one report can point at Cryptkeeper, Parish,
  Grimoire, and Apothecary together. The report page notes when a host
  isn't elevated and offers a one-click re-run.
- **Cadavault: account, MAC, and automatic-update audits.** Three new
  read-only posture checks, each handing remediation off to the arsenal
  that owns it via a contextual workflow suggestion rather than acting
  itself. **Account Policy Audit** reports UID-0 accounts other than
  root, empty-password accounts, `NOPASSWD` sudoers rules, and the
  password-aging defaults from `/etc/login.defs` (a check whose file
  needs root and isn't readable is reported `unknown`, never a
  misleading zero) -- extra privileged or passwordless accounts offer
  "Manage accounts with Parish". **MAC Status** detects SELinux
  (`getenforce`/`sestatus`) or AppArmor (`aa-status`) rather than
  assuming either, and a present-but-not-enforcing system offers
  "Enforce access control with Grimoire". **Automatic Updates** detects
  the package manager and checks that family's unattended-update
  mechanism (apt periodic / `dnf-automatic.timer` / ...), offering
  "Configure automatic updates with Apothecary" when it's disabled.
  Adds read-only `AccountPolicyAudit`, `MacStatus`, and
  `AutomaticUpdatesStatus` operations.
- **Cadavault: kernel/sysctl security posture.** A new **Sysctl Posture**
  read reports the host's current effective values for a curated,
  CIS-lite baseline of security-relevant kernel parameters
  (`SECURITY_SYSCTLS` -- network anti-spoofing and redirect hardening,
  ASLR, `dmesg`/kernel-pointer restrictions, filesystem link
  protections, and so on), scoring each as pass/fail/unavailable in a
  table. Where a value falls short, an **Apply** button sets it to the
  reviewed baseline value by reusing the existing shared
  `SetPersistentSysctl` operation (writing the Abyssal-managed sysctl
  drop-in and applying it immediately) -- narrow and reversible from
  Grimoire. Cadavault only ever applies a key that's in the baseline, and
  only ever to that key's reviewed value, so it can't be used to set an
  arbitrary sysctl. A posture check that turns up any failing parameters
  offers "Manage all sysctls with Grimoire". Adds one read-only
  `AgentOperation::SysctlSecurityPosture`; the fix path adds no new
  mutating operation.
- **Cadavault: firewall deny/remove and SSH hardening.** The security
  arsenal grows beyond its original allow-a-port-and-look scope. On the
  firewall side it now has **Deny Port** (a Write that adds an explicit
  block rule -- the complement of Allow Port) and **Remove Port** (a
  Destructive, type-the-hostname-to-confirm operation that revokes a
  previously-allowed port, since doing so can cut off remote access), both
  detecting firewalld/ufw/iptables the same way the existing firewall
  operations do and refusing raw nftables with a clear message rather than
  guessing at an unfamiliar ruleset. New too is an **SSH Config Audit**
  read (`sshd -T`, narrowed to the security-relevant directives -- root
  login, password auth, empty passwords, X11 forwarding, MaxAuthTries) and
  an **SSH Hardening** section that applies one known-safe directive at a
  time (disable root login, password auth, empty passwords, or X11
  forwarding) to a Cadavault-owned drop-in
  (`/etc/ssh/sshd_config.d/50-cadavault.conf`), validating the whole
  config with `sshd -t` and rolling back to the previous drop-in if
  validation or the reload fails -- the same managed-file,
  validate-before-reload idiom Sepulchre uses, so a bad change can never
  lock you out. The hardening set is a closed enum
  (`SshHardeningSetting`), never a free-form directive, so the control
  plane can't write an arbitrary line to a host's sshd. Tightening auth is
  Destructive and gated behind typed confirmation; **Clear SSH Hardening**
  resets the drop-in to its header. Cadavault is now also wired into the
  contextual workflow graph for the first time: an SSH audit that finds
  password authentication still enabled offers "Review authorized keys
  with Cryptkeeper before disabling password auth", and Postmortem's
  failed-login and Thanatos's alerted-scan results now both offer to
  harden the host with Cadavault. `PROTOCOL_VERSION` bumps to 25 for the
  new `AgentOperation` variants -- existing agents need one redeploy (or a
  self-update) before they understand them.

- **Agent lifecycle: one-click updates, self-update, and per-OS
  bootstrap installers.** A host showing "Agent out of date" in
  `/admin/hosts` now has an **Update agent** action that dispatches the
  new `AgentOperation::SelfUpdate` over the host's existing WebSocket:
  the agent downloads the release matching the control plane's own
  version for its platform (TLS-pinned to GitHub, the same source and
  trust model the SSH-deploy path already uses -- the wire only ever
  carries a version tag, never a URL), replaces its installed binary in
  place, and restarts its own service (a transient `systemd-run` unit on
  Linux, deliberately outside the service's cgroup so the restart isn't
  cut off mid-flight; a detached updater script on Windows, where a
  running `.exe` can't be overwritten and the swap has to happen after
  the service stops). An agent too old to understand the operation drops
  the connection instead of replying, which the Update action reports as
  a clear "re-deploy it first" rather than a silent failure -- the
  protocol bump to 24 means every existing agent needs that one
  re-deploy before it can self-update thereafter. Enrolling a host is now
  a single copy-paste line for either platform: the enrollment banner
  shows a **Linux** one-liner (`curl -fsSL <cp>/install.sh | sudo sh -s
  -- --enrollment-token <token>`) and a **Windows** one-liner (an
  elevated-PowerShell `scriptblock` over `<cp>/install.ps1`), both
  targeting new public, secret-free bootstrap scripts the control plane
  serves at `/install.sh` and `/install.ps1`; the manual download-and-run
  steps for each platform are still one click away. See
  `crates/agent/README.md`.
- **Sepulchre: storage and file-sharing connectivity**, a new Arsenal
  under Operate providing a shared connection layer -- SFTP, SMB/CIFS,
  and allowlisted local paths -- that other Arsenals consume instead of
  each building its own SFTP/SMB client and credential handling.
  Reliquary's native backups can now write directly to a Sepulchre
  connection -- picked per manual run from a Destination dropdown, or
  configured as the scheduled loop's own fixed destination -- verified
  live against a real connection (the archive was confirmed to land in
  that connection's own directory, not just via a success message).
  Reading a backup back from a Sepulchre connection (download/verify/
  restore) is a documented, deliberate gap for now -- refused with a
  clear message rather than failing confusingly; see
  docs/reliquary-backups.md's "Sepulchre-backed destinations" section. A
  connection's *protocol* (SFTP/SMB/local),
  *access method* (native client, mount, rsync-over-ssh, diagnostic
  client -- the control plane itself never performs a kernel mount), and
  *role* (backup destination, file transfer, remote storage, other) are
  three independent, many-to-many concepts, so a consumer always asks
  for a connection by role and capability, never by protocol. Every
  capability (read/list/write/delete) is only ever marked verified by an
  actual passing validation check, never left stale. Secrets (passwords,
  SSH keys) are Sepulchre's own -- encrypted at rest with the same
  `ENCRYPTION_KEY`-based mechanism Panopticon's switch credentials
  already use, write-only in every form -- not Cryptkeeper's, which
  remains a host-side security-inspection Arsenal with no credential
  vault. SFTP host-key verification is mandatory and pinned (a later
  mismatch is a hard failure, never a silent re-pin); host-side
  provisioning (SFTP chroot accounts, Samba shares, mount units) only
  ever touches a Sepulchre-owned drop-in config file, validates before
  every reload, and rolls back automatically on failure. A host page
  wizard (`/arsenals/sepulchre/hosts/:id`) provisions an SFTP chroot
  share or an SMB share end to end -- account creation, a control-plane
  keypair generated and installed as the account's authorized key (SFTP)
  or a Samba service user (SMB), the config drop-in applied, and the
  matching Sepulchre connection created and automatically validated, all
  in one step -- plus creating and removing a CIFS mount backed by an
  existing SMB connection. Verified end to end against real standalone
  SFTP/SMB servers and a real connected managed host (a disposable,
  systemd-enabled container, never the control plane's own host), which
  is also how a `smbclient` NT_STATUS-code gap in `error_kind` mapping,
  an SFTP chroot's base path colliding with `trim_end_matches`, an SMB
  share directory created root-owned (blocking the very account meant to
  write to it), a systemd mount-unit name that didn't escape a literal
  hyphen, and (once Reliquary was wired to it) `LocalBackend::ensure_dir`
  rejecting the empty-path call every Sepulchre-backed write makes first
  -- were all actually caught and fixed. See
  [ARCHITECTURE.md](ARCHITECTURE.md#sepulchre-storage-connectivity) and
  [docs/sepulchre.md](docs/sepulchre.md) for the full picture, including
  what's deliberately deferred (a control-plane rsync method, SSHFS
  mounts of an SFTP connection, and reading a backup back from a
  Sepulchre-backed destination).
- **Custom roles with delegated sub-roles**: an admin holding
  `roles.manage` (Super Admin, or anyone a Super Admin grants it to) can
  now create custom sub-roles nested under any role, up to 3 levels deep
  (e.g. Network Admin -> Network Tech). A sub-role's permissions and
  dashboard arsenals are always a subset of its parent's, computed fresh
  on every check rather than cached -- if a parent role loses a
  permission, every descendant loses it immediately, with no stale
  grants anywhere. A creator can only grant permissions they currently
  hold themselves; Super Admin can grant anything. Delegated
  role-management is scoped to your own subtree -- a Network Admin can
  manage roles descending from Network Admin, never a role under a
  different parent -- and nobody can edit their own role's permissions
  or assign a role outside their own delegated authority, enforced
  server-side on every request, not just hidden in the UI. The Add/Edit
  User flow gets a role picker restricted to what the admin may actually
  assign. Deleting a role with users or child roles still assigned is
  blocked with a clear error rather than silently reassigning them.
  System roles (Super Admin, System Admin, Network Admin, Security/OPSEC
  Admin, Regular User) are unchanged -- still can't be renamed or
  deleted, and existing users and roles keep working exactly as before.
  See [ARCHITECTURE.md](ARCHITECTURE.md#delegated-custom-roles-github-issue-8)
  for the full delegation model.
- **Macros for Grimoire scheduled tasks**: save a scheduled-task ("cron
  job") template's job name, schedule, run-as user, and command as a
  reusable macro instead of retyping it on every host. "Save as Macro"
  sits next to the normal "Set Scheduled Task" submit button on the same
  form; "Load" on any saved macro refills the form from it. A macro is
  either Personal (visible only to its owner) or scoped to one of the
  owner's roles (visible to, and usable by, every other member of that
  role -- handy for a small team sharing the same job templates). Only
  the owner, or an account with the new `macros.manage_all` permission,
  can edit or delete a macro. Reuses the existing role system end to end
  (no new "team" concept invented) -- see
  [ARCHITECTURE.md](ARCHITECTURE.md#authorization-rbac).
- **Macros for SNMP community strings**: Panopticon's "add managed
  switch" form gets the same macro treatment -- a "Community String
  Macros" list with a "Load" link per saved macro refills the community
  string field, and "Save Community String as Macro" (next to "Add
  switch") saves whatever's currently typed without needing a switch
  added first. Personal vs. role scoping, and edit/delete permissions,
  work exactly like the scheduled-task macros above -- the two share the
  same underlying `macros` table and access-control rule, just a
  different payload. Macros can also be created and managed directly from
  the Account page (`/account`), independent of adding a switch. Every
  community-string macro's value is encrypted at rest with the same
  `ENCRYPTION_KEY` already used for a switch's own stored SNMP
  credentials.
- **SNMP version selection for managed switches**: adding or editing a
  switch under Panopticon's managed-switches page now lets you pick SNMP
  v1, v2c, or v3 instead of always polling v2c. v3 adds its own fields
  (security username, security level, auth protocol/password, privacy
  protocol/password), shown or hidden based on the selected version and
  security level the same CSS-only way the SSH deploy credentials form
  already toggles password vs. private-key fields -- no client-side
  JavaScript. v3's auth/privacy passwords are encrypted at rest with the
  same `ENCRYPTION_KEY` (AES-256-GCM) already used for the v1/v2c
  community string. Every switch added before this feature existed keeps
  polling over v2c unmodified -- the new `snmp_version` column defaults to
  `'v2c'` for every pre-existing row. See
  [ARCHITECTURE.md](ARCHITECTURE.md#background-tasks) for how the poll
  itself picks credentials per-switch.
- **Quick Add Host From Network Scan**: lets an admin go from a Panopticon
  discovery scan straight to enrolled managed hosts over SSH, instead of
  SSHing into each one by hand. After a scan, a picker lets you select
  which discovered devices to deploy the agent to (or add one later
  straight from the Device Inventory's new "Quick add" action); a
  credentials step collects one shared SSH login plus optional per-host
  overrides (username, password or private key, sudo password, SSH port);
  a host-key review step shows every fingerprint for trust-on-first-use
  confirmation before any credential is used, and hard-stops (never
  silently bypassed) if a previously-trusted host's key has changed since
  last seen. Deployment runs concurrently (bounded, default 5 at once) so
  one unreachable host never blocks the others, confirms success by
  polling for the agent actually connecting back over its own WebSocket
  rather than trusting the install command's exit code alone, and shows
  clear, specific failure reasons (connection refused/timeout, auth
  failed, sudo denied, host key changed, download/install error, agent
  never checked in) with command output on the results page. Passwords,
  private keys, and passphrases are never written to the database or a
  log line, anywhere -- see [ARCHITECTURE.md](ARCHITECTURE.md#deploying-agents-over-ssh-quick-add-host-from-network-scan)
  for the full design, including how a multi-step, no-persistent-session
  web flow carries a credential forward without ever storing it.
- **Live progress bars for long-running background jobs**: both the SSH
  deploy status page and Panopticon's discovery scan now show a
  determinate progress bar (percentage, plus supporting counts like
  "142 / 254 hosts" or "3 / 5 hosts complete") that updates smoothly via a
  small, page-scoped polling script, rather than the page reloading itself
  every few seconds. These are the only two pages in the app with any
  client-side JavaScript -- a deliberate, narrowly scoped exception to the
  rest of the app's server-rendered-only house style, and both still fall
  back to the old full-page-reload behavior if JavaScript is unavailable.
  Discovery scans also now run as background jobs instead of blocking the
  request that started them, which is what made a live progress bar
  possible in the first place. See [ARCHITECTURE.md](ARCHITECTURE.md#live-updating-progress-pages).
- Topology's Rescan button is now a single click for a subnet Panopticon
  already knows about -- no confirmation dialog, no retyping the target,
  just a small "Rescan of X complete" notice once it finishes. The typed
  "confirm the target" safety dialog still applies in full for a target
  that's never been scanned before.
- **Reliquary native backups**: the control plane can now back up and
  restore its own database and configuration, from `/arsenals/reliquary/backups`
  (`backups.view`/`backups.create`/`backups.restore`, already-existing
  permissions this feature now actually uses). A backup selects any of
  Database (a `mariadb-dump` logical dump -- routines, triggers, events,
  hex-encoded blobs, utf8mb4), Configuration (a redacted snapshot of this
  process's own environment), Encryption keys (opt-in, always forces
  encryption), and Audit logs (whether the `audit_log` table's rows are
  included in the dump, on by default), sealed into one compressed
  (`tar`+`zstd`), checksummed, optionally AES-256-GCM-encrypted (streaming,
  Argon2id-derived passphrase, 512KB chunks) archive with a versioned
  `manifest.json`. Quick verify checks integrity and manifest sanity; deep
  verify (scratch-database restore) is a documented, flagged gap, not a
  silent one. Restore is a dry-run-preview-then-typed-confirmation flow
  that refuses an unverified backup unless explicitly overridden, takes an
  automatic safety backup first, and runs under a new maintenance-mode
  middleware that blocks the rest of the app for its short duration.
  Backups land in a dedicated `abyssal_backups` Docker volume, deliberately
  separate from the database's own volume, with an explicit off-host-
  storage warning in the UI (that volume is still local to this Docker
  host). Optional scheduling (off by default, unencrypted, since nobody's
  present to supply a passphrase) and retention (keep-last-N and/or
  keep-X-days, never pruning the only remaining verified backup) are
  configurable from the same page. A new disaster-recovery CLI subcommand
  (`docker compose run --rm app reliquary backup list|verify|restore`)
  works against a totally fresh install -- empty database, brand-new
  containers, no web UI or session required. See
  [ARCHITECTURE.md](ARCHITECTURE.md#reliquary-native-backups-github-issue-9)
  and [docs/reliquary-backups.md](docs/reliquary-backups.md) for the full
  picture. A genuinely off-host destination (an SFTP/SMB server or an
  allowlisted local path via a Sepulchre connection, not just S3/cloud
  storage specifically) was added later in this same changelog, once
  Sepulchre existed -- see that entry above for what's deferred there
  (reading a backup back from one) versus what's deferred here (deep
  verify, encrypted unattended backups).

### Fixed

- **Super Admin could silently fall out of "no ceiling" status, locking
  itself out of the Roles page entirely.** `has_no_ceiling()` (the
  computed stand-in for "this is Super Admin," deliberately not a
  hard-coded role-name check) requires holding *every* known permission;
  startup seeding only ever set a role's permission set the first time
  that role was created, so Super Admin's stored grants silently fell
  behind `Permission::ALL` every time a later release added a new
  permission (most recently, Sepulchre's two). One missing permission was
  enough to flip Super Admin to a normal, ceilinged user for role
  management purposes -- unable to edit *any* role's permissions,
  including its own, since only a no-ceiling user may edit a system role
  at all. Fixed by giving Super Admin specifically different seeding
  treatment: its stored grants are unioned with `Permission::ALL` on
  every startup, not just its first creation (every other system role
  keeps the original behavior, since an admin deliberately narrowing one
  of those down is legitimate). Takes effect on the control plane's next
  restart.
- Panopticon's device inventory could lose a device's hostname on any
  rescan that didn't happen to resolve one that particular time (flaky
  reverse DNS is the normal case on most internal networks, not the
  exception) -- the underlying `UPDATE` was overwriting a known-good
  hostname with an empty result instead of keeping the old value, the
  same mistake the MAC address column next to it didn't have. Also added
  an explicit reverse-DNS (`getent hosts`) fallback for when nmap's own
  hostname detection finds nothing, and a handful of real-world OUI vendor
  prefixes verified against the IEEE registry.
- Remote agent installs deployed via SSH were registering under the
  target's IP address instead of its real hostname. The install now asks
  the host directly for its own `hostname` right over the same SSH
  session, which is authoritative in a way a pre-deploy guess never was,
  and writes it back into the inventory immediately; the deploy status
  page now shows an explicit "IP fallback" badge on the rare host where
  even that couldn't be confirmed, rather than silently showing an IP as
  if it were a real name.
- The scan and deploy progress pages' `<meta http-equiv="refresh">`
  fallback could keep firing full-page reloads even with JavaScript
  running and successfully polling in the background -- removing that
  `<meta>` tag from the page after the browser has already parsed and
  armed it doesn't reliably cancel the reload in every browser. Moved the
  fallback into `<noscript>` instead, so a JS-enabled browser never parses
  or arms it in the first place.
- Re-enrolling the same machine over SSH (retrying a failed deploy, or
  reinstalling the agent locally after wiping its credentials) failed
  with a bare 500 -- uninstalling the agent on a host never deregisters
  its row here, and host names are unique, so the second enrollment
  attempt collided with the first. Re-enrolling under a name that's
  already on record now either supersedes a disconnected (stale) host
  automatically or returns a clear "already connected" error, instead of
  an opaque server error.
- Panopticon's discovery scan now runs nmap at `-T4` ("Aggressive")
  instead of the default `-T3` -- nmap's own recommendation for a fast,
  reliable network you control. Without it, a subnet with many silent or
  unreachable addresses (the common case for anything bigger than a
  small, fully-populated LAN segment) spent most of its time waiting out
  the much more conservative default per-host timeout, which is what made
  the scan progress bar sit still for long stretches instead of moving
  steadily.
- Extended how long a deploy waits for the agent to check in after a
  successful install (60s -> 150s) -- the agent's own reconnect backoff
  (1s/2s/4s/8s/16s/32s/60s/...) means a rough first connection attempt can
  genuinely take over a minute before the next retry even fires, and the
  shorter window risked reporting a host as never having checked in when
  it was actually about to connect fine on its own.
- Found the actual root cause of the SSH deploy check-in failures above:
  the install command ran `abyssal-agent install` straight out of its
  temporary download directory and then deleted that same directory as
  its own cleanup step. Since the agent's installer writes the systemd
  service to run from wherever it was executed, this left every deploy's
  service pointing at a binary that no longer existed -- confirmed
  against a real deploy as systemd's `203/EXEC`, and unrelated to network
  access or timing. The install now copies the binary to
  `/opt/abyssal-agent` first and installs from there, so the service
  keeps working after cleanup and across reboots.

### Changed

- The SSH deploy credentials form now labels its fields as "SSH Username"/
  "SSH Password" (not just "Username"/"Password"), adds a one-line inline
  explanation under each field, and only shows the Private key fields
  when Auth method is set to Key (and vice versa for Password) -- all
  without any client-side JavaScript beyond what "Live progress bars"
  above already introduces, using CSS `:has()` selectors instead. A new
  "Same as SSH password" checkbox next to Sudo password removes the need
  to retype the same password into two fields.

## [0.1.1] - 2026-09-19

### Added

- **Contextual Arsenal Workflow Navigation**: a new `abyssal-workflows` crate
  (pure, dependency-light, no I/O) evaluates a compile-time-embedded
  `registry.json` of trigger conditions against an arsenal's read-operation
  results and surfaces "suggested actions" -- buttons on the results page
  linking straight into another arsenal, prefilled with the context that
  triggered the suggestion (e.g. a disk-usage read in Cystoolbox crossing a
  threshold suggests jumping to Catacomb's large-file finder, Defleshing's
  cleanup, or Ossuary's volume management, each prefilled with the
  offending mount path). The condition registry supports a full operator
  set (`equals`, `not_equals`, `greater_than_or_equal`, `less_than`,
  `contains`, `starts_with`, `ends_with`, `matches` (regex), `exists`) and
  arbitrarily nested `all`/`any` compound conditions, deliberately
  evaluated without short-circuiting so a registry-authoring bug in an
  unreached branch still surfaces. 15 registry entries cover the
  cross-arsenal relationships with genuine operational signal: Cystoolbox
  to Catacomb/Defleshing/Ossuary (disk pressure), Necropsy to
  Ossuary/Resurrection/Mortiscope (failed health checks), Mortiscope to
  Vivisection/Reanimation (high CPU), Thanatos to Inquest/Postmortem
  (alerted security scans), Obituary to Defleshing (large journal size),
  Resurrection to Necropsy/Reliquary and Reliquary to Resurrection
  (read-only filesystem errors, both directions), and Cryptkeeper to
  Incarnation (certificate expiry, using a new `== Expiry ==` section the
  agent's `certificate_detail` now also collects via `openssl x509 -noout
  -enddate`). All 12 destination arsenals show an "arrived here because..."
  context banner naming which fields triggered the suggestion, and now
  also carry the source page's selected host forward as the global
  top-nav host selection when landing via a suggested action (not on
  ordinary manual navigation), including on the landing page's own nav so
  it's never stale for a single render. Evaluation failures (e.g. a bad
  regex in a registry entry) are recorded as a new
  `WORKFLOW_EVALUATION_FAILED` audit event rather than silently dropped or
  panicking, and a new optional read-only `/admin/workflows` page lists
  the full registry for anyone auditing what triggers what. Documented in
  full, including an "adding a new workflow relationship" checklist, in
  `crates/workflows/README.md`.
- **Rust edition bumped to 2024** (from 2021), inherited workspace-wide via
  `[workspace.package] edition`. Enables if-let chains
  (`if let Some(x) = y && cond { ... }`), which `cargo clippy`'s
  `collapsible_if` lint immediately started recommending in ~34 places
  that used to be a nested `if let { if ... }` -- mechanically rewritten
  everywhere via `cargo clippy --fix` and reformatted with `cargo fmt`
  (whose import-sorting default also changed slightly under the new
  edition). No functional changes: verified with a full `cargo build`,
  `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D
  warnings` (matching CI's own gate), and `cargo fmt --check` pass, all
  clean.
- **Version tracking and update notice**: a `VERSION` file at the repository
  root is now the single source of truth for this build's version, embedded
  into the control-plane binary at compile time. A new background sweep
  (`abyssal_web::spawn_update_check_sweep`) checks GitHub's releases API
  every 6 hours (and once immediately on startup) for a newer tagged release
  and caches the result in memory -- read-only, best-effort, never blocks
  startup or any request if GitHub is unreachable. The dashboard shows a
  small notice: the current version alone when up to date, or a red,
  pulsing, clickable notice (current version -> latest version, linking to
  the release) once a newer one is confirmed.
- **Self-service password change**: a new "Password" card on `/account`
  (current password, new password, confirmation) available to any logged-in
  user, wired onto the `must_change_password` flag and `repo::users::
  update_password` that already existed but were never enforced or exposed
  anywhere. `CurrentUser` now redirects to `/account` from every other page
  while `must_change_password` is set (an admin-created account with an
  unused temporary password), not just right after login, so a lingering
  session can't skip it; `/account` and its own POST target are the only
  exempt paths. Records a `PASSWORD_CHANGED` audit event on success.
- **Welcome email on user creation**: creating a user from `/admin/users`
  now emails them their username and temporary password (and that they'll
  be required to change it at first login) through whatever notification
  provider is configured, reusing the same `NotificationDispatcher` Thanatos
  alerts already go through. A no-op, never a reason to fail user creation
  itself, when no provider is configured or the account has no email
  address; the outcome is recorded on the `USER_CREATED` audit event
  (`welcome_email_sent`) either way.
- **Forgot password (emailed reset link)**: `/forgot-password` requests a
  reset by email, `/reset-password` sets a new one -- a single-use,
  SHA-256-hashed, 1-hour token (new `password_resets` table, same
  hash-only-at-rest pattern as sessions and host enrollment tokens),
  emailed as a clickable link when `PUBLIC_URL` is configured, or as a
  plain code to paste in when it isn't (deliberately not inferred from a
  request's `Host` header, since that's attacker-controllable and this is
  a security-sensitive link). Always shows the same "if an account with
  that email exists..." result regardless of whether it matched anything,
  so the form can't be used to enumerate registered emails, and caps one
  reset email per account per 15 minutes so repeated submissions can't be
  used to spam someone's inbox. A successful reset revokes every active
  session for that account (same reasoning as disabling a user) and
  records a `PASSWORD_RESET` audit event; a `PASSWORD_RESET_REQUESTED`
  event is recorded whenever a real reset email actually goes out.
- **Role-based dashboard view**: `/admin/roles` gained a "Dashboard
  arsenals" checkbox group per role, independent of (and always still
  bounded by) its permission checkboxes above -- checking an arsenal a
  role has no permission for has no effect, it never grants access on its
  own. A role with no customization keeps showing every arsenal its
  permissions already allow (today's exact behavior); customizing one
  narrows its members' dashboards to exactly the checked set. A user with
  multiple roles sees the union of what each contributes, and having even
  one uncustomized role removes the restriction entirely for that user
  (mirrors how permissions themselves already union across a user's
  roles, most-permissive-wins, rather than a new paradigm). New
  `role_module_visibility` table; addresses the gap where two roles with
  different purposes (e.g. Network Admin and Regular User) sharing a
  broad permission like `systems.view` also ended up seeing the same
  large pile
  of unrelated arsenal tiles on the dashboard.
- **`abyssal-agent install`**: an interactive setup command, and the
  default when the binary is run with no arguments at all -- prompts for
  the control plane URL and the enrollment token (skipping the token
  prompt entirely if credentials already exist), enrolls the host, then
  writes `/etc/systemd/system/abyssal-agent.service` and runs `systemctl
  daemon-reload` / `enable --now` itself, so a fresh install needs no
  hand-authored unit file. Both values can still be passed as flags for
  non-interactive/scripted installs (Ansible, cloud-init, ...); a
  non-systemd host enrolls and is told to run `abyssal-agent run`
  directly instead of failing. If it isn't already running as root, it
  asks (`Run this with sudo now? [Y/n]`, default yes) and re-execs itself
  under `sudo` (`std::os::unix::process::CommandExt::exec`, replacing its
  own process image, the same pattern common install scripts use) rather
  than failing partway through with a permission error -- declining, or
  running fully non-interactively, tells you to re-run as root instead of
  guessing.

### Fixed

- `Dockerfile`'s dependency-caching layer never learned about the new
  `crates/workflows` workspace member -- it copied every other member's
  `Cargo.toml` and stubbed its source for the dependency-only build, but
  not this one, so `cargo build --release --workspace` failed immediately
  trying to resolve a workspace member whose manifest was never copied
  into the build context. Caught by an actual CI Docker build failure
  (exit code 101 on the stub-and-build step), not just local `cargo
  build` (which sees the real source tree and never hits this). Fixed
  with one more `COPY` and one more entry in the stub-generation loop,
  verified by replicating the same Cargo.toml-only-copy-then-stub layer
  in isolation.
- `Dockerfile` never copied the new root-level `VERSION` file into the
  build stage, so `crates/web/src/update_check.rs`'s
  `include_str!("../../../VERSION")` would have failed the real Docker
  build outright, not just at runtime. Caught by actually building the
  image, not just `cargo build` locally, and fixed with one more `COPY`
  alongside the existing `crates`/`migrations` copies.
- `abyssal-agent run --enrollment-token <token>` failed with "unexpected
  argument" whenever a generated token happened to start with `-`
  (roughly a 1-in-64 chance -- tokens are base64url, which uses `-` as a
  real alphabet character, not just an artifact of some tokens). clap was
  reading the leading `-` as the start of a new flag rather than as part
  of the token's value. Both `--enrollment-token` flags (`run` and the
  new `install`) now set `allow_hyphen_values`, which was the actual
  fix -- quoting the value or using `--flag=value` does not reliably
  route around this in clap's default parsing.
- The release workflow's packaged `abyssal-arsenal`/`abyssal-agent`
  binaries weren't guaranteed to be executable after extraction,
  depending on the CI runner's umask at the `cp` step -- `chmod +x` is
  now explicit in the packaging script rather than assumed from the
  build output's own permissions.

## [0.1.0] - 2026-09-18

### Added

- **Platform core**: Axum + MariaDB (via sqlx) control-plane server. Local
  username/password authentication with Argon2id hashing, opaque
  database-backed sessions, and a first-run `/setup` wizard that creates the
  initial administrator (public self-registration stays disabled until an
  admin re-enables it).
- **Role-based access control**: a fixed, typed `Permission` catalog, roles
  as named permission sets, fail-closed enforcement checked explicitly in
  every protected handler, and a built-in role set (Super Admin, System
  Admin, Network Admin, Security/OPSEC Admin, Regular User).
- **Audit logging**: an append-only `audit_log` table and a typed
  `AuditAction` catalog covering login/logout, user and role management,
  module toggles, configuration changes, and executed commands. The
  `/admin/audit` page provides filtering, pagination, and CSV export.
- **Module system**: an `Arsenal` trait and `ModuleRegistry` covering all 23
  arsenals (`cystoolbox`, `cadavault`, `necrolink`, `postmortem`,
  `reliquary`, `mortiscope`, `incarnation`, `resurrection`, `necropsy`,
  `necropolis`, `obituary`, `reanimation`, `ossuary`, `catacomb`, `parish`,
  `apothecary`, `grimoire`, `cryptkeeper`, `defleshing`, `vivisection`,
  `inquest`, `thanatos`, `panopticon`). Each is registered with real
  metadata, permission gating, and -- as of this changelog -- real
  capabilities; see the individual arsenal entries below for what each one
  actually does.
- **Controlled execution layer**: an `Operation` trait and `Executor` with
  permission checks, timeouts, cooperative cancellation, and mandatory audit
  records for every attempt, plus an explicit confirmation requirement for
  destructive operations.
- **Agent / control-plane architecture**: a standalone `abyssal-agent`
  binary that runs on a managed Linux host and connects outbound to the
  control plane over an authenticated WebSocket (`/ws/agent`). Includes host
  enrollment via short-lived, single-use tokens (`/admin/hosts`,
  `/api/hosts/enroll`), a live connection registry, host
  online/offline status and revocation, and `Executor::execute_on_host()`
  for dispatching a fixed, versioned whitelist of operations
  (`AgentOperation`) to a specific host. See the Cystoolbox, Cadavault, and
  Apotheosis entries below for the full current operation set.
- **Cystoolbox arsenal** (first arsenal with real capabilities): a
  per-host admin page (`/arsenals/cystoolbox`) listing online managed hosts
  with System Overview, Resource Usage (memory + disk), and Logged-in Users
  as read-only operations (`systems.view`); Set Hostname as a Write
  operation (`systems.manage`, no confirmation required); and Reboot Host as
  a Destructive operation (`systems.manage`) requiring explicit
  confirmation. Proves the full Read/Write/Destructive spectrum of the
  execution layer against a real managed host, not just in local unit
  tests. Hostnames are validated (RFC 1123 label rules) on both the control
  plane and the agent -- the agent never trusts a wire value just because
  the control plane already checked it.
- **Cadavault arsenal** (second arsenal with real capabilities): a
  per-host admin page (`/arsenals/cadavault`) with Firewall Status,
  Listening Ports (`ss -tulpn`), and Recent Auth Log (sshd journal) as
  read-only operations (`security.view`); Allow Port as a Write operation
  (`security.manage`, no confirmation required); and Enable Firewall as a
  Destructive operation (`security.manage`) requiring explicit
  confirmation since it can cut off remote access. Firewall operations
  auto-detect which management tool is actually present on the host
  (firewalld, ufw, nftables, or iptables, in that priority order) rather
  than assuming one -- the same detect-don't-assume approach the original
  bash toolbox used for package managers. Direct nftables rule management
  and "enable" for raw nftables/iptables are intentionally unsupported
  (clear error instead of a guess at an unfamiliar ruleset's table/chain
  layout); port/protocol input is validated on both the control plane and
  the agent, matching the hostname validation pattern.
- **Necrolink arsenal** (third arsenal with real capabilities): network
  interfaces (`ip addr show`), routes (`ip route show`), DNS resolver
  configuration, and active TCP/UDP connections (`ss -tuanp`, complements
  Cadavault's listening-only view with a diagnostics-focused "what's
  connected right now" one) as read-only operations (`network.view`); a
  Connectivity Check (ping + DNS lookup against an operator-supplied
  target); bringing a network interface up (Write, `network.manage`) or
  down (Destructive, confirmation required -- can cut off remote access);
  and an active network scan via nmap TCP connect scan against an
  operator-supplied target/CIDR/hostname (Destructive, confirmation
  required, gated by a new dedicated `network.scan` permission --
  Super Admin only by default, independent of `network.manage` -- since it
  sends real traffic to a third-party target rather than managing the host
  itself). DNS configuration auto-detects systemd-resolved
  (`resolvectl status`) vs. falling back to reading `/etc/resolv.conf`
  directly. Scan/connectivity/interface targets are validated (IPv4
  address, IPv4 CIDR, or hostname; explicitly rejects anything starting
  with `-`) on both the control plane and the agent, matching the
  hostname/port validation pattern from the first two arsenals.
- **Parish arsenal**: Linux user, group, and account administration on a
  managed host (`/arsenals/parish`) -- listing users and groups, viewing a
  single account's detail (`id`) as read-only operations
  (`host_users.view`); creating a user or group, and adding/removing group
  membership, as Write operations (`host_users.manage`, no confirmation
  required); locking and unlocking an account as Write operations; and
  deleting a user or group as Destructive operations requiring
  confirmation. Deliberately gated by new, dedicated
  `host_users.view`/`host_users.manage` permissions rather than reusing
  the control plane's own `users.*` permissions -- managing who can log
  into Abyssal Arsenal itself and managing real OS accounts on the
  servers it administers are different responsibilities that were never
  meant to imply each other. The `root` account is hard-refused for lock
  and delete operations regardless of caller permissions, a check the
  agent enforces itself rather than trusting the control plane alone.
- **Catacomb arsenal**: filesystem inspection, maintenance, and repair on
  a managed host (`/arsenals/catacomb`) -- directory usage breakdown and
  finding files above a size threshold as read-only operations
  (`storage.view`); a filesystem check dry run and trimming a mounted
  filesystem (`fstrim`) as Write operations; and a real filesystem repair
  (`fsck -y`) as a Destructive operation requiring confirmation, with a
  mandatory mount-state check refusing to run against a currently-mounted
  device (repairing a live filesystem risks corrupting it further). Fixed
  a real bug found during live verification: `fsck`'s exit code is a
  bitmask of outcomes (clean, errors corrected, reboot needed, errors
  left uncorrected, ...), not a simple success/failure signal, so a naive
  "non-zero means failure" check misreported a successful repair as
  having failed.
- **Apothecary arsenal**: Linux package management on a managed host
  (`/arsenals/apothecary`), auto-detecting whichever of apt/dnf/yum/
  pacman/zypper is actually present rather than assuming one -- listing
  installed packages, searching the package index, viewing a single
  package's detail, and listing upgradable packages as read-only
  operations (`systems.view`); refreshing the package index and
  installing/upgrading a package as Write operations (`systems.manage`);
  and removing a package as a Destructive operation requiring
  confirmation. Fixed a real dnf5 compatibility bug found during live
  verification on a real Fedora host: `dnf list installed` (the classic
  dnf4 positional-keyword syntax) is parsed by dnf5 as a literal search
  for a package named "installed," silently returning no results instead
  of the real installed-package list -- fixed by switching to
  `dnf list --installed`, valid on both dnf4 and dnf5.
- **Ossuary arsenal**: disk, partition, LVM, RAID, volume, mount, and
  storage management on a managed host (`/arsenals/ossuary`). A
  conservative tier (partition table/LVM/RAID summaries, mounting and
  unmounting, extending a logical volume) is available by default, same
  as every other arsenal. A high-risk tier -- partition table create/
  delete, RAID array create/stop, LVM physical/volume-group/logical-
  volume create and remove, and creating a filesystem (`mkfs`) -- is
  gated behind a new admin-configurable Settings toggle
  (`ossuary.high_risk_storage_ops_enabled`), off by default, checked at
  every entry point that leads to dispatching one of these operations, in
  addition to (never instead of) the type-to-confirm each one still
  requires individually. This is the first use of that "second gate"
  pattern in the platform: for operations whose blast radius is
  categorically worse than a normal Destructive action (a single wrong
  device path can destroy a disk instantly and irrecoverably), requiring
  confirmation alone isn't enough -- an admin has to have deliberately
  decided, in advance and separately from any one action, that this
  class of operation is allowed to run at all.
- **Grimoire arsenal**: configuration management and repeatable system
  configuration on a managed host (`/arsenals/grimoire`) -- two tool-
  owned drop-in files, `/etc/sysctl.d/99-abyssal-arsenal.conf` and
  `/etc/cron.d/abyssal-arsenal`, deliberately never an arbitrary or
  pre-existing shared file (editing something like `/etc/hosts` in place
  risks corrupting it through a string-manipulation bug; a dedicated
  file this tool always fully owns and re-renders from scratch cannot
  have that failure mode). Viewing either managed file is a read-only
  operation (`systems.view`); setting or removing a single sysctl key or
  cron job is a Write operation (`systems.manage`); clearing an entire
  managed file is a Destructive operation, type-to-confirm on the
  hostname (there's no single named target for "delete everything this
  tool manages," matching the same pattern Obituary's journal vacuum and
  Defleshing's clear-tmp use).
- **Inquest arsenal**: active incident containment and remediation on a
  managed host (`/arsenals/inquest`) -- listing blocked IPs, isolation
  status, and quarantined files as read-only operations
  (`incidents.view`); blocking/unblocking a specific remote IP and
  quarantining/restoring a file as Write operations (`incidents.respond`,
  auto-detecting nftables vs. iptables); permanently deleting a
  quarantined file as a Destructive operation; and full host network
  isolation (block all traffic except the control plane's own
  connection) as the platform's highest-severity Destructive operation,
  gated behind a second, admin-opt-in Settings toggle
  (`inquest.host_isolation_enabled`, off by default) mirroring Ossuary's
  high-risk pattern, since a wrong edge case (NAT, a DNS-based
  control-plane address, a multi-homed host) can sever the agent's own
  manageability with no remote way to undo it. Isolation is built as a
  single atomic `nft -f`/`iptables-restore` transaction specifically to
  avoid a real race: a chain's drop policy takes effect the instant it's
  created, so applying it and its control-plane-accept exception as
  separate sequential commands would open a window where the agent's own
  connection has nothing accepting it. Quarantined files are renamed to
  encode their own restore path (`<timestamp>__<percent-encoded original
  path>`), so restoring one never depends on an admin-retyped, and
  therefore arbitrary, destination path.
- **Apotheosis**: time-boxed sudo elevation for managed hosts, modeled on
  Cockpit's "Administrative access" toggle. An admin with the new
  `hosts.elevate` permission (Super Admin only by default) can elevate a
  connected host's agent from `/admin/hosts` by submitting its sudo
  password; the agent validates it via `sudo -S -v` (the same mechanism
  interactive `sudo` already uses) and starts a 20-minute sliding idle
  window during which privileged operations run as `sudo -n` instead of
  failing outright. De-escalates automatically on idle timeout, or
  explicitly via a De-escalate button (which also runs `sudo -k`). The
  password is never persisted anywhere -- not hashed, not plaintext -- on
  either the control plane or the agent; it's held in memory only long
  enough to hand to `sudo` and is then actively zeroized
  (`zeroize::Zeroizing`), with `AgentOperation`'s `Debug` impl
  hand-written to redact it as a backstop. Elevating without TLS in front
  of the control plane produces a warning (not a hard block), matching the
  existing local-testing posture elsewhere in the app.
- **Host removal**: revoking a host (`/admin/hosts/<id>/revoke`) only ever
  invalidated its credential -- it never took the host out of the list,
  and a revoked host was indistinguishable from a merely-offline one.
  Revoked hosts now show a "Revoked" badge, and a new, separate "Remove"
  action (`/admin/hosts/<id>/remove`, `hosts.manage`, confirmation
  required) hard-deletes the host row entirely; its audit history is
  unaffected since the audit log never referenced hosts by foreign key.
  Removal doesn't attempt to reach out and uninstall the agent remotely
  (often impossible anyway, since removing a host is frequently exactly
  what you do once it's already offline/decommissioned) -- it shows a
  copy-paste uninstall command instead, the same UX as the enrollment
  command.
- **Cryptkeeper arsenal**: secrets, credentials, certificates, keys, and
  sensitive configuration on a managed host (`/arsenals/cryptkeeper`) --
  listing SSH host keys and a user's authorized_keys (always fingerprinted
  via `ssh-keygen -lf`, never showing raw key material), discovering TLS
  certificates and viewing one's full detail, and scanning common
  locations for insecurely-permissioned private keys/authorized_keys
  files, all as read-only operations (`security.view`); generating a new
  SSH keypair and tightening a file's permissions to one of a fixed safe
  set (600/400/640/700, never loosening) as Write operations
  (`security.manage`); and removing one authorized_keys entry by its
  exact fingerprint, or permanently deleting an SSH keypair, as
  Destructive operations requiring confirmation. `ViewSensitiveFile`
  deliberately only ever reads a path the admin names explicitly --
  never an automatic crawler scraping the whole filesystem for anything
  that looks like a secret -- and its result does show real plaintext
  content, a deliberate design choice: the control plane is the trusted
  administrator surface for hosts it already fully manages, not an
  untrusted party, unlike a zero-knowledge password manager.
- **Thanatos arsenal**: security telemetry collection, threat detection,
  event correlation, endpoint monitoring, and security alerting
  (`/arsenals/thanatos`). Tails a managed host's security-relevant logs
  (`/var/log/auth.log` or `/var/log/secure`, falling back to `journalctl`
  for `sshd`/`sudo`/`su`/`systemd-logind` on hosts with neither) and
  classifies each line against a fixed, ordered rule table into a
  severity (Low/Medium/High) and a label, as a read-only, on-demand
  operation (`security.view`). The control plane persists every
  classified event (deduplicated by content hash, so re-scanning the
  same tail window is a harmless no-op) and runs a correlation check --
  5 or more High-severity events for one host within 5 minutes raises a
  `Critical` finding, cooldown-limited to one alert per host per window
  -- which is also pushed out through the existing notification
  infrastructure to an admin-configured recipient list
  (`thanatos.alert_recipients`) when one's set. A new unattended,
  fixed-interval background sweep (`abyssal_web::spawn_thanatos_sweep`,
  the second task of its kind after the elevation-expiry sweep) runs
  this same scan-and-correlate pipeline across every connected host on
  its own, gated behind an off-by-default Settings toggle
  (`thanatos.monitoring_enabled`) since it's meaningfully different in
  kind from Ossuary's/Inquest's high-risk gates -- it doesn't guard
  against one catastrophic action, it guards against an admin being
  surprised that something is reading and storing security-log content
  across their whole fleet automatically; manual, admin-triggered scans
  are unaffected by the setting either way. Deliberately scoped short of
  a full push-based EDR agent (no eBPF, no continuous telemetry stream)
  -- that's a genuinely different order of complexity (a new toolchain,
  a transport the current pull-based agent protocol doesn't have, a
  persisted correlation-rule engine) planned as a later phase, not
  something folded into this pass. Fixed a real bug found during live
  verification: the journal fallback's initial `journalctl -u sudo`
  silently returned nothing, since `sudo` is a one-off child process,
  not a systemd unit -- its PAM messages (including the "authentication
  failure" line the rule table matches on) are tagged with a syslog
  identifier instead, needing `journalctl -t sudo`, a genuinely
  different flag.
- **Password policy**: local account passwords now require at least 15
  characters, an uppercase letter, a lowercase letter, a number, and a
  special character, enforced server-side (`abyssal_auth::password::
  validate_strength`) on `/setup`, `/register`, and admin-created users. A
  "Generate strong password" option produces a 20-character
  cryptographically random password satisfying the policy while excluding
  visually ambiguous characters (`I`, `O`, `l`, `o`, `0`, `1`).
- **Web UI**: server-rendered HTML (Askama), dark theme by default with a
  light theme toggle, no separate JavaScript build pipeline. Destructive
  actions require a real confirmation page rather than a client-side
  dialog. Security headers (CSP, `X-Frame-Options`, `X-Content-Type-Options`,
  `Referrer-Policy`) applied to every response.
- **Notifications**: a `NotificationProvider` trait and dispatcher with a
  working SMTP provider; additional channels are a documented extension
  point, not stubbed-out placeholders. Thanatos's correlation alerts are
  the first real caller of the dispatcher (see the Thanatos entry above).
- **Deployment tooling**: multi-stage `Dockerfile` with dependency-layer
  caching across the full workspace, `docker-compose.yml` (MariaDB + app,
  optional Caddy reverse-proxy profile), an interactive `install.sh`, and
  `scripts/migrate.sh` / `backup-db.sh` / `restore-db.sh`.
- **CI**: `cargo check`, `cargo test`, `cargo clippy -D warnings`,
  `cargo fmt --check`, and a Docker build-validation job on every push/PR;
  separate workflows publish the control-plane image to GHCR and package
  release binaries for both `abyssal-arsenal` and `abyssal-agent`.
- **Panopticon arsenal**: network visibility and access control --
  discovery, device inventory, and topology mapping across the LAN, run
  from the control plane itself (`/arsenals/panopticon`), not dispatched
  to any one host's agent -- network discovery has to work on devices
  that may never carry an agent at all. The first real use of
  `Executor::execute()` (the in-process counterpart to
  `execute_on_host()`, previously scaffolded but never actually called):
  a discovery scan runs an nmap TCP connect scan directly from the
  control plane's own process (`network.scan`, Destructive, type-to-
  confirm on the target, the same "only scan targets you're authorized
  to scan" posture Necrolink's own network scan already established),
  parses the results, and upserts each discovered device into a
  persisted inventory with best-effort MAC correlation from the control
  plane's own kernel neighbor table. Devices whose IP matches a
  currently enrolled host's last-known connecting address (a new
  `hosts.last_seen_ip` column, captured once at WebSocket connect time)
  show as "Managed"; everything else shows as "Unmanaged." A topology
  view groups the inventory by inferred /24 subnet -- deliberately not
  real L2/switch topology, which would need SNMP/LLDP access this
  platform doesn't have. Viewing the inventory and topology is
  `network.view`; removing a stale device from the inventory
  (`network.manage`) is Destructive, type-to-confirm on the IP.
- **Web UI overhaul**: a full pass on navigation and workflow across all 23
  arsenals, done in seven phases from least to most intensive.
  - **Account menu**: the top-nav dropdown shrank to identity and a link to
    a new `/account` page, which now holds the theme toggle and timezone
    selector that used to clutter the dropdown itself.
  - **Settings page**: rebuilt as a uniform list of rows (label, one-line
    description with a "learn more" expand, control aligned right) grouped
    into Access & Registration, Elevation & Risk Controls, and Monitoring &
    Alerts, replacing the previous inconsistently-sized cards.
  - **Consistency pass**: the `.kind-read`/`.kind-write`/`.kind-destructive`
    card border markers (defined in CSS but under-applied) now appear
    consistently across every arsenal's host page, and stray redundant
    inline styles were removed in favor of the existing spacing scale.
  - **One elevation control per host page**: previously, every action form
    on a host's page carried its own optional sudo-password field --
    Cystoolbox's page alone had four. Elevating is now a single, explicit
    "Elevate this host" control near the top of the page, shown only while
    not elevated; every other action form no longer carries a password
    field of its own. `Executor::execute_on_host()` and the per-arsenal
    `run_read_op`/`run_write_op`/`run_destructive_op` helpers no longer
    thread a password through every action, since elevation always happens
    through the one dedicated route first.
  - **Arsenal navigation**: the dashboard's module grid is now grouped by
    category (Operate, Observe, Defend, Preserve/Recover) into collapsible
    sections, with a server-side search box (`?q=`) and a new pin/unpin
    feature (`user_pinned_modules` table) that surfaces favorited arsenals
    in their own row above the grouped sections.
  - **Global host context**: a persistent host switcher in the top nav
    (`abyssal_selected_host` cookie, the same pattern as the existing theme
    cookie) that stays selected across arsenals. Every per-host arsenal's
    landing page now redirects straight to the selected host's page instead
    of showing the picker, falling back to the picker if the selected host
    is offline or nothing is selected.
  - **Dashboard redesign**: the permanent "Active tasks" placeholder is
    replaced with a real Fleet Health overview (host count/online-offline,
    open Thanatos alerts, hosts an unattended health sweep has flagged, and
    the most recent Reliquary backup). A new `AgentOperation::label()`
    gives every operation a human-readable phrase (e.g. `Reboot` ->
    "Rebooted"), which the audit trail now records alongside a
    Read/Write/Destructive kind tag; "Recent activity" uses this to show
    summarized entries like "Rebooted -- WEB-01" instead of a raw
    `SYSTEM_COMMAND_EXECUTED` row, and filters out routine reads entirely.
    A new background sweep (`abyssal_web::spawn_health_sweep`, the third
    task of its kind) polls `FailedServices` on every connected host every
    5 minutes and persists one snapshot row per host
    (`host_health_snapshots`); Reliquary now records every backup it
    creates (`backup_records`) so the dashboard can show fleet-wide backup
    status without dispatching to every agent on every page load.

### Fixed

- `HostConnectionRegistry::unregister()` never cleaned up requests still in
  flight to the connection that just dropped -- a `dispatch()` call waiting
  on a response from a host whose connection closed mid-request (e.g. a
  stale agent build disconnecting because it can't deserialize a newer
  `AgentOperation` variant, then reconnecting) would silently burn its
  *entire* timeout before failing, rather than failing immediately with
  the existing, clearer "host disconnected before responding" error.
  `unregister()` now also drops every pending request for that host,
  which resolves them right away via the dispatch loop's existing
  connection-closed handling. Caught live: every Necrolink read operation
  against a real host was timing out after exactly 10 seconds instead of
  surfacing an obvious error, traced to the host's agent build predating
  this session's new `AgentOperation` variants.
- `abyssal-agent`'s command runner now treats a non-zero exit code as a
  failure, not just a spawn error. Previously, a command that ran but
  failed partway (e.g. `hostnamectl` refusing for lack of privilege) came
  back as a reported success with empty-looking output -- silently
  claiming something happened when it hadn't. Caught while verifying Set
  Hostname; the same fix applies to every operation, including Reboot,
  where reporting a failed reboot as successful would have been worse.
- `abyssal-agent`'s enrollment step now verifies the credentials file's
  directory is actually writable *before* calling the control plane's
  enrollment endpoint, not after. The endpoint consumes the (single-use)
  enrollment token as soon as it accepts the request, before returning a
  credential; if the agent then failed to persist that credential locally
  (e.g. no permission to create `/etc/abyssal-agent` without root), the
  token was already unrecoverably burned and the run had to fail with a
  filesystem error that gave no hint the enrollment itself had actually
  succeeded server-side. Now a local write-permission problem fails fast,
  before the token is spent.
- The `/admin/hosts` enrollment-token banner now notes that
  `abyssal-agent` needs to be built/installed on the target host first --
  the copy-paste command alone gave no indication the binary wasn't just
  already there. `crates/agent/README.md` gained a proper "Building and
  installing" section, including the `sudo`-vs-`cargo install` gotcha
  found while writing it: `cargo install --path crates/agent` puts the
  binary in `~/.cargo/bin`, which is on the invoking user's `PATH` but not
  on `sudo`'s own restricted `secure_path` -- `sudo abyssal-agent` then
  fails with `command not found` even though it runs fine unprivileged.
  The recommended path installs to `/usr/local/bin` instead (also what the
  systemd unit example already assumed).
- Cystoolbox's `SetHostname` and `Reboot` hardcoded systemd-specific
  commands (`hostnamectl set-hostname`, `systemctl reboot`), which fail
  outright on non-systemd distros (Alpine/OpenRC, Void/runit, Devuan,
  Gentoo with OpenRC, ...) -- the exact class of bug Cadavault's firewall
  backend detection was already built to avoid. New
  `crates/agent/src/init_system.rs` detects systemd via `/run/systemd/
  system` (the same signal systemd's own `sd_booted()` uses) and falls
  back to `hostname` + writing `/etc/hostname` directly (via a new
  stdin-piping primitive, `process::run_command_with_stdin` /
  `ElevationState::run_with_stdin`, added because there was no existing
  way to write a file's contents through the agent's "explicit argument
  vectors, never a shell string" execution discipline) and plain `reboot`
  on non-systemd hosts. Live-verified against a real non-systemd host, not
  just the code: ran a container-native agent build inside a disposable,
  genuinely non-systemd Debian container on the same Docker network as the
  control plane, dispatched a real `SetHostname` through the web UI, and
  confirmed both the runtime hostname and `/etc/hostname` changed
  correctly; separately confirmed `Reboot`'s command selection correctly
  chose `reboot` over `systemctl` (the container's minimal image had no
  init package installed at all, so it failed with a clear, honest "no
  such file" error until a real init package was installed, at which
  point `reboot` was where every real non-systemd host's init package --
  `sysvinit-core`, `runit-init`, etc. -- puts it).

### Security

- Upgraded `sqlx` from 0.7.4 to 0.8.6, resolving four Dependabot alerts: a
  reachable panic in CRL parsing and two name-constraint validation issues
  in the transitively-pulled `rustls-webpki` 0.101.7 (RUSTSEC-2026-0104,
  RUSTSEC-2026-0099, RUSTSEC-2026-0098 -- all came from sqlx-core's old
  `rustls` 0.21 dependency, now replaced by the same modern `rustls` 0.23
  stack already used elsewhere in the workspace), and a binary protocol
  misinterpretation issue in sqlx itself from truncating/overflowing casts
  (RUSTSEC-2024-0363). No API changes needed on our side (runtime-checked
  queries only, no compile-time `query!` macros); verified against a real
  MariaDB that migrations, login, and admin page reads/writes all still
  work correctly post-upgrade. Also incidentally dropped two now-unused
  unmaintained transitive dependencies (`paste`, `rustls-pemfile`).

### Changed

- Project license set to AGPL-3.0-or-later (Copyright (C) 2026 AbyssalOath).
- **Apotheosis moved out of `/admin/hosts` into per-host arsenal pages.**
  The standalone Elevate/Check Elevation/De-escalate controls are gone
  from the hosts list; `/admin/hosts` is back to being purely host
  management (enroll, revoke, remove). In their place:
  - `cystoolbox` and `cadavault` changed from a single page listing every
    host with inline per-host buttons to a host picker
    (`/arsenals/<name>`) that leads to a dedicated per-host page
    (`/arsenals/<name>/<host_id>`) -- one host in view at a time, matching
    how elevation is itself scoped per host.
  - Every action form on a host's page carries an optional sudo password
    field, shown only while that host isn't already believed elevated.
    Submitting one elevates first and, only on success, proceeds to run
    the actual action in the same request -- no separate confirmation
    round trip. Destructive actions' own confirm pages (Reboot, Enable
    Firewall) carry the same field.
  - A new "Apotheosis" item in the top nav (visible only with
    `hosts.elevate`) pulses red whenever at least one host is believed
    elevated and opens a panel listing every such host with remaining
    time and a De-escalate button -- a status/control surface, not itself
    where elevation happens.
  - New `abyssal_hosts::ElevationTracker`: a lightweight, best-effort,
    control-plane-local mirror of which hosts are believed elevated,
    purely so the UI above can render without an agent round-trip on
    every page load. Explicitly not a security boundary -- see
    "Apotheosis" in [ARCHITECTURE.md](ARCHITECTURE.md).

### Known limitations

- `LoginLimiter` and `HostConnectionRegistry` are in-memory and
  process-local; a multi-instance control plane would need both backed by
  shared state.
- SSO/OIDC and non-SMTP notification providers (Telegram, Slack, Teams,
  Discord) are not implemented yet; all 23 arsenals now have real
  capabilities, so this is the remaining gap in the originally-planned
  scope.
- Thanatos is a pull-based, on-demand/periodic-sweep telemetry collector,
  not a continuous push-based EDR agent -- no eBPF, no live event stream.
  That's a deliberate, documented scope boundary for now (see the
  Thanatos changelog entry above), not an oversight.
- No Tauri desktop client yet; `/api/health` and `/api/me` establish the
  API seam it would use.
- Reliquary's native backups (GitHub issue #9) have no deep verify
  (scratch-database restore + `CHECK TABLE` + row-count comparison), only
  quick verify (checksum/manifest/readability); no remote/cloud storage
  destination yet, though `StorageDestination`/`BackupProvider` are traits
  specifically so one can be added later without a refactor; and scheduled/
  unattended backups are always unencrypted, since there's nobody present
  to supply a passphrase. See
  [docs/reliquary-backups.md](docs/reliquary-backups.md).
