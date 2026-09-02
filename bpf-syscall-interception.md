# bpf() Syscall Interception as the New Rootkit Frontier (2025–2026)

**Author:** Kenshin Himura of DTrust  
**Abstract.** Between October 2025 and August 2026, eBPF abuse moved out of the proof-of-concept lab and into production: a financially motivated intrusion inside an AWS/EKS environment (LinkPro), two developer supply-chain attacks (Scales/Atomic Arch on the Arch User Repository, IronWorm on npm), and an open-source implant presented at DEF CON 34 (Phantasma). What sets these cases apart from earlier BPF rootkits is a single technique: they intercept the `bpf()` syscall itself, returning `-ENOENT` to ID-enumeration calls so that `bpftool`, forensic inspection, and any sensor that walks BPF object IDs see nothing at all. This paper argues that post-load introspection of the eBPF subsystem can no longer be treated as trustworthy, that the decisive detection window is the program-load event (or earlier), and that defenders' own tooling now shares the exact kernel layer an attacker with root or CAP_BPF can contest. We synthesize the verified 2025–2026 case record, correct several widely repeated mislabels, and catalog the forensic residue that implants leave despite their self-hiding. We close with concrete hunting hypotheses for detection teams.  
**Keywords:** eBPF; kernel rootkit; BPF introspection; syscall interception; detection engineering; DFIR; software supply chain; EDR; Linux kernel security; rootkit detection.  

---

## 1. Introduction

For a decade, the Linux rootkit arms race had a stable shape: a loadable kernel module (LKM) hooks the syscall table or ftrace callbacks, and defenders counter with kernel-integrity checks that detect exactly that — table hooks, module taint, suspicious ftrace registrations. eBPF changed the problem before most detection stacks noticed. eBPF programs are not kernel modules: they load through a verifier, leave no module on the `lsmod` list, taint nothing, and can attach to tracepoints, kprobes, and network drivers in ways that look, to the kernel, like legitimate observability.

The academic and red-team communities demonstrated this years ago. TripleCross and ebpfkit were public by 2021. What is new in the 2025–2026 window is that eBPF abuse left the lab and became operational. Three independent, mutually corroborating artifacts — a CSIRT teardown of a real cloud intrusion, two supply-chain campaigns, and a DEF CON demo — show the same maturation: process/file/network hiding as a baseline, plus a second generation of techniques aimed directly at the tools defenders built on BPF.

The narrow contribution of this paper is not "eBPF rootkits exist." It is a structural claim: the introspection plane itself — `bpftool`, ID-walking sensors, and everything that depends on post-load enumeration — is now actively subverted by implants. Load-time visibility is the only reliable detection window. Defenders' tooling shares the exact kernel layer an attacker with root or CAP_BPF can contest. We document the mechanics from primary sources, correct claims that the security press has repeated inaccurately, and translate the finding into hunting hypotheses grounded in forensic residue these implants leave behind.

The paper proceeds as follows. Section 2 covers the background a detection engineer needs. Section 3 presents the verified evidence base. Section 4 corrects the record. Section 5 analyzes the detection gap. Section 6 examines the recursive problem of eBPF-based EDR. Section 7 catalogs forensic residue and what defenders can still trust. Section 8 offers hunting hypotheses. Section 9 states limitations. Section 10 concludes.

---

## 2. Background: why eBPF is both the sensor and the blind spot

eBPF (extended Berkeley Packet Filter) lets programs run inside the kernel in a constrained virtual machine. Programs are written in a restricted C subset, compiled to BPF bytecode, checked by an in-kernel *verifier* for memory safety and termination, JIT-compiled, and attached to hooks: tracepoints, kprobes/kretprobes, network drivers (XDP), traffic control (TC), socket operations, and Linux Security Module callbacks.

Three properties matter for this paper:

1. **No module footprint.** A loaded BPF program is not a kernel module. Classic integrity tooling that scans for `lsmod` discrepancies, syscall-table hooks, or module taint does not see it.
2. **Syscall-level truth manipulation.** BPF programs attached to tracepoints and kprobes can rewrite what syscalls return — the dirents `getdents64` produces, the contents of `/proc/net` reads, the netlink messages that populate `ss`. Every user-mode tool that reads the world through those syscalls — including EDR agents — sees a world the implant curates.
3. **Self-reference.** BPF objects are enumerated through the `bpf()` syscall (`BPF_PROG_GET_NEXT_ID`, `BPF_MAP_GET_NEXT_ID`, `BPF_LINK_GET_NEXT_ID`). A program that hooks `sys_bpf` can intercept those enumerations. The tool that lists BPF objects, and any sensor built on that listing, can be blinded by the very subsystem it inspects.

Point 3 is the key observation. The watch layer — the code that watches the kernel — is itself written in eBPF and enumerated through a syscall an eBPF implant can hook. The question of what remains trustworthy becomes urgent and specific.

---

## 3. The evidence base: eBPF implants leave the lab (2025–2026)

All items in this section were verified by direct extraction of the cited primary pages on 2026-09-02. Dates are publication dates unless noted.

### 3.1 LinkPro — a real cloud intrusion (Synacktiv CSIRT, 2025-10-14)

The strongest real-world datum is LinkPro, analyzed by Synacktiv CSIRT after a compromise of AWS-hosted infrastructure. Production servers were "particularly targeted by the attacking group for financial motives." The intrusion chain: initial access through a public Jenkins server (CVE-2024-23897), deployment of a malicious Docker image onto Amazon EKS clusters, container escape via a bind-mount of the host root, theft of kubelet tokens from other pods, and — months later — the eBPF backdoor plus additional implants on Kubernetes nodes.

LinkPro ships two eBPF modules:

- **"Hide"** attaches tracepoints on `sys_enter`/`sys_exit` of `getdents64` to rewrite directory-entry lengths, hiding map-listed files and PIDs from `ls`/`ps`. Critically, it attaches a tracepoint on `sys_enter_bpf` and a kretprobe on `sys_bpf`, recording ID-enumeration calls (`BPF_PROG_GET_NEXT_ID`, `BPF_MAP_GET_NEXT_ID`, `BPF_LINK_GET_NEXT_ID`) and returning `-ENOENT` through `bpf_override_return` for its own object IDs. `bpftool` goes blind. The technique requires `CONFIG_BPF_KPROBE_OVERRIDE` (present on Amazon Linux and Ubuntu 24.04); when unavailable, LinkPro falls back to `/etc/ld.so.preload` libc hooks — an admission that BPF self-hiding is the preferred path.
- **"Knock"** is an XDP program at the network driver level, upstream of the host firewall and packet capture. It watches for a TCP SYN carrying a magic window size (54321), drops that packet (XDP_DROP), opens a one-hour activation window for the source IP, and rewrites the inbound destination port to the implant's listener — including a checksum fix — before passing the packet on (XDP_PASS). A companion TC egress program rewrites the reply's source port back. The operator can connect to any firewall-allowed port (say, 443) and be transparently redirected to the backdoor. No socket is ever created on the observed port.

LinkPro was ultimately found because of what it did *not* hide: its maps and links remained enumerable — a bug in its own self-hiding. Synacktiv's investigation proceeded through enumeration. Its `bpf_printk` debug strings leaked into the kernel trace log (`/sys/kernel/debug/tracing/trace_pipe`) — strings such as "HIDING NEXT_ID" visible to any analyst. Section 7 returns to this.

### 3.2 Scales / "Atomic Arch" — the AUR orphan-adoption campaign (Sonatype 2026-06-11; CSA 2026-06-14; Sandfly 2026-06-24)

A single actor adopted roughly 1,500 orphaned packages on the Arch User Repository and laced PKGBUILDs to drop a credential stealer bundled with an embedded eBPF hiding rootkit (`scales.bpf.c`). Tracked by Sonatype as 2026-003775 with a CVSS of 8.7. The eBPF component pins maps named `hidden_pids`, `hidden_names`, and `hidden_inodes` under `/sys/fs/bpf` — names that become forensic artifacts — and hooks `getdents64`, `openat`/`read` (scrubbing `/proc/net`), `recvmsg` (filtering netlink so sockets vanish from `ss`), `socket`, `ptrace` (anti-debugging), and `sched_process_exec` (re-cloaking across exec). Process command lines are spoofed to mimic `kworker/0:3`; a Tor client masquerades as `dbus-daemon`. The Cloud Security Alliance research note on the campaign makes an observation central to this paper: many EDR products rely on eBPF themselves.

### 3.3 IronWorm — self-propagating npm worm (JFrog 2026-06-03; CSA 2026-06-09)

JFrog and CSA documented a 976 KB Rust implant distributed through npm packages published from a compromised account, self-propagating via forged, back-dated GitHub commits (roughly 57 malicious commits across organizations), harvesting AI/cloud credentials, and using Tor for command and control. Its stealth layer is an eBPF rootkit that hides the implant's own processes and connections from `ps`/`top`/`ls` and blocks ptrace attachment. JFrog assesses the operator as a "higher capability tier than typical opportunistic package poisoners."

One forensic detail matters: the BPF object was shipped unstripped, with debug information intact, exposing recoverable source structure to analysts. As Section 7 argues, embedded BPF objects and their metadata are first-order DFIR artifacts.

### 3.4 Phantasma — the introspection blind spot becomes a named research niche (DEF CON 34, August 2026)

At DEF CON 34's Demo Labs, Yll "0xBabar0ka" Berisha presented Phantasma, an open-source eBPF/XDP implant combining three techniques: (1) an XDP covert trigger that operates below firewalls and packet capture, (2) `getdents64` interception to hide processes, and (3) interception of the `bpf()` syscall to cloak loaded eBPF objects from `bpftool` and forensic inspection. It features magic-packet activation and an encrypted reverse shell. Its framing names the gap this paper argues is structural: eBPF "must be treated as an attack surface, not just a defense tool."

### 3.5 The verifier bug cadence of 2026 — a parallel thread

Independent of the implant cases, 2026 produced a steady stream of verifier and BPF-subsystem vulnerabilities, verified from CVE records (cve.org) and Red Hat:

- **CVE-2026-72111** (CVSS 8.8): in `check_mem_access()` on LSM-hook return values, `__mark_reg_s32_range()` intersects stale bounds instead of replacing them. The verifier believes an exact value while the runtime sees another — a verifier/runtime mismatch that bypasses memory-safety guarantees. Fixed in 6.12.103 / 6.18.40 / 7.1.5.
- **CVE-2026-31413** (CVSS 7.8): unsound scalar forking — `maybe_fork_scalars()` wrongly applied to `BPF_OR` — producing exploitable divergence and out-of-bounds map access within narrow kernel windows (6.12.75–80, 6.18.16–21, 6.19.6–11).
- **CVE-2026-53081**: a `regsafe()` base-ID inconsistency for `BPF_ADD_CONST` scalars allows incorrect state pruning. Red Hat rates it Moderate and has deferred the fix on RHEL 9/10 on the grounds that eBPF/XDP is root-only there.

The relevance to this paper is defensive reachability: the root-only assumption does not hold in container runtimes that still grant `CAP_BPF`/`CAP_PERFMON`, and it does not hold for WSL2 guests running real Linux kernels where unprivileged BPF has been re-enabled. Teams should treat verifier bugs as a second-stage primitive after a container or guest compromise, not as a local-only concern.

---

## 4. Corrections to the record

A synthesis of this case record must clear away claims that the security press has repeated inaccurately. Three items, verified against primary sources:

1. **UAT-10147 / "SPECTRE" is not an eBPF case.** Cisco Talos (2026-08-20) documented a Chinese-speaking, AI-assisted group deploying the SPECTRE backdoor with a Linux kernel rootkit named "Specter." The rootkit is an ftrace-based LKM — disguised as `acpi_pad.ko`, hooking syscall handlers, using signal-based IPC to a magic PID — not an eBPF program. Several news aggregators framed the story as "eBPF + kernel modules"; the primary source contradicts the eBPF characterization. SPECTRE remains valuable evidence that commodity criminal groups now operate below EDR on both Windows (BYOVD callback-unlinking) and Linux (kernel rootkits) — but it belongs to the LKM/ftrace lane. It should be cited as a contrast to eBPF, not as an instance of it.

2. **The "11 eBPF zero-days" of July 2025 never existed as CVEs.** A claim of eleven verifier vulnerabilities with "52–95% success PoCs" circulated in mid-2025. Linux kernel maintainers dismissed the report — no CVEs were assigned, no fixes were developed. The oss-security discussion (September 2025) concluded the submission was not sound. Distro guidance remains: `unprivileged_bpf_disabled=1` (or `2`) removes the unprivileged exposure class entirely.

3. **Popular academic catalogs are older than they look.** The widely-circulated `Botti01/eBPF-CVE-exploitation` repository is a course project cataloguing 2021–2024 verifier bugs against old kernels (CVE-2021-3444, CVE-2021-3600, CVE-2023-52452, CVE-2024-26589), with exploit runs performed under `nokaslr`/`nopti` — not a source for the 2025–2026 landscape.

A fourth negative finding: the Windows/eBPF leg has not materialized in this window. eBPF-for-Windows remains work-in-progress (its v1.5.0 release is labeled Pre-release even as its changelog claims stability — a contradiction we could not resolve). No in-the-wild abuse exists; security research remains thin since a 2022 Trellix finding. WSL2 runs the real Linux verifier, but unprivileged BPF has been disabled by default in the Microsoft-patched kernel since May 2022. "eBPF on Windows is the next frontier" is a prediction, not a 2026 threat. Papers that sell it as current reality are overclaiming.

---

## 5. The detection gap: why the stack above the kernel sees a sanitized world

Synthesizing the verified mechanics above, the gap has five distinct layers:

1. **User-mode EDR hooks sit above the lie.** eBPF rewrites syscall returns — dirents from `getdents64`, bytes read from `/proc/net`, netlink messages consumed by `ss`. Anything reading through those syscalls, agent-based sensors included, observes a world the implant curates.

2. **Classic kernel-integrity checks do not see eBPF.** No syscall-table patch, no module taint, no ftrace `IPMODIFY` registration on the host's lists — the exact signals that LKM/ftrace rootkits (like Specter) produce. Tools like Volatility's `check_syscall`/`lsmod`/`hidden_modules` are built to catch those. They remain necessary for the LKM lane but are structurally blind to the BPF lane.

3. **Post-load introspection is actively subverted.** Both LinkPro and Phantasma hook `sys_bpf` to blind ID enumeration. If the implant loads before the sensor or the investigator looks, `bpftool prog|map|link show` may simply report nothing. Detection guidance that depends on post-hoc BPF state is unsound against this generation of implants.

4. **XDP operates below the network telemetry.** LinkPro's magic-packet/port-rewrite C2 never binds a socket to the observed port. Host firewalls, packet capture, and netflow see a connection to a legitimate port; the correlation between firewall logs and host-side socket state breaks precisely because the rewrite happens at the driver, before the network stack.

5. **The decisive window is load time — and it is narrow.** Detection guidance converges on the same conclusion: catching the abuse requires visibility into `bpf()` syscalls — audit rules keyed on the first argument (`BPF_PROG_LOAD` = 5, `BPF_PROG_ATTACH` = 8) — tuned per environment because every eBPF-based monitoring tool generates its own BPF noise. Red Canary's phrasing captures the stakes: if you miss the load, you cannot trust the data you collect afterward.

---

## 6. The recursion: eBPF-based EDR as contested ground

The uncomfortable corollary is that the defender's own stack is now inside the blast radius. Microsoft Defender for Endpoint on Linux ships an eBPF-based event provider by default since agent 101.23082.0006. It dropped its AuditD path from 101.2408.0000 — process, file, and socket events now flow from BPF programs. Cilium Tetragon, Falco, and Tracee are eBPF-based by design. Typical eBPF-based EDR agents run tens to hundreds of programs, including `bpf_override_return` for their own protection.

The verifier proves memory safety; it does not prove intent. An attacker with root or `CAP_BPF` shares the exact kernel layer the sensor reads, can race the sensor for the same tracepoints, and — as LinkPro demonstrates — can hook the enumeration calls (`BPF_PROG_GET_FD_BY_ID` and friends) that a sensor's integrity self-check depends on. `bpftool` enumeration is itself hijackable through the same syscall hooks.

Two honest caveats bound this section. First, no public incident documents an attacker specifically neutering MDE-Linux, Tetragon, or Falco sensors — the gap is likely because fighting a sensor requires root; by that point the contest is already lost or the game has moved to stealth. Second, the absence of a public incident is not reassurance: the primitive (enumeration-hook hijack) is demonstrated in the wild by LinkPro. **No eBPF-based sensor should be the sole source of truth about kernel state.** The layer it reads is the layer an implant can own. There is also an availability angle: MDE-Linux's eBPF programs have themselves caused kernel panics on specific kernels (RHEL 8.1 with SAP; Oracle UEK 5.15.0-0.30.20) — defender-controlled eBPF destabilizing production is a reliability risk and, in adversarial hands, a potential denial vector.

---

## 7. Forensic residue: how implants leak, and what defenders can still trust

The most useful inversion for detection teams is this: the same cases show that self-hiding implants leak in characteristic ways. LinkPro was caught, after all.

Verified residue classes:

1. **Incomplete self-hiding.** LinkPro hid its program IDs but left its maps and links enumerable — precisely how Synacktiv's investigation proceeded. Post-compromise, enumerate everything (`bpftool prog|map|link show`) and treat any object that resists enumeration or any enumeration error as an anomaly.

2. **`bpf_printk` leakage into the kernel trace.** LinkPro's debug strings ("HIDING NEXT_ID…") were readable in `/sys/kernel/debug/tracing/trace_pipe`. Kernel trace logs are an out-of-band source the implant did not sanitize.

3. **Pinned-object inventory.** Scales pins maps with telltale names (`hidden_pids`, `hidden_names`, `hidden_inodes`) under `/sys/fs/bpf`. An inventory of pinned BPF objects — names, owners, creation context — is cheap and effective.

4. **Embedded BPF objects as static artifacts.** Loaders that embed BPF programs (via `bpf_object__open_mem`) ship an uncompressed BPF ELF. Those objects are carveable from the loader binary, and YARA rules on the EM_BPF machine type (`e_machine = 0xF7`) detect them. Synacktiv already ships such rules. IronWorm shipped its BPF object unstripped; Scales' build paths leaked through debug metadata (`/cloud/scales/…`). Unstripped BTF/DWARF metadata is an attribution gift.

5. **Out-of-band / agentless reads.** Because hiding operates on syscall returns, direct reads that bypass the lied-to syscalls still see truth: `stat /proc/<pid>` for listed-but-hidden processes, `/proc/<pid>/fd` for BPF file descriptors, and cross-view discrepancy analysis comparing `/proc`, `/sys`, and kernel structures.

6. **Runtime behavioral and statistical signals.** Hooks change kernel-function timing and behavior. Academic work (arXiv:2503.02402, "Trace of the Times," 2025) demonstrates rootkit detection through statistical, semi-supervised anomaly detection on kernel activity with high reported recall — a signature-free complement to the artifact classes above. Benchmarking work (eBPF-VulnBench, IEEE SANER 2026) is formalizing CVE-grounded malicious-bytecode detection baselines.

7. **Memory forensics with a BPF lens.** Existing Volatility3 Linux plugins (`check_syscall`, `lsmod`, `hidden_modules`) are necessary for the LKM lane but blind to taint-free eBPF. A small ecosystem of live-forensics workshops (e.g., fkie-cad's BPF rootkit workshop) is emerging to fill the gap. Teams should treat "Volatility says clean" as meaning "no LKM rootkit," not "no kernel compromise."

Architecture implication: detection must be layered so no single eBPF-based sensor is load-bearing. Load-time audit of `bpf()` calls must be the primary control. Post-incident, the residue classes above — not `bpftool` alone — are the reliable evidence sources.

---

## 8. Hunting hypotheses

Grounded in the verified mechanics, each hypothesis is testable with standard tooling:

- **H1 — Unauthorized BPF program load.** Alert on `bpf()` syscalls where the first argument is `BPF_PROG_LOAD` (5) or `BPF_PROG_ATTACH` (8) from processes that have never legitimately loaded BPF. Exclude the EDR, the container runtime, and monitoring agents. Tune per environment; establish a BPF-load baseline before relying on it.

- **H2 — Pinned-object anomalies.** Inventory `/sys/fs/bpf` for pinned maps/programs with suspicious names (e.g., `hidden_*`), unexpected owners, or creation times correlated with other intrusion signals. Scales' naming convention makes this trivially effective.

- **H3 — Enumeration resistance.** Run `bpftool prog|map|link show` and compare against `/proc/*/fd` BPF-file-descriptor discovery and kernel-state reads. Any object visible through one path but not the other — or any `-ENOENT` pattern on ID enumeration from a process that is not the implant — is a discrepancy worth investigating. This is the detection counterpart to LinkPro's own bug.

- **H4 — Kernel trace anomalies.** Monitor `/sys/kernel/debug/tracing/trace_pipe` for `bpf_printk` output from unexpected programs and for the absence of expected tracing activity after a known-good baseline.

- **H5 — Network-side correlation failure.** For hosts with sensitive egress, correlate firewall/flow logs with host socket state: connections to allowed ports that have no corresponding host-side socket, or TCP handshakes with anomalous window sizes, may indicate XDP/TC port-rewrite C2. LinkPro's magic packet uses window 54321. XDP link and TC clsact filter changes are host-side indicators.

- **H6 — Embedded-BPF static scanning.** Scan loaders and staged binaries for EM_BPF (0xF7) objects and unstripped BTF/DWARF metadata; feed YARA rules into the malware pipeline. Applicable to Scales, IronWorm, and future supply-chain-style implants.

- **H7 — Cross-view process de-cloaking.** Compare `ps`/`/proc` listings against agentless `stat /proc/<pid>` and kernel task_struct enumeration. Hunt for processes whose command lines mimic kernel threads (`kworker/0:3`) but which are not in the kernel's own thread list.

---

## 9. Limitations and open questions

This synthesis is bounded by what is publicly verifiable as of 2026-09-02.

- **No confirmed exploitation of the verifier CVEs in the wild.** CVE-2026-72111, CVE-2026-31413, and CVE-2026-53081 are real, dated, and reachable in specific configurations. None appears on CISA's KEV list, and we found no public in-the-wild exploitation. They are a reachability concern, not a confirmed incident.

- **Memory-forensics blindness is under-documented.** The claim that Volatility's Linux plugins miss taint-free eBPF rootkits rests on technical reasoning and secondary write-ups, not on a peer-reviewed comparative study in this window. Treat it as a design argument, not a measured result.

- **No public sensor-targeting incident.** We found no documented case of an attacker specifically disabling MDE-Linux, Tetragon, or Falco eBPF sensors. The risk argument is structural (LinkPro demonstrates the enumeration-hook primitive in the wild), not incident-based.

- **Secondary-source gaps.** Exact dates for some items rest on secondary reporting (flagged inline where applicable). The eBPF-for-Windows v1.5.0 stable/pre-release status is internally contradictory in its own release notes. DEF CON 34's exact dates are inferred from its 2026 schedule.

- **Scope.** This paper is defense-oriented analysis of public research and vendor disclosures. It deliberately omits operational exploit details and any weaponizable construction guidance.

---

## 10. Conclusion

Twelve months turned eBPF from a red-team curiosity into an operational rootkit lane with real victims: a cloud intrusion motivated by money, two supply-chain campaigns aimed at developers, and an open-source implant that names the endgame — hiding from the tools that were built on the same technology. The unifying lesson is structural. Detection architectures that trust post-load BPF state are unsound, because the state can be made to lie by the very subsystem it describes. The load event is the window. The forensic residue — incomplete hiding, `bpf_printk` leaks, pinned-object names, unstripped metadata, and cross-view discrepancies — is the safety net. No eBPF-based sensor should be the sole arbiter of kernel integrity, because the layer it reads is the layer an adversary can own. Teams that internalize this will treat eBPF as what it now is: an attack surface that happens to be wearing a defender's uniform.

---

## Sources and verification notes

All sources were retrieved directly (full-page extraction) on 2026-09-02 unless noted. URLs marked † were verified but their exact URLs were not retained in the research transcript; content claims from them are cited in-text by name and date. No URL, CVE, statistic, or quote in this paper was invented.

**Primary case sources**

1. Synacktiv CSIRT (T. Letailleur), "LinkPro: eBPF rootkit analysis," 2025-10-14. https://www.synacktiv.com/en/publications/linkpro-ebpf-rootkit-analysis
2. DEF CON 34 Demo Labs, "Weaponizing eBPF and XDP with Covert Triggered Reverse Shells" (Phantasma; Y. Berisha), Aug 2026. https://defcon.org/html/defcon-34/dc-34-demolabs.html
3. Cloud Security Alliance, "CSA Research Note: AUR Supply Chain eBPF Rootkit" (Scales / Atomic Arch), 2026-06-14. https://labs.cloudsecurityalliance.org/research/csa-research-note-aur-supply-chain-ebpf-rootkit-20260614-csa/
4. Sandfly Security, "Linux Scales eBPF Rootkit Detection and Analysis," 2026-06-24. https://sandflysecurity.com/blog/linux-scales-ebpf-rootkit-detection-and-analysis
5. JFrog Research, "IronWorm…" (full title in source), 2026-06-03. https://research.jfrog.com/post/iron-worm-shai-hulud-rustier-cousin/
6. Cloud Security Alliance, "Miasma and IronWorm: Self-Replicating Worms Targeting AI Coding Supply Chain," 2026-06-09. https://labs.cloudsecurityalliance.org/research/csa-research-note-miasma-ironworm-ai-coding-supply-chain-202/
7. Cisco Talos (J. Chen), "UAT-10147 deploys SPECTRE: A cross-platform implant with Linux rootkit and BYOVD capabilities," 2026-08-20. https://blog.talosintelligence.com/uat-10147-deploys-spectre-a-cross-platform-implant-with-linux-rootkit-and-byovd-capabilities/
8. Sonatype, Atomic Arch / AUR orphan-adoption tracking (Sonatype-2026-003775, CVSS 8.7), 2026-06-11 (URL not retained †).

**Vulnerability records**

9. CVE-2026-72111, cve.org record (updated 2026-08-17).
10. CVE-2026-31413, cve.org record (updated 2026-08-05).
11. CVE-2026-53081, Red Hat security portal (public 2026-06-24).
12. CVE-2025-21851, CVE-2025-39913, CVE-2025-38154 (Red Hat records / public PoC; snippet-verified).

**Detection and academic sources**

13. Elastic Security Labs, detection engineering guidance on `bpf()` syscall visibility, 2026-04-01 (URL not retained †).
14. arXiv:2503.02402, "Trace of the Times: Rootkit Detection through Temporal Anomalies in Kernel Activity," 2025-03.
15. eBPF-VulnBench (Y. Kwon et al.), IEEE SANER 2026 short paper (exact session date not verified).
16. Microsoft Learn, "Microsoft Defender for Endpoint on Linux" — eBPF event-provider default (updated 2026-07-02; URL not retained †).
17. GitHub topic "bpf-malware" (incl. fkie-cad BPF-rootkit live-forensics workshop). https://github.com/topics/bpf-malware
18. oss-security discussion of dismissed verifier "zero-day" claims, 2025-09 (maintainer response; no CVEs assigned).

*Verification legend: all substantive factual claims trace to items 1–18; items marked † are cited by name/date only. Claims resting on secondary reporting are flagged as such in the text.*
