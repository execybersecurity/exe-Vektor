# Scan modes

A scan mode is a declarative pipeline of tool stages defined in
`backend/vektor/scanners/profiles.py`. The engine runs stages in order, feeds
discovered (in-scope) assets forward, and caps which tools may run by a `max_noise`
ceiling so quiet modes stay quiet.

| Mode | Purpose | Pipeline | Max noise |
| --- | --- | --- | --- |
| `recon` | Discovery only | subfinder → amass → httpx | 1 |
| `stealth` | Low-noise passive | subfinder → theHarvester | 0 |
| `osint` | Passive OSINT | subfinder → theHarvester | 0 |
| `web` | Web-app focus | httpx → nuclei → zap | 3 |
| `fullportonly` | All 65535 TCP ports | nmap (`-p-`) | 2 |
| `vuln` | Vulnerability assessment | nmap → nuclei | 3 |
| `normal` | Full recon + vuln (default) | subfinder → amass → httpx → nmap → nuclei → zap → theHarvester | 3 |
| `bruteforce` | Auth testing (opt-in) | nmap → nuclei (default-login templates) | 3 |
| `airstrike` | Mass-target sweep | subfinder → httpx → nuclei | 3 |

## Noise levels

Each adapter declares a `noise` rating:

| Noise | Meaning | Example tools |
| --- | --- | --- |
| 0 | Passive, no direct contact | subfinder, theHarvester |
| 1 | Light active | amass, httpx |
| 2 | Active scanning | nmap, nuclei |
| 3 | Aggressive / web fuzzing | zap |

A profile's `max_noise` drops any stage louder than the ceiling — e.g. `stealth`
(ceiling 0) silently skips `nmap` and `zap` even if listed.

## Tool belt

All adapters wrap mainstream open-source tools:

| Adapter | Tool | Category |
| --- | --- | --- |
| `SubfinderAdapter` | [subfinder](https://github.com/projectdiscovery/subfinder) | recon |
| `AmassAdapter` | [amass](https://github.com/owasp-amass/amass) | recon |
| `HttpxAdapter` | [httpx](https://github.com/projectdiscovery/httpx) | web |
| `TheHarvesterAdapter` | [theHarvester](https://github.com/laramies/theHarvester) | osint |
| `NmapAdapter` | [nmap](https://nmap.org) | ports |
| `NucleiAdapter` | [nuclei](https://github.com/projectdiscovery/nuclei) | vuln |
| `ZapAdapter` | [OWASP ZAP](https://www.zaproxy.org) | web |

Install them with `scripts/install_tools.sh` on an authorized scanning host. When a
tool is absent, its adapter's `simulate()` produces realistic synthetic output so
the pipeline still runs.

## Adding a mode

Add a `Profile` to `_PROFILES` in `profiles.py` with an ordered tuple of `Stage`s.
No engine changes are needed — the engine is profile-driven.

## Adding a tool

See [CONTRIBUTING.md](../CONTRIBUTING.md#adding-a-scanner-adapter): subclass
`ScannerAdapter`, implement `build_command`, `parse`, and `simulate`, register it,
and reference it from a profile.
