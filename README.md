# Honeypot & Sinkhole Operations

![Platform](https://img.shields.io/badge/platform-Debian_Linux-A81D33?style=flat-square&logo=debian)
![Nginx](https://img.shields.io/badge/web-Nginx-009639?style=flat-square&logo=nginx)
![Splunk](https://img.shields.io/badge/SIEM-Splunk-000000?style=flat-square&logo=splunk)
![Cowrie](https://img.shields.io/badge/honeypot-Cowrie-yellow?style=flat-square)
![Let's Encrypt](https://img.shields.io/badge/TLS-Let's_Encrypt-003A70?style=flat-square&logo=letsencrypt)
![Abuse.ch](https://img.shields.io/badge/threat_intel-abuse.ch-red?style=flat-square)

> Active sinkhole and SSH honeypot infrastructure purpose-built to intercept, log, and analyze real-world C2 callbacks, credential brute-force attempts, and automated bot/scanner traffic. Threat families tracked include **SocGholish**, **AsyncRAT/VenomRAT**, **Emotet**, and **zPHP/FakeUpdates**.

---

## Table of Contents

- [Threat Intel Methodology](#threat-intel-methodology)
  - [CIS Top 10 Quarterly Malware Workflow](#cis-top-10-quarterly-malware-workflow)
  - [Expired Domain Acquisition Workflow](#expired-domain-acquisition-workflow)
  - [Abuse.ch Integration — ThreatFox · URLhaus · MalwareBazaar](#abusech-integration--threatfox--urlhaus--malwarebazaar)
- [Infrastructure Architecture](#infrastructure-architecture)
  - [Network Topology](#network-topology)
  - [iptables NAT Topology](#iptables-nat-topology)
  - [DNS & CNAME Sinkhole Strategy](#dns--cname-sinkhole-strategy)
  - [Nginx Vhost Sinkhole Design](#nginx-vhost-sinkhole-design)
  - [Certbot & Let's Encrypt on C2 Domains](#certbot--lets-encrypt-on-c2-domains)
  - [Cowrie SSH Honeypot & Mock Shell](#cowrie-ssh-honeypot--mock-shell)
- [Splunk Data Pipeline](#splunk-data-pipeline)
- [Operational Security Notes](#operational-security-notes)

---

## Threat Intel Methodology

### CIS Top 10 Quarterly Malware Workflow

Each quarter, the [Center for Internet Security (CIS)]([https://www.cisecurity.org/](https://www.cisecurity.org/insights/blog/top-10-malware-q4-2025)) publishes its top malware families observed across MS-ISAC member organizations. This report drives the sinkhole's targeting cycle.

**Workflow:**

```
CIS Quarterly Report Released
        │
        ▼
Identify newly ranked or re-ranked malware families
        │
        ▼
Extract known C2 infrastructure per family:
  - SocGholish   → stage2 JS delivery domains, FAKEUPDATE lure domains
  - AsyncRAT      → controller FQDNs, dynamic DNS hosts
  - VenomRAT      → overlapping AsyncRAT C2 infrastructure
  - Emotet        → epoch-specific C2 IP:port mappings, associated domains
  - zPHP          → redirect chain domains, injected script hosts
        │
        ▼
Cross-reference IOCs with abuse.ch (ThreatFox, URLhaus, MalwareBazaar)
        │
        ▼
Determine domain registration status (WHOIS + DNS resolution)
        │
        ▼
Expired? → Acquire → Point to sinkhole → Begin logging
Active?  → Monitor only, do not acquire
```

This is a fully manual, deliberate process. The intent is not to automate bulk acquisition but to make a qualified determination per domain — evaluating whether a domain's traffic profile, malware association, and expiration status make it a viable sinkhole candidate.

---

### Expired Domain Acquisition Workflow

The domain acquisition pipeline is the operational core of this project. Every sinkholed domain is individually vetted before purchase.

**Vetting criteria:**
- Domain must be confirmed expired or recently dropped (WHOIS + registrar availability check)
- Domain must have documented association with a known malware family via at least one abuse.ch source
- Domain should have historical DNS resolution matching known C2 infrastructure (passive DNS where available)
- CAA records and reputation flags are reviewed pre-purchase to avoid Let's Encrypt issuance issues post-acquisition

**Post-acquisition steps:**
1. Register at a registrar with full DNS record control
2. Set apex `ALIAS` record → `sinkhole.mysinkholedomain.com` (registrar-level flattening)
3. Add `A` record pointing the sinkhole FQDN to the honeypot server's public IP (Nginx on 80/443)
4. Populate `CNAME` records for all known malicious subdomains associated with that domain
5. Provision Let's Encrypt certificate via Certbot
6. Deploy Nginx vhost config
7. Confirm logging pipeline is ingesting traffic in Splunk

---

### Abuse.ch Integration — ThreatFox · URLhaus · MalwareBazaar

Abuse.ch APIs serve two distinct functions in this operation:

| Source | Usage |
|---|---|
| **ThreatFox** | IOC lookup by malware family; extract C2 FQDNs and IPs for domain candidate generation |
| **URLhaus** | Identify malware distribution URLs; extract hosting domains for sinkhole targeting |
| **MalwareBazaar** | Manual sample review; correlate samples to C2 infrastructure referenced in ThreatFox |

**API workflow for domain candidate generation:**

```bash
# Query ThreatFox for C2 IOCs by malware family tag
curl -s -X POST https://threatfox-api.abuse.ch/api/v1/ \
  -H "Auth-Key: $THREATFOX_API_KEY" \
  -d '{"query":"taginfo","tag":"SocGholish","limit":100}' \
  | jq '.data[] | select(.ioc_type=="domain") | .ioc'

# Query URLhaus for active/inactive malware URLs by malware tag
curl -s -X POST https://urlhaus-api.abuse.ch/v1/urls/recent/ \
  -d 'limit=1000' \
  | jq '.urls[] | select(.tags[]? == "SocGholish") | .url'
```

**Firewall correlation — confirming C2 traffic:**

Abuse.ch API data is cross-referenced against iptables connection logs in Splunk to confirm whether observed inbound traffic is consistent with known C2 callback patterns for a given malware family. This is the primary mechanism for tagging sinkhole hits by malware family rather than relying solely on the domain name.

MalwareBazaar is reviewed manually — sample metadata and relationships are used to connect samples to C2 infrastructure not yet indexed in ThreatFox, particularly for newer VenomRAT and AsyncRAT variants with rapidly rotating controller domains.

---

## Infrastructure Architecture

### Network Topology

Infrastructure is intentionally split across **two separate cloud providers** to isolate the honeypot attack surface from the logging and analysis backend. No provider details are disclosed.

```
┌─────────────────────────────────────────────────────────────────┐
│                        INTERNET                                 │
└────────────┬────────────────────────────┬───────────────────────┘
             │                            │
             ▼                            ▼
┌────────────────────────┐   ┌────────────────────────────────────┐
│   HONEYPOT SERVER      │   │         LOGGING SERVER             │
│   (Cloud Provider A)   │   │         (Cloud Provider B)         │
│                        │   │                                    │
│  • Debian Linux        │   │  • Splunk (SIEM)                   │
│  • Nginx (80/443)      │   │  • Receives forwarded log streams  │
│  • Cowrie (2222)       │   │  • Isolated from attack surface    │
│  • iptables NAT/filter │   │  • Not publicly routable           │
│  • Certbot / LE certs  │   │                                    │
│  • Cron-managed uptime │   │                                    │
└────────────────────────┘   └────────────────────────────────────┘
```

The honeypot server is rebooted on a 12-hour cron cycle. All critical services (Nginx, Cowrie, iptables rules) are restored via cron-managed startup scripts to ensure continuity across reboots.

---

### iptables NAT Topology

Traffic segmentation is enforced at the iptables level. Three distinct traffic classes are isolated from one another:

```
INBOUND TRAFFIC CLASSIFICATION
───────────────────────────────────────────────────────────────────

[Port 22 — Public]
  PREROUTING DNAT → 127.0.0.1:2222 (Cowrie)
  All authentication attempts, session data, and commands
  captured by Cowrie and forwarded to Splunk.

[Port 80 / 443 — Public]
  Passed directly to Nginx
  Sinkhole vhosts handle all matched C2 domains.
  Full request logging: URI, User-Agent, headers, body where applicable.

[Management SSH — Non-standard port, source IP restricted]
  ACCEPT only from operator IP via explicit iptables ACCEPT rule
  Positioned before the DNAT rule to prevent management
  traffic from hitting Cowrie.
  Logged separately for audit purposes.

[Known scanners / unwanted sources]
  Explicit DROP chains maintained for sources that add
  noise without intel value. Updated based on Splunk
  analysis of repetitive low-signal traffic.

───────────────────────────────────────────────────────────────────
Relevant iptables rule ordering (simplified):

-A PREROUTING -p tcp --dport 22 -s <MGMT_IP> -j ACCEPT
-A PREROUTING -p tcp --dport 22 -j DNAT --to-destination 127.0.0.1:2222
-A INPUT -p tcp --dport 80 -j ACCEPT
-A INPUT -p tcp --dport 443 -j ACCEPT
-A INPUT -p tcp --dport <MGMT_PORT> -s <MGMT_IP> -j ACCEPT
-A INPUT -j DROP
```

---

### DNS & CNAME Sinkhole Strategy

DNS architecture is designed to be scalable across an arbitrary number of acquired C2 domains without requiring per-domain infrastructure changes.

**Record structure per acquired domain:**

```
; Apex domain — alias to centralized sinkhole FQDN
; (registrar-level ALIAS/ANAME for CNAME-at-apex flattening)
@                   ALIAS   sinkhole.mysinkholedomain.com.

; Sinkhole FQDN resolves to honeypot server IP (Nginx)
sinkhole            A       <HONEYPOT_IP>

; Known malicious subdomains — all CNAMEd to sinkhole FQDN
; Sourced from abuse.ch IOC data and passive DNS records
cdn                 CNAME   sinkhole.mysinkholedomain.com.
update              CNAME   sinkhole.mysinkholedomain.com.
static              CNAME   sinkhole.mysinkholedomain.com.
<known_bad_sub_1>   CNAME   sinkhole.mysinkholedomain.com.
<known_bad_sub_2>   CNAME   sinkhole.mysinkholedomain.com.
; ... all documented subdomains from IOC sources
```

**Why this structure:**

- The `ALIAS` at apex allows the root domain to resolve to the sinkhole without violating RFC 1034's restriction on CNAMEs at the zone apex
- All subdomains CNAME to `sinkhole.mysinkholedomain.com` rather than directly to an IP, so rotating the honeypot server IP only requires a single A record change
- Subdomain coverage is sourced from ThreatFox, URLhaus, and passive DNS data — the goal is to capture every known malicious subdomain variant, not just the apex

---

### Nginx Vhost Sinkhole Design

Each acquired domain has a corresponding Nginx vhost. The vhosts are structured to capture maximum request detail while returning responses appropriate to the malware family's expected C2 response format where known.

```nginx
# Example sinkhole vhost — SocGholish associated domain
server {
    listen 80;
    listen 443 ssl;
    server_name  acquireddomain.com *.acquireddomain.com;

    ssl_certificate     /etc/letsencrypt/live/acquireddomain.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/acquireddomain.com/privkey.pem;

    # Capture full request detail for Splunk ingestion
    access_log /var/log/nginx/sinkhole_acquireddomain.com.access.log combined;
    error_log  /var/log/nginx/sinkhole_acquireddomain.com.error.log warn;

    # Log extended fields: full URI, query string, user agent, referer, body size
    log_format sinkhole '$remote_addr - $remote_user [$time_local] '
                        '"$request" $status $body_bytes_sent '
                        '"$http_referer" "$http_user_agent" '
                        '"$request_uri" "$args"';

    location / {
        # Return empty 200 or family-appropriate stub response
        # to keep implants attempting callbacks (do not 404/reset)
        return 200;
    }
}
```

**Wildcard subdomain capture:** The `*.acquireddomain.com` `server_name` directive ensures any subdomain not explicitly CNAMEd — but resolving via wildcard DNS — still hits the vhost and is logged. This catches previously undocumented subdomains used by the same malware campaigns.

---

### Certbot & Let's Encrypt on C2 Domains

Provisioning valid TLS certificates on acquired C2 domains serves a specific operational purpose: malware implants that validate HTTPS certificates (or refuse plaintext) will still complete their callback, producing loggable traffic rather than silently failing.

**Pre-acquisition CAA record check:**

```bash
# Check for CAA records that would block Let's Encrypt issuance
dig CAA acquireddomain.com +short

# If CAA records exist referencing a different CA,
# they must be absent or include letsencrypt.org before proceeding
# 0 issue "letsencrypt.org"   ← required or no CAA records at all
```

**Certificate provisioning:**

```bash
# HTTP-01 challenge — Nginx must be running and serving the domain
certbot --nginx -d acquireddomain.com -d '*.acquireddomain.com' \
  --agree-tos --non-interactive --email ops@mysinkholedomain.com

# Wildcard requires DNS-01 challenge via registrar API
certbot certonly --dns-<registrar_plugin> \
  -d acquireddomain.com -d '*.acquireddomain.com'
```

**Renewal resilience across 12-hour reboots:**

Certbot renewal is managed via cron rather than the default systemd timer to align with the server's reboot cycle:

```cron
# Renew certs — runs twice daily, skips if not due
0 3,15 * * * certbot renew --quiet --deploy-hook "systemctl reload nginx"
```

---

### Cowrie SSH Honeypot & Mock Shell

Cowrie presents a fully emulated SSH/SFTP service on port 22 (via iptables DNAT to port 2222). Attackers interact with a mock shell environment that logs every credential attempt and command executed.

**iptables DNAT (restated for context):**

```bash
iptables -t nat -A PREROUTING -p tcp --dport 22 \
  ! -s <MGMT_IP> -j DNAT --to-destination 127.0.0.1:2222
```

**Data captured per session:**

| Data Point | Description |
|---|---|
| Source IP + port | Full connection metadata |
| Username attempted | Every credential pair, including repeated attempts |
| Password attempted | Stored in Cowrie's JSON log, forwarded to Splunk |
| Session duration | Time from auth to disconnect |
| Commands executed | Full command history within the mock shell |
| File download attempts | URLs and filenames from `wget`/`curl` commands |
| TTY input/output | Full session replay capability via Cowrie's `ttylog` |

**What attackers see — the mock shell:**

Cowrie's mock shell simulates a minimal Linux environment. Attackers who successfully authenticate (all credentials are accepted) land in a fake filesystem. Commands like `uname -a`, `whoami`, `cat /etc/passwd`, `id`, and common persistence or lateral movement commands are all handled and logged. Any attempt to download payloads via `wget` or `curl` is intercepted — URLs and filenames are captured and sent to Splunk for IOC extraction.

**Splunk data of interest from Cowrie:**

- Top 20 usernames attempted
- Top 20 passwords attempted
- Top username:password combinations
- Most frequently executed commands
- Payload download URLs (correlated against MalwareBazaar)
- Session count over time (attack volume trending)

---

## Splunk Data Pipeline

All log sources are forwarded from the honeypot server to the isolated logging server running Splunk. The pipeline is intentionally kept simple — file-based forwarding via Splunk Universal Forwarder — to minimize attack surface on the honeypot node itself.

**Ingested sources:**

| Source | Log Path | Index |
|---|---|---|
| Nginx sinkhole access logs | `/var/log/nginx/sinkhole_*.access.log` | `sinkhole` |
| Nginx error logs | `/var/log/nginx/sinkhole_*.error.log` | `sinkhole` |
| Cowrie JSON session logs | `/home/cowrie/var/log/cowrie/cowrie.json` | `honeypot` |
| iptables connection logs | `/var/log/kern.log` (via rsyslog) | `firewall` |
| Certbot renewal logs | `/var/log/letsencrypt/letsencrypt.log` | `infra` |

**Key Splunk dashboards** *(screenshots below)*:

- **SSH Brute Force Panel** — credential attempt volume, top usernames, top passwords, top combos, geographic source distribution
- **Mock Shell Activity** — command frequency, session duration distribution, payload download attempts
- **Sinkhole Web Traffic** — request volume by domain, user agent analysis, URI path enumeration, malware family tagging via domain-to-family mapping
- **Bot / Scanner / Spider Classification** — automated traffic fingerprinting based on User-Agent strings and request patterns, separated from C2 callback traffic
- **C2 Callback Confirmation** — iptables-sourced IPs cross-referenced against ThreatFox and URLhaus to confirm malware family attribution

---

### Dashboard Screenshots

> *Screenshots will be added as the project matures. Panels are non-public; only anonymized aggregate statistics are published.*

| Dashboard | Preview |
|---|---|
| SSH Brute Force Stats | *(screenshot placeholder)* |
| Top Commands — Mock Shell | *(screenshot placeholder)* |
| Sinkhole Request Volume by Domain | *(screenshot placeholder)* |
| Bot / Scanner Traffic Classification | *(screenshot placeholder)* |
| C2 Callback Attribution | *(screenshot placeholder)* |

---

## Operational Security Notes

- **Infrastructure segregation:** Honeypot and logging servers run on separate cloud providers with no shared credentials, VPC peering, or management plane overlap. Compromise of the honeypot node yields no access to Splunk or logging data.
- **Management access:** SSH management is restricted to a non-standard port with explicit source IP allowlisting enforced at the iptables level, evaluated before the Cowrie DNAT rule.
- **No attribution published:** Source IPs, raw session data, and infrastructure provider details are not disclosed in this repository. Only aggregate, anonymized statistics are published.
- **Domain hygiene:** Acquired domains are monitored for re-registration attempts and abuse report submissions from third parties. Domains that attract legal or abuse complaints are reviewed before continued operation.
- **Cron reliability:** All service startup, cert renewal, and iptables rule restoration is idempotent and cron-managed to survive the 12-hour reboot cycle without manual intervention.
- **Abuse.ch responsible use:** API access is used in accordance with abuse.ch's terms. Data derived from their feeds is used solely for defensive sinkhole targeting and is not redistributed.
