
# FMC Analyser

![FMC Analyser logo](assets/fmc_analyser_logo.png)

Forked from [GetCon-Hungary/fmc-analyser](https://github.com/GetCon-Hungary/fmc-analyser)

## Overview

FMC Analyser is a tool for analysing access policies from Cisco Secure Firewall Management Center — both on-prem FMC and cloud-delivered FMC (cdFMC) via Cisco Security Cloud Control. It pulls policies, rules, networks, ports, geolocations and per-rule hit counts and writes a styled Excel report so security and service owners can see at a glance which rules need attention.

## Key features

- **Access policy analysis** — rule-by-rule view with risk scoring and per-rule hit counts.
- **Rule Rating + Risk Score** — every rule is scored across six risk dimensions (source/destination network static & dynamic, destination port static & dynamic) and bucketed into NONE / LOW / MEDIUM / HIGH / CRITICAL. A `Needs Review` flag highlights enabled allow-rules at MEDIUM or worse.
- **Geolocation-aware** — recognises rules restricted by Continent / Country / custom Geolocation. Rules with no IP networks but a geo restriction are no longer mis-classified as "any".
- **Hit counts** — aggregates per-device counters from FMC's operational endpoint. HA pairs and clusters are expanded so the active unit's real counters are picked up. `Hit Status` (Used / Unused / N/A) makes "high-risk but unused → cleanup candidate" filterable.
- **Excel UX** — every sheet has an auto-filter, a frozen header, color-coded Rule Rating cells, and large numbers (e.g. IPv6 network sizes) are written so Excel doesn't render them as scientific notation.

## How it works

1. Pull access policies, rules, networks, ports, and geolocations from FMC over the REST API.
2. Build internal models, compute size / risk metrics, attach hit counts.
3. Write a `final.xlsx` workbook with the layout below.

## Getting started

```bash
git clone https://github.com/routeralle-se/fmc-analyser.git
cd fmc-analyser
pip install -r requirements.txt

# on-prem FMC
python3 analyser.py --host <FMC_IP> --username <user> --password <pwd>

# cloud-delivered FMC (cdFMC)
python3 analyser.py --host <cdFMC_hostname> --token <SCC_API_token>
```

The analyser writes its output to `exports/final.xlsx` by default.

## Usage

```
python3 analyser.py \
  --host <FMC_IP_or_cdFMC_hostname> \
  (--username <user> --password <pwd> | --token <SCC_API_token>) \
  [--acp <policy_name>] \
  [--config <config.yml>] \
  [--default-domain <corp.example.com>] \
  [--output <path/to/final.xlsx>] \
  [--no-hit-counts] \
  [--insecure]
```

The analyser talks to both deployment models:

- **On-prem FMC** — authenticate with `--username` / `--password`, as before.
- **cloud-delivered FMC (cdFMC)** — authenticate with `--token` only. Generate an API token in Cisco Security Cloud Control (Settings → API Tokens) and use your tenant's cdFMC hostname (e.g. `cisco-<tenant>.app.<region>.cdo.cisco.com`) as `--host`. Passing `--token` is all it takes to switch modes.

Secrets can also come from environment variables (`FMC_USERNAME`, `FMC_PASSWORD`, `FMC_TOKEN`), which keeps them out of shell history and `ps` output — recommended for the long-lived SCC tokens.

> **Tip:** Security Cloud Control rate-limits API calls, and the per-device hit-count collection is by far the chattiest part of a run. The analyser retries automatically when throttled, but on a large tenant the first cdFMC run is quicker with `--no-hit-counts`; drop the flag once you know the run completes cleanly.

| Flag | Purpose | Default |
| --- | --- | --- |
| `-H / --host` | FMC IP/hostname, or cdFMC tenant hostname (required) | — |
| `-U / --username` | FMC login user (on-prem mode) | env `FMC_USERNAME` |
| `-P / --password` | FMC login password (on-prem mode) | env `FMC_PASSWORD` |
| `-T / --token` | Security Cloud Control API token — switches to cdFMC mode | env `FMC_TOKEN` |
| `--insecure` | Skip TLS certificate verification in cdFMC mode (on-prem is always unverified) | verify in cdFMC mode |
| `-A / --acp` | Name of a specific access policy. `all` analyses every policy | `all` |
| `-C / --config` | Risk-threshold config file | `config.yml` |
| `-D / --default-domain` | Domain to append to hostname-only FMC FQDN objects (e.g. `client-hostname` → `client-hostname.corp.example.com`) | none |
| `-O / --output` | Output xlsx path | `exports/final.xlsx` |
| `--no-hit-counts` | Skip per-device operational hit-count queries (faster run, empty Hit Count / Last Hit / Hit Status columns) | counts ON |

### Examples

Run with the defaults against one FMC:

```bash
python3 analyser.py --host 10.10.10.1 --username admin --password 'secret'
```

Single policy, custom config, qualified FQDN objects, and a date-stamped output:

```bash
python3 analyser.py \
  --host 10.10.10.1 --username admin --password 'secret' \
  --acp Sample_policy \
  --config config.high-security.yml \
  --default-domain corp.example.com \
  --output reports/fmc_audit_$(date +%F).xlsx
```

Fast run without operational hit counts:

```bash
python3 analyser.py --host 10.10.10.1 --username admin --password 'secret' --no-hit-counts
```

Cloud-delivered FMC (cdFMC), token via environment variable:

```bash
export FMC_TOKEN='eyJhbGciOi...'
python3 analyser.py --host cisco-mytenant.app.eu.cdo.cisco.com
```

### As a library

```python
from logic.fmc_loader import FMCLoader
from logic.builder_logic import Builder
from logic.export_data_logic import Data
from logic.excel_export import Export

fmc = FMCLoader(fmc_host='10.10.10.1', username='admin', password='secret', acp_name='all')
# or, against a cloud-delivered FMC:
# fmc = FMCLoader(fmc_host='cisco-mytenant.app.eu.cdo.cisco.com', api_key='<SCC token>', acp_name='all')
builder = Builder(fmc, default_domain='corp.example.com')
data = Data(builder, config='config.yml')

exp = Export()
exp.export_to_excel(data.access_policies_data, exp.access_policy_header, 'exports', 'final.xlsx', 'policies')
```

## Output layout

`final.xlsx` contains:

| Sheet | What's in it |
| --- | --- |
| `summary` | Generated date, total rules, rules needing review, rating breakdown, top-10 highest-scoring rules |
| `policies` | One row per access policy with rule counts, ratios, and average sizes |
| `policy_index` | Maps each `access_rules_NN` sheet to its policy name and shows Critical / High / Medium / Needs-Review counts |
| `access_rules_01`, `access_rules_02`, ... | One sheet per policy — see column reference below |
| `ports` | Port objects + groups with size, risk flag, reference counts |
| `networks` | Network objects + groups with size, depth, reference counts |

### Access-rule sheet columns

The headline columns sit at the front so a reader can scan straight down the left edge:

1. **Rule Rating** — NONE / LOW / MEDIUM / HIGH / CRITICAL (color-coded)
2. **Risk Score** — 0–18 (default sort key)
3. **Needs Review** — Yes / No
4. **Position** — 1-based position in the access policy (sort here to see rulebase order)
5. **Name**, **Action**, **Enabled**
6. **Hit Count**, **Last Hit**, **Hit Status** (Used / Unused / N/A)
7. Source / Destination zones, networks, geolocations, ports
8. Size + per-dimension risk category breakdown
9. Duplicate / Reversed / Merge Candidate relationships

Default sort is `Needs Review = Yes` first, then by Risk Score descending. Excel's auto-filter on the header row lets a service owner re-sort or filter — e.g. `Hit Status = Unused` AND `Rule Rating = HIGH` → rules that are dangerous on paper but never fire (good cleanup candidates).

## Config file

`config.yml` defines the risk thresholds. Edit the config file to align with your policies — see the comments for tuning.

## Requirements

- Python ≥ 3.9
- Cisco Secure FMC API 7.6.x or later — on-prem, or cloud-delivered FMC via Cisco Security Cloud Control
- `fmcapi >= 20240903.0` (see `requirements.txt`)

## License

This project is licensed under the GNU General Public License version 3.0 — see the LICENSE file for details.

## Acknowledgments

- [fmcapi](https://github.com/marksull/fmcapi)

## Contributors

- Balázs Farkas (@gc-farkasb)
- Egon Gombár (@Egonka2000)
- Norbert Omodi
- Barnabás Kerekes (@kerekesb)
- Botond Barta
- Péter Rostás
- Rasmus Karlsson (@routeralle-se)

---
