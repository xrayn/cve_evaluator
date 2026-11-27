# CVE Bot for maubot

A maubot plugin that provides CVE information with context-based evaluation for three system contexts based on SSVC data, enhanced with CISA KEV integration and EPSS scoring.

## Features

- Bot command: `!cve CVE-XXXX-XXXXX`
- Evaluate CVE for 3 contexts: Internet-exposed, Local system, Critical system
- Present results in the response
- Include CVE details (Exploitation, Automatable, Impact), CVSS score with classification, summary, affected software
- Include EPSS score with percentile and risk level
- Include links to CVE Details and OpenCVE
- Support 800 character summary
- Separate bot-specific implementation from CVE evaluation logic
- Configurable SLAs via config.yaml
- IP/subnet-based critical system detection

## Installation

1. Copy the plugin files to your maubot instance
2. Configure `config.yaml` with your preferences:
   ```yaml
   sla_mapping:
     Act: "24-48 hours (Emergency)"
     Attend: "3-7 days (Urgent)"
     Track*: "14-30 days (Monitor)"
     Track: "Regular patch cycle"
   
   critical_subnets:
     - "10.10.1.0/24"
     - "192.168.100.5"
   ```
3. Upload `cvebot.mbp` to your maubot instance

## Usage

### Bot

In Matrix, use the command:
```
!cve CVE-2026-4738
```

### CLI

Command-line usage with various options:

```bash
# Basic usage - show all contexts
python3 cve_evaluator.py CVE-2026-118899

# Specify output format
python3 cve_evaluator.py CVE-2026-118899 -f html
python3 cve_evaluator.py CVE-2026-118899 -f markdown
python3 cve_evaluator.py CVE-2026-118899 -f json

# Filter by context
python3 cve_evaluator.py CVE-2026-118899 -i    # Internet-facing only
python3 cve_evaluator.py CVE-2026-118899 -c    # Critical system only
python3 cve_evaluator.py CVE-2026-118899 -l    # Local system only

# Specify subnet for critical system detection
python3 cve_evaluator.py CVE-2026-118899 -s "10.10.1.0/24"

# Show all contexts with additional info
python3 cve_evaluator.py CVE-2026-118899 -a
```

## Data Sources

- CVE API: https://cveawg.mitre.org/api/cve/{cve_id}
- CISA KEV: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
- EPSS: https://api.first.org/data/v1/epss?cve={cve_id}

## Configuration

### SLA Mapping

The SLA mapping can be customized in `config.yaml`:

```yaml
sla_mapping:
  Act: "24-48 hours (Emergency)"
  Attend: "3-7 days (Urgent)"
  Track*: "14-30 days (Monitor)"
  Track: "Regular patch cycle"
```

### Critical Subnets

The critical subnets can be configured in `config.yaml`:

```yaml
critical_subnets:
  - "10.10.1.0/24"
  - "192.168.100.5"
```

## Output Format

The output includes:
- CVE Details (Exploitation, Automatable, Impact, CVSS, EPSS)
- Summary (first 800 characters)
- Affected software
- Context-Based Evaluations with decisions and SLAs
- Links to CVE Details and OpenCVE

## License

MIT License
