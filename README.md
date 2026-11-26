# CVE Bot for maubot

A maubot plugin that provides CVE information with context-based evaluation for different system types.

## Overview

This bot helps you quickly assess CVE vulnerabilities by providing context-based evaluations for three different system scenarios:
- **Internet-Exposed Systems** - Publicly accessible servers
- **Local/Internal Systems** - Internal network systems
- **Critical Systems** - Important infrastructure (domain controllers, vCenter, etc.)

## Installation

### Prerequisites

- Python 3.9+
- maubot 0.4+
- A Matrix homeserver with bot registration capabilities

### Setup

1. **Copy the plugin files** to your maubot plugins directory:
   ```bash
   cp cvebot.py /path/to/maubot/plugins/
   cp cvebot.py.map /path/to/maubot/plugins/
   ```

2. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

3. **Create configuration** (`config.yaml`):
   ```yaml
   critical_subnets:
     - "10.10.1.0/24"
     - "192.168.100.5"
   
   exposed_subnets: []
   ```

4. **Restart maubot** to load the new plugin

## Usage

### Command

```
!cve <CVE-ID>
```

### Examples

```
!cve CVE-2026-4738
!cve CVE-2024-1234
!cve cve-2023-5678
```

### Output Format

The bot will respond with:

```
📊 CVE Evaluation for CVE-2026-4738

📌 CVE Details:
  - Exploitation: ACTIVE
  - Automatable: YES
  - Technical Impact: TOTAL

📈 Context-Based Evaluations:

🌐 Internet-Exposed
  🔴 Decision: Act
  📋 SLA: 24-48 hours (Emergency)
  ℹ️ Exploitation: active | Auto: yes | Impact: total

🏠 Local System
  🔴 Decision: Attend
  📋 SLA: 3-7 days (Urgent)
  ℹ️ Exploitation: active | Auto: yes | Impact: total

⚠️ Critical System
  🔴 Decision: Act
  📋 SLA: 24-48 hours (Emergency)
  ℹ️ Exploitation: active | Auto: yes | Impact: total

━━━━━━━━━━━━━━━━━━━━
✅ Summary
  Internet: Act | Local: Attend | Critical: Act

💡 Choose the appropriate response based on your system context.
```

## Decision Levels

| Level | Description | SLA |
|-------|-------------|-----|
| **Act** | Immediate action required | 24-48 hours (Emergency) |
| **Attend** | High priority attention needed | 3-7 days (Urgent) |
| **Track\*** | Monitor and track | 14-30 days (Monitor) |
| **Track** | Regular maintenance cycle | Regular patch cycle |

## How It Works

1. **Data Source**: The bot queries the official [CISA SSVC API](https://cveawg.mitre.org/api/cve/CVE-XXXX-XXXXX)
2. **Caching**: Results are cached to avoid redundant API calls
3. **Context Evaluation**: The same CVE is evaluated for three different contexts:
   - Internet-exposed (publicly accessible)
   - Local system (internal network)
   - Critical system (important infrastructure)

## Configuration

Edit `config.yaml` to customize:

```yaml
# Critical subnets - systems in these networks are considered critical
critical_subnets:
  - "10.10.1.0/24"
  - "192.168.100.5"

# Additional exposed subnets - internal networks accessible from internet
exposed_subnets: []
```

## Technical Details

### SSVC Metrics

The evaluation is based on CISA's SSVC (Stakeholder Specific Vulnerability Categorization):

- **Exploitation**: Whether the vulnerability is actively exploited
  - `active`: Known active exploitation
  - `poc`: Proof-of-concept available
  - `none`: No known exploitation

- **Automatable**: Whether exploitation can be automated
  - `yes`: Easily automatable
  - `no`: Not easily automatable

- **Technical Impact**: Severity of impact
  - `total`: Complete system compromise
  - `partial`: Limited impact

### Fallback Mechanism

If a CVE hasn't been evaluated by CISA yet, the bot uses a CVSS-based fallback to provide an estimate.

## License

MIT License

## Author

Created for use with maubot - Matrix bot framework
