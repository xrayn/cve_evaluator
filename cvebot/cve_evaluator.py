# CVE Evaluator - Core evaluation logic for CVE information
# This module contains the core CVE evaluation functionality without bot-specific code

import time
import urllib.request
import json
import re
import ipaddress
import html
from urllib.error import HTTPError, URLError


# =============================================================================
# CONFIGURATION
# =============================================================================
# Define critical subnets that should be considered high priority
DEFAULT_CRITICAL_SUBNETS = [
    "10.10.1.0/24",   # Example: Server VLAN / Domain Controller / vCenter
    "192.168.100.5",  # Example: Single critical server IP
]

# CVE Cache structure: { key: (timestamp, data) }
CVE_CACHE: dict[str, tuple[float, dict | None]] = {}
KEV_STATE = {"timestamp": 0.0, "cves": set()}

CACHE_TTL_SECONDS = 6 * 3600  # 6 hours validity


# =============================================================================
# KEV DATA RETRIEVAL
# =============================================================================

def get_cisa_kev_set() -> set[str]:
    """Loads the official CISA KEV catalog with 6-hour TTL cache."""
    now = time.time()
    if KEV_STATE["cves"] and (now - KEV_STATE["timestamp"]) < CACHE_TTL_SECONDS:
        return KEV_STATE["cves"]

    kev_url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    req = urllib.request.Request(kev_url, headers={"User-Agent": "CVE-Bot/1.0"})

    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            KEV_STATE["cves"] = {
                vuln["cveID"].strip().upper()
                for vuln in data.get("vulnerabilities", [])
                if "cveID" in vuln
            }
            KEV_STATE["timestamp"] = now
    except (HTTPError, URLError, TimeoutError) as e:
        print(
            f"[Warning] KEV API error: {e} - using existing cache as fallback."
        )

    return KEV_STATE["cves"]


# =============================================================================
# CVE DATA RETRIEVAL
# =============================================================================

def get_cisa_ssvc(cve_id: str, epss_score: float = 0.0) -> dict | None:
    """
    Retrieves CISA-SSVC values with TTL cache and dynamically adjusts
    'exploitation' based on KEV and EPSS.
    """
    cve_id = cve_id.strip().upper()
    now = time.time()

    # 1. Get raw data from CVE API (or from TTL cache)
    raw_ssvc = None
    if cve_id in CVE_CACHE:
        cached_time, cached_data = CVE_CACHE[cve_id]
        if (now - cached_time) < CACHE_TTL_SECONDS:
            raw_ssvc = cached_data

    if raw_ssvc is None and (
        cve_id not in CVE_CACHE
        or (now - CVE_CACHE[cve_id][0]) >= CACHE_TTL_SECONDS
    ):
        url = f"https://cveawg.mitre.org/api/cve/{cve_id}"
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "CVE-Bot/1.0"}
        )

        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8"))

            for adp in data.get("containers", {}).get("adp", []):
                for metric in adp.get("metrics", []):
                    other = metric.get("other", {})
                    if other.get("type") == "ssvc":
                        options = other.get("content", {}).get("options", [])
                        raw_ssvc = {
                            k.lower(): v.lower()
                            for opt in options
                            for k, v in opt.items()
                        }
                        break
                if raw_ssvc:
                    break

            CVE_CACHE[cve_id] = (now, raw_ssvc)
        except (HTTPError, URLError, TimeoutError) as e:
            print(f"[Warning] API error for {cve_id}: {e}")
            # Short negative cache (5 min) to prevent blocking on API hangs
            CVE_CACHE[cve_id] = (now - CACHE_TTL_SECONDS + 300, None)
            return None

    if not raw_ssvc:
        return None

    # 2. Create a copy so the cached raw value stays unchanged
    result = raw_ssvc.copy()
    kev_set = get_cisa_kev_set()

    # 3. Dynamic escalation based on KEV & current EPSS
    if cve_id in kev_set or epss_score >= 0.50:
        result["exploitation"] = "active"
    elif epss_score >= 0.10 and result.get("exploitation") == "none":
        result["exploitation"] = "poc"

    return result


def get_cve_details(cve_id: str) -> dict | None:
    """
    Retrieves full CVE details from the official CVE API.
    
    Args:
        cve_id: The CVE identifier (e.g., "CVE-2026-4738")
    
    Returns:
        Dictionary with CVE details or None if not found/available
    """
    cve_id = cve_id.strip().upper()
    
    url = f"https://cveawg.mitre.org/api/cve/{cve_id}"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "CVE-Bot/1.0"}
    )
    
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return data
    except (HTTPError, URLError, TimeoutError) as e:
        print(f"[Warning] API error for {cve_id}: {e}")
        return None


def get_epss_risk(percentile: float) -> str:
    """Return EPSS risk level based on percentile.
    
    Percentile shows where a vulnerability ranks compared to all CVEs.
    We map this to risk levels: Low, Moderate, High, Critical.
    """
    if percentile < 50:
        return "Low"
    elif percentile < 75:
        return "Moderate"
    elif percentile < 95:
        return "High"
    else:
        return "Critical"


def get_epss_percentile_description(percentile: float) -> str:
    """Return percentile description in the format: Top X% of CVEs."""
    # Calculate how many CVEs are above this one
    above = 100 - percentile
    if above < 1:
        return "Top <1% of CVEs"
    elif above < 10:
        return f"Top {above:.0f}% of CVEs"
    else:
        return f"Top {above:.0f}% of CVEs"


def get_epss_score(cve_id: str) -> dict | None:
    """
    Retrieves EPSS score from First.org EPSS API.
    Returns score and percentile-based risk level.
    """
    url = f"https://api.first.org/data/v1/epss?cve={cve_id}"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "CVE-Bot/1.0"}
    )
    
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if data.get("data") and len(data["data"]) > 0:
                epss = data["data"][0]
                score_percent = float(epss.get("epss", "0")) * 100
                percentile = float(epss.get("percentile", "0")) * 100
                risk = get_epss_risk(percentile)
                percentile_desc = get_epss_percentile_description(percentile)
                return {
                    "score": score_percent,
                    "percentile": percentile,
                    "risk": risk,
                    "percentile_desc": percentile_desc
                }
    except (HTTPError, URLError, TimeoutError, ValueError) as e:
        print(f"[Warning] EPSS API error for {cve_id}: {e}")
    
    return None


def get_cvss_score(cve_data: dict) -> dict | None:
    """
    Extract CVSS score from CVE data.
    
    Returns:
        Dictionary with 'score', 'version', and 'classification' or None if not found
    """
    containers = cve_data.get("containers", {})
    cna = containers.get("cna", {})
    metrics = cna.get("metrics", [])
    
    for metric in metrics:
        # Try CVSS v4 first, then v3.1, then v3.0
        for version in ["cvssV4_0", "cvssV3_1", "cvssV3_0"]:
            score = metric.get(version, {})
            if score and "baseScore" in score:
                version_num = version.replace("cvssV", "").replace("_", ".")
                base_score = score.get("baseScore", 0)
                classification = get_cvss_classification(base_score)
                return {
                    "score": base_score,
                    "version": f"({version_num})",
                    "classification": classification
                }
    
    return None


def get_cvss_classification(score: float) -> str:
    """Return CVSS classification based on score."""
    if score == 0:
        return "None"
    elif score < 4.0:
        return "Low"
    elif score < 7.0:
        return "Medium"
    elif score < 9.0:
        return "High"
    else:
        return "Critical"


# =============================================================================
# EVALUATION LOGIC
# =============================================================================

PRIORITY_ORDER = {"Act": 4, "Attend": 3, "Track*": 2, "Track": 1}

# SLA mapping for decision levels
# Loaded from config.yaml in the bot, defaults to these values
SLA_MAPPING = {
    "Act": "24-48 hours (Emergency)",
    "Attend": "3-7 days (Urgent)",
    "Track*": "14-30 days (Monitor)",
    "Track": "Regular patch cycle",
}


class SLAConfig:
    """Configuration class for SLA mappings."""
    
    def __init__(self):
        self._sla_mapping = SLA_MAPPING.copy()
    
    def update(self, sla_mapping: dict) -> None:
        """Update SLA mapping from config."""
        if sla_mapping:
            self._sla_mapping = sla_mapping.copy()
    
    def get(self) -> dict:
        """Get SLA mapping."""
        return self._sla_mapping.copy()


# Global SLA config instance
sla_config = SLAConfig()


def get_sla_mapping() -> dict:
    """Get SLA mapping from config."""
    return sla_config.get()


def set_sla_mapping(mapping: dict) -> None:
    """Set SLA mapping from config."""
    sla_config.update(mapping)


# Global critical subnets list
CRITICAL_SUBNETS = []


def set_critical_subnets(subnets: list[str]) -> None:
    """Set critical subnets from config."""
    global CRITICAL_SUBNETS
    CRITICAL_SUBNETS = subnets.copy()


def get_critical_subnets() -> list[str]:
    """Get critical subnets."""
    return CRITICAL_SUBNETS.copy()


def is_ip_in_networks(ip_str: str, networks: list[str]) -> bool:
    """Check if an IP is within the defined networks."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        return any(
            ip_obj in ipaddress.ip_network(net, strict=False)
            for net in networks
        )
    except ValueError:
        return False


def is_ip_internet_exposed(ip_str: str) -> bool:
    """Automatically detect if a system is exposed to the internet based on its IP."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        # Only public/ global IPs are considered internet-exposed
        # Critical subnets are handled separately (not internet-exposed)
        return ip_obj.is_global
    except ValueError:
        return False


def evaluate_ssvc(ssvc: dict | None, is_critical: bool, is_exposed: bool) -> tuple[str, str]:
    """
    Derives the action decision from the SSVC matrix.
    
    Args:
        ssvc: SSVC data from CISA or None
        is_critical: Whether the system is critical
        is_exposed: Whether the system is internet-exposed
    
    Returns:
        Tuple of (decision, details)
    """
    if not ssvc:
        # Conservative fallback for unassessed CVEs
        exp, auto, impact = "none", "yes", "total"
    else:
        exp = ssvc.get("exploitation", "none")
        auto = ssvc.get("automatable", "no")
        impact = ssvc.get("technical impact", "partial")
    
    high_impact = is_critical or is_exposed
    
    # Decision logic based on SSVC matrix
    if exp == "active":
        if impact == "total":
            return (
                ("Act" if high_impact else "Attend"),
                f"Exploitation: active | Auto: {auto} | Impact: {impact}"
            )
        return (
            ("Act" if high_impact else "Attend") if auto == "yes" else ("Attend" if high_impact else "Track*"),
            f"Exploitation: active | Auto: {auto} | Impact: {impact}"
        )
    
    if exp == "poc":
        if impact == "total" and auto == "yes":
            return (
                "Act" if high_impact else "Attend",
                f"Exploitation: poc | Auto: {auto} | Impact: {impact}"
            )
        if impact == "total" and auto == "no":
            return (
                "Attend" if high_impact else "Track*",
                f"Exploitation: poc | Auto: {auto} | Impact: {impact}"
            )
        return (
            "Attend" if (high_impact and auto == "yes") else "Track*",
            f"Exploitation: poc | Auto: {auto} | Impact: {impact}"
        )
    
    if impact == "total":
        if auto == "yes":
            return (
                "Attend" if high_impact else "Track*",
                f"Exploitation: {exp} | Auto: {auto} | Impact: {impact}"
            )
        return (
            "Track*" if high_impact else "Track",
            f"Exploitation: {exp} | Auto: {auto} | Impact: {impact}"
        )
    
    return (
        "Track",
        f"Exploitation: {exp} | Auto: {auto} | Impact: {impact}"
    )


def parse_cvss(cvss_str: str) -> float:
    """Parse CVSS value from string."""
    try:
        return float(str(cvss_str).strip().replace(",", "."))
    except ValueError:
        return 0.0


def evaluate_cvss_fallback(cvss: float, is_critical: bool, is_exposed: bool) -> tuple[str, str]:
    """
    Evaluate without CVE number, based on CVSS score and asset context.
    """
    high_impact = is_critical or is_exposed
    
    if cvss >= 9.0:
        decision = "Attend" if high_impact else "Track*"
    elif cvss >= 7.0:
        decision = "Track*" if high_impact else "Track"
    else:
        decision = "Track"
    
    details = f"No CVE -> CVSS fallback ({cvss:.1f})"
    return decision, details


def escape_html(text: str) -> str:
    """Escape HTML special characters."""
    return html.escape(str(text))


def get_cve_summary_and_affected(cve_data: dict) -> tuple[str, list[str]]:
    """
    Extract CVE summary and affected software from the CVE data.
    
    Returns:
        Tuple of (summary, list of affected products)
    """
    summary = ""
    affected_products = []
    
    # Get description
    containers = cve_data.get("containers", {})
    cna = containers.get("cna", {})
    
    descriptions = cna.get("descriptions", [])
    for desc in descriptions:
        if desc.get("lang") == "en" or desc.get("lang") == "en-US":
            summary = desc.get("value", "")
            break
    
    # Get affected products
    affected = cna.get("affected", [])
    for product in affected:
        product_name = product.get("product", "Unknown product")
        vendor = product.get("vendor", "Unknown vendor")
        versions = product.get("versions", [])
        version_ranges = []
        for v in versions:
            version = v.get("version", "Unknown")
            status = v.get("status", "")
            if status == "affected":
                version_ranges.append(version)
        if product_name != "Unknown product" or version_ranges:
            affected_products.append(f"{vendor} {product_name} {', '.join(version_ranges)}")
    
    return summary, affected_products


# =============================================================================
# DATA STRUCTURE
# =============================================================================

def build_cve_data(cve_id: str, ssvc_data: dict | None, cvss_info: dict | None,
                   epss_info: dict | None, cve_data: dict | None) -> dict:
    """
    Build a structured data dictionary containing all CVE information.
    
    Args:
        cve_id: The CVE identifier
        ssvc_data: SSVC evaluation data
        cvss_info: CVSS score information
        epss_info: EPSS score information
        cve_data: Full CVE details
    
    Returns:
        Structured dictionary with all CVE data
    """
    # Build context evaluations
    contexts = [
        ("🌐 Internet-Exposed", False, True),
        ("🏠 Local System", False, False),
        ("⚠️ Critical System", True, False),
    ]
    
    results = []
    for context_name, is_critical, is_exposed in contexts:
        if ssvc_data:
            decision, details = evaluate_ssvc(ssvc_data, is_critical, is_exposed)
        else:
            decision, details = evaluate_cvss_fallback(0.0, is_critical, is_exposed)
        
        sla = get_sla_mapping().get(decision, "Unknown SLA")
        results.append({
            "name": context_name,
            "decision": decision,
            "sla": sla,
            "details": details,
            "is_critical": is_critical,
            "is_exposed": is_exposed,
        })
    
    # Build CVE details section
    cve_details = {}
    if ssvc_data:
        cve_details["exploitation"] = ssvc_data.get("exploitation", "Unknown").upper()
        cve_details["automatable"] = ssvc_data.get("automatable", "Unknown").upper()
        cve_details["impact"] = ssvc_data.get("technical impact", "Unknown").upper()
    
    if cvss_info:
        cve_details["cvss"] = {
            "score": cvss_info["score"],
            "version": cvss_info["version"],
            "classification": cvss_info["classification"],
        }
    
    if epss_info:
        cve_details["epss"] = {
            "score": epss_info["score"],
            "percentile": epss_info["percentile"],
            "risk": epss_info["risk"],
            "percentile_desc": epss_info["percentile_desc"],
        }
    
    # Build summary and affected
    summary = ""
    affected_products = []
    if cve_data:
        summary, affected_products = get_cve_summary_and_affected(cve_data)
    
    # Build links
    cve_url = f"https://cve.mitre.org/cgi-bin/cvename.cgi?name={cve_id}"
    opencve_url = f"https://app.opencve.io/cve/{cve_id}"
    
    return {
        "cve_id": cve_id,
        "cve_details": cve_details,
        "summary": summary,
        "affected": affected_products,
        "contexts": results,
        "links": {
            "cve_details": cve_url,
            "opencve": opencve_url,
        },
    }


# =============================================================================
# FORMATTERS
# =============================================================================

def get_classification_color(classification: str) -> str:
    """Return hex color for CVSS classification."""
    colors = {
        "None": "#9e9e9e",
        "Low": "#4caf50",
        "Medium": "#ff9800",
        "High": "#f44336",
        "Critical": "#7b1fa2",
    }
    return colors.get(classification, "#607d8b")


def format_html(data: dict) -> str:
    """Format CVE data as HTML."""
    lines = []
    
    # Header
    cve_id = escape_html(data["cve_id"])
    lines.append(f'<div><h3>CVE Evaluation for {cve_id}</h3>')
    
    # CVE Details
    lines.append('<h4>CVE Details</h4>')
    lines.append('<p style="margin: 5px 0;">')
    
    parts = []
    details = data.get("cve_details", {})
    
    if "exploitation" in details:
        parts.append(f"Exploitation: {escape_html(details['exploitation'])}")
    if "automatable" in details:
        parts.append(f"Automatable: {escape_html(details['automatable'])}")
    if "impact" in details:
        parts.append(f"Impact: {escape_html(details['impact'])}")
    if "cvss" in details:
        cvss = details["cvss"]
        cls = cvss["classification"]
        color = get_classification_color(cls)
        parts.append(f"CVSS {escape_html(cvss['version'])}: {cvss['score']} "
                     f'<span style="background: {color}; color: white; '
                     f'padding: 2px 8px; border-radius: 3px;">{escape_html(cls)}</span>')
    if "epss" in details:
        epss = details["epss"]
        parts.append(f'<span style="background: #2196f3; color: white; padding: 2px 8px; '
                     f'border-radius: 3px;">EPSS Exploit Likelihood (30d): {epss["score"]:.1f}% ({epss["percentile_desc"]})</span>')
    
    lines.append(" | ".join(parts) if parts else "No details available")
    lines.append('</p>')
    
    # Summary and affected
    if data.get("summary"):
        summary = escape_html(data["summary"][:800])
        lines.append(f'<p><b>Summary:</b> {summary}...</p>')
    if data.get("affected"):
        affected = escape_html(", ".join(data["affected"]))
        lines.append(f'<p><b>Affected:</b> {affected}</p>')
    
    # Context evaluations
    lines.append('<h4>Context-Based Evaluations</h4>')
    lines.append('<table>')
    lines.append('<tr><th>Context</th><th>Decision</th><th>SLA</th><th>Details</th></tr>')
    
    for ctx in data["contexts"]:
        decision_clean = ctx["decision"].replace("**", "")
        lines.append(f'<tr>')
        lines.append(f'<td>{escape_html(ctx["name"])}</td>')
        lines.append(f'<td><b>{escape_html(decision_clean)}</b></td>')
        lines.append(f'<td>{escape_html(ctx["sla"])}</td>')
        lines.append(f'<td>{escape_html(ctx["details"])}</td>')
        lines.append('</tr>')
    
    lines.append('</table>')
    
    # Summary
    decisions = [c["decision"].replace("**", "") for c in data["contexts"]]
    # Build summary based on available contexts
    summary_parts = []
    if len(decisions) >= 1:
        summary_parts.append(f"Internet: <b>{escape_html(decisions[0])}</b>")
    if len(decisions) >= 2:
        summary_parts.append(f"Local: <b>{escape_html(decisions[1])}</b>")
    if len(decisions) >= 3:
        summary_parts.append(f"Critical: <b>{escape_html(decisions[2])}</b>")
    lines.append(f'<p><b>Summary:</b> {(" | ").join(summary_parts)}</p>')
    
    # Links
    links = data.get("links", {})
    lines.append(f'<p style="margin-top: 10px;"><b>Links:</b> '
                 f'<a href="{escape_html(links.get("cve_details", ""))}" style="color: #1a73e8;">CVE Details</a> | '
                 f'<a href="{escape_html(links.get("opencve", ""))}" style="color: #1a73e8;">OpenCVE</a>')
    lines.append('</p>')
    
    lines.append('<p><i>Choose the appropriate response based on your system context.</i></p>')
    lines.append('</div>')
    
    return "\n".join(lines)


def format_text(data: dict) -> str:
    """Format CVE data as plain text."""
    lines = []
    
    # Header
    lines.append(f"CVE Evaluation for {data['cve_id']}")
    
    # CVE Details
    lines.append("")
    lines.append("CVE Details:")
    parts = []
    details = data.get("cve_details", {})
    
    if "exploitation" in details:
        parts.append(f"Exploitation: {details['exploitation']}")
    if "automatable" in details:
        parts.append(f"Automatable: {details['automatable']}")
    if "impact" in details:
        parts.append(f"Impact: {details['impact']}")
    if "cvss" in details:
        cvss = details["cvss"]
        parts.append(f"CVSS {cvss['version']}: {cvss['score']} ({cvss['classification']})")
    if "epss" in details:
        epss = details["epss"]
        parts.append(f"EPSS Exploit Likelihood (30d): {epss['score']:.1f}% ({epss['percentile_desc']})")
    
    lines.append(" | ".join(parts) if parts else "No details available")
    
    # Summary and affected
    if data.get("summary"):
        lines.append(f"Summary: {data['summary'][:800]}...")
    if data.get("affected"):
        lines.append(f"Affected: {', '.join(data['affected'])}")
    
    # Context evaluations
    lines.append("")
    lines.append("Context-Based Evaluations:")
    
    for ctx in data["contexts"]:
        lines.append(f"{ctx['name']}:")
        lines.append(f"  Decision: {ctx['decision']}")
        lines.append(f"  SLA: {ctx['sla']}")
        lines.append(f"  {ctx['details']}")
        lines.append("")
    
    # Summary
    decisions = [c["decision"].replace("**", "") for c in data["contexts"]]
    # Build summary based on available contexts
    summary_parts = []
    if len(decisions) >= 1:
        summary_parts.append(f"Internet: {decisions[0]}")
    if len(decisions) >= 2:
        summary_parts.append(f"Local: {decisions[1]}")
    if len(decisions) >= 3:
        summary_parts.append(f"Critical: {decisions[2]}")
    lines.append(f"Summary: {(' | ').join(summary_parts)}")
    lines.append("")
    
    # Links
    links = data.get("links", {})
    lines.append("Links:")
    lines.append(f"- CVE Details: {links.get('cve_details', '')}")
    lines.append(f"- OpenCVE: {links.get('opencve', '')}")
    lines.append("")
    lines.append("Choose the appropriate response based on your system context.")
    
    return "\n".join(lines)


def format_markdown(data: dict) -> str:
    """Format CVE data as Markdown."""
    lines = []
    
    # Header
    cve_id = data["cve_id"]
    lines.append(f"# CVE Evaluation for {cve_id}")
    
    # CVE Details
    lines.append("")
    lines.append("## CVE Details")
    
    parts = []
    details = data.get("cve_details", {})
    
    if "exploitation" in details:
        parts.append(f"**Exploitation:** {details['exploitation']}")
    if "automatable" in details:
        parts.append(f"**Automatable:** {details['automatable']}")
    if "impact" in details:
        parts.append(f"**Impact:** {details['impact']}")
    if "cvss" in details:
        cvss = details["cvss"]
        parts.append(f"**CVSS:** {cvss['score']} {cvss['version']} ({cvss['classification']})")
    if "epss" in details:
        epss = details["epss"]
        parts.append(f"**EPSS:** {epss['score']:.1f}% {epss['percentile_desc']}")
    
    lines.append(" | ".join(parts) if parts else "No details available")
    
    # Summary and affected
    if data.get("summary"):
        lines.append("")
        lines.append("## Summary")
        lines.append(data["summary"][:800] + "...")
    
    if data.get("affected"):
        lines.append("")
        lines.append("## Affected Software")
        lines.append(", ".join(data['affected']))
    
    # Context evaluations
    lines.append("")
    lines.append("## Context-Based Evaluations")
    lines.append("")
    lines.append("| Context | Decision | SLA | Details |")
    lines.append("|---------|----------|-----|---------|")
    
    for ctx in data["contexts"]:
        lines.append(f"| {ctx['name']} | **{ctx['decision']}** | {ctx['sla']} | {ctx['details']} |")
    
    # Summary
    lines.append("")
    decisions = [c["decision"].replace("**", "") for c in data["contexts"]]
    lines.append(f"### Summary")
    lines.append(f"Internet: **{decisions[0]}** | Local: **{decisions[1]}** | Critical: **{decisions[2]}**")
    
    # Links
    lines.append("")
    links = data.get("links", {})
    lines.append("## Links")
    lines.append(f"- [CVE Details]({links.get('cve_details', '')})")
    lines.append(f"- [OpenCVE]({links.get('opencve', '')})")
    lines.append("")
    lines.append("*Choose the appropriate response based on your system context.*")
    
    return "\n".join(lines)


def format_json(data: dict) -> str:
    """Format CVE data as JSON."""
    # Create a copy and convert to serializable format
    output = {
        "cve_id": data["cve_id"],
        "cve_details": data.get("cve_details", {}),
        "summary": data.get("summary", ""),
        "affected": data.get("affected", []),
        "contexts": data.get("contexts", []),
        "links": data.get("links", {}),
    }
    return json.dumps(output, indent=2)


# =============================================================================
# MAIN FORMAT FUNCTION
# =============================================================================

def format_response(data: dict, formats: list[str] = None) -> dict:
    """
    Format CVE data using specified format functions.
    
    Args:
        data: The structured CVE data dictionary
        formats: List of format names to generate ('html', 'text', 'markdown', 'json')
    
    Returns:
        Dictionary with format names as keys and formatted strings as values
    """
    if formats is None:
        formats = ['html', 'text', 'markdown', 'json']
    
    formatters = {
        'html': format_html,
        'text': format_text,
        'markdown': format_markdown,
        'json': format_json,
    }
    
    results = {}
    for fmt in formats:
        if fmt in formatters:
            results[fmt] = formatters[fmt](data)
    
    return results


# =============================================================================
# EVALUATION
# =============================================================================

def evaluate_cve(cve_id: str) -> dict:
    """
    Main evaluation function that orchestrates all CVE data collection and formatting.
    
    Args:
        cve_id: The CVE identifier (e.g., "CVE-2026-4738")
    
    Returns:
        Dictionary with 'html', 'text', 'markdown', 'json' formatted outputs
        plus 'data' key containing the structured data
    """
    # Extract just the CVE ID (in case there's extra text)
    match = re.search(r"(CVE-\d{4}-\d{4,7})", cve_id, re.IGNORECASE)
    if not match:
        return {
            "error": f"Invalid CVE format: {cve_id}",
            "html": f"<div><h3>Invalid CVE ID</h3><p>Expected format: CVE-YYYY-NNNNN (e.g., CVE-2026-4738)</p></div>",
            "text": f"Invalid CVE ID: {cve_id}\nExpected format: CVE-YYYY-NNNNN (e.g., CVE-2026-4738)",
            "markdown": f"# Invalid CVE ID\n\nExpected format: CVE-YYYY-NNNNN (e.g., CVE-2026-4738)",
            "json": json.dumps({"error": f"Invalid CVE format: {cve_id}"}),
        }
    
    cve_id = match.group(1).upper()
    
    # Retrieve full CVE details first (needed for CVSS and EPSS)
    cve_data = get_cve_details(cve_id)
    
    if not cve_data:
        return {
            "error": f"Could not retrieve CVE data for {cve_id}",
            "html": f"<div><h3>Not Found</h3><p>Could not retrieve data for {cve_id}</p></div>",
            "text": f"Could not retrieve CVE data for {cve_id}",
            "markdown": f"# Not Found\n\nCould not retrieve data for {cve_id}",
            "json": json.dumps({"error": f"Could not retrieve CVE data for {cve_id}"}),
        }
    
    # Extract EPSS info
    epss_info = get_epss_score(cve_id)
    epss_score = epss_info["score"] / 100 if epss_info else 0.0  # Convert to 0-1 for ssvc lookup
    
    # Retrieve CVE data from CISA SSVC (with dynamic KEV/EPSS escalation)
    ssvc_data = get_cisa_ssvc(cve_id, epss_score)
    
    # Extract CVSS info from CVE data
    cvss_info = get_cvss_score(cve_data) if cve_data else None
    
    # Build structured data
    structured_data = build_cve_data(cve_id, ssvc_data, cvss_info, epss_info, cve_data)
    
    # Format response
    formatted = format_response(structured_data)
    
    return {
        "cve_id": cve_id,
        "data": structured_data,
        "html": formatted["html"],
        "text": formatted["text"],
        "markdown": formatted["markdown"],
        "json": formatted["json"],
    }


# =============================================================================
# COMMAND LINE INTERFACE
# =============================================================================

def format_text_filtered(data: dict, internet_facing: bool = False, critical: bool = False, local: bool = False) -> str:
    """Format CVE data as plain text with filtered contexts."""
    lines = []
    
    # Header
    lines.append(f"CVE Evaluation for {data['cve_id']}")
    
    # CVE Details
    lines.append("")
    lines.append("CVE Details:")
    parts = []
    details = data.get("cve_details", {})
    
    if "exploitation" in details:
        parts.append(f"Exploitation: {details['exploitation']}")
    if "automatable" in details:
        parts.append(f"Automatable: {details['automatable']}")
    if "impact" in details:
        parts.append(f"Impact: {details['impact']}")
    if "cvss" in details:
        cvss = details["cvss"]
        parts.append(f"CVSS {cvss['version']}: {cvss['score']} ({cvss['classification']})")
    if "epss" in details:
        epss = details["epss"]
        parts.append(f"EPSS Exploit Likelihood (30d): {epss['score']:.1f}% ({epss['percentile_desc']})")
    
    lines.append(" | ".join(parts) if parts else "No details available")
    
    # Summary and affected
    if data.get("summary"):
        lines.append(f"Summary: {data['summary'][:800]}...")
    if data.get("affected"):
        lines.append(f"Affected: {', '.join(data['affected'])}")
    
    # Context evaluations - filter based on flags
    lines.append("")
    lines.append("Context-Based Evaluations:")
    
    contexts = data["contexts"]
    if internet_facing:
        contexts = [c for c in contexts if c["is_exposed"]]
    elif critical:
        contexts = [c for c in contexts if c["is_critical"]]
    elif local:
        contexts = [c for c in contexts if not c["is_exposed"] and not c["is_critical"]]
    else:
        # Default: show all three
        contexts = data["contexts"]
    
    for ctx in contexts:
        lines.append(f"{ctx['name']}:")
        lines.append(f"  Decision: {ctx['decision']}")
        lines.append(f"  SLA: {ctx['sla']}")
        lines.append(f"  {ctx['details']}")
        lines.append("")
    
    # Summary
    decisions = [c["decision"].replace("**", "") for c in contexts]
    if internet_facing:
        lines.append(f"Summary: Internet: {decisions[0] if decisions else 'N/A'}")
    elif critical:
        lines.append(f"Summary: Critical: {decisions[0] if decisions else 'N/A'}")
    elif local:
        lines.append(f"Summary: Local: {decisions[0] if decisions else 'N/A'}")
    else:
        # Build summary based on available contexts
        summary_parts = []
        for i, ctx in enumerate(contexts):
            ctx_name = ctx["name"]
            decision = decisions[i] if i < len(decisions) else 'N/A'
            if "Internet" in ctx_name:
                summary_parts.append(f"Internet: {decision}")
            elif "Local" in ctx_name:
                summary_parts.append(f"Local: {decision}")
            elif "Critical" in ctx_name:
                summary_parts.append(f"Critical: {decision}")
        lines.append(f"Summary: {' | '.join(summary_parts)}")
    lines.append("")
    
    # Links
    links = data.get("links", {})
    lines.append("Links:")
    lines.append(f"- CVE Details: {links.get('cve_details', '')}")
    lines.append(f"- OpenCVE: {links.get('opencve', '')}")
    lines.append("")
    lines.append("Choose the appropriate response based on your system context.")
    
    return "\n".join(lines)


def main():
    """Main function for command-line usage."""
    import sys
    import argparse
    
    parser = argparse.ArgumentParser(
        description="CVE Evaluator - Get CVE information with context-based evaluation"
    )
    parser.add_argument(
        "cve_id",
        nargs="?",
        help="CVE identifier (e.g., CVE-2026-4738)"
    )
    parser.add_argument(
        "-f", "--format",
        choices=["html", "text", "markdown", "json"],
        default="text",
        help="Output format (default: text)"
    )
    parser.add_argument(
        "-i", "--internet-facing",
        action="store_true",
        help="Evaluate as internet-facing system (only show Internet-Exposed context)"
    )
    parser.add_argument(
        "-c", "--critical",
        action="store_true",
        help="Evaluate as critical system (only show Critical System context)"
    )
    parser.add_argument(
        "-l", "--local",
        action="store_true",
        help="Evaluate as local system (only show Local System context)"
    )
    parser.add_argument(
        "-s", "--subnet",
        help="Specify subnet/CIDR for critical system detection (e.g., 10.10.1.0/24)"
    )
    parser.add_argument(
        "--ip",
        help="Specify IP address for automatic exposure detection"
    )
    parser.add_argument(
        "-a", "--all-contexts",
        action="store_true",
        help="Show all three context evaluations"
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Show verbose output"
    )
    
    args = parser.parse_args()
    
    if not args.cve_id:
        parser.print_help()
        print("\nError: CVE ID is required")
        sys.exit(1)
    
    # Set critical subnets from CLI or default
    if args.subnet:
        set_critical_subnets([args.subnet])
    
    # Load critical subnets from config if available
    try:
        import yaml
        try:
            with open('config.yaml', 'r') as f:
                config = yaml.safe_load(f)
                if config and 'critical_subnets' in config:
                    set_critical_subnets(config['critical_subnets'])
        except FileNotFoundError:
            pass
    except ImportError:
        pass
    
    # Evaluate the CVE
    result = evaluate_cve(args.cve_id)
    
    if "error" in result:
        print(f"Error: {result['error']}", file=sys.stderr)
        sys.exit(1)
    
    # Build filtered data if context selection is requested
    filtered_data = result["data"]
    output_format = args.format
    
    # If --ip is specified, calculate is_exposed and is_critical based on that IP
    if args.ip:
        ip = args.ip.strip()
        is_exposed = is_ip_internet_exposed(ip)
        # For critical, check if IP is in critical_subnets
        is_critical = False
        for subnet in get_critical_subnets():
            try:
                if is_ip_in_networks(ip, [subnet]):
                    is_critical = True
                    break
            except ValueError:
                pass
        
        # Rebuild contexts with the calculated values
        contexts = result["data"]["contexts"]
        new_contexts = []
        for ctx in contexts:
            ctx_name = ctx["name"]
            # Match context by emoji prefix
            if ctx_name.startswith("🌐") and is_exposed:
                new_contexts.append(ctx)
            elif ctx_name.startswith("⚠️") and is_critical:
                new_contexts.append(ctx)
            elif ctx_name.startswith("🏠") and not is_exposed and not is_critical:
                new_contexts.append(ctx)
        
        filtered_data = {
            **result["data"],
            "contexts": new_contexts
        }
    
    if args.internet_facing:
        filtered_data = {
            **filtered_data,
            "contexts": [c for c in filtered_data["contexts"] if c["is_exposed"]]
        }
    elif args.critical:
        filtered_data = {
            **filtered_data,
            "contexts": [c for c in filtered_data["contexts"] if c["is_critical"]]
        }
    elif args.local:
        filtered_data = {
            **filtered_data,
            "contexts": [c for c in filtered_data["contexts"] if not c["is_exposed"] and not c["is_critical"]]
        }
    
    # Build the formatted output
    if output_format == "text":
        if args.internet_facing:
            print(format_text_filtered(filtered_data, internet_facing=True))
        elif args.critical:
            print(format_text_filtered(filtered_data, critical=True))
        elif args.local:
            print(format_text_filtered(filtered_data, local=True))
        elif args.ip:
            # If --ip was specified, use the filtered data
            # Calculate is_exposed and is_critical from the IP
            ip = args.ip.strip()
            is_exposed = is_ip_internet_exposed(ip)
            is_critical = False
            for subnet in get_critical_subnets():
                try:
                    if is_ip_in_networks(ip, [subnet]):
                        is_critical = True
                        break
                except ValueError:
                    pass
            
            # Determine context name based on is_exposed and is_critical
            ctx_name = "🏠 Local System"
            if is_exposed:
                ctx_name = "🌐 Internet-Exposed"
            elif is_critical:
                ctx_name = "⚠️ Critical System"
            
            # Find the matching context
            ctx = None
            for c in filtered_data["contexts"]:
                if c["name"] == ctx_name:
                    ctx = c
                    break
            
            if ctx:
                # Use format_text_filtered with the matching context
                print(format_text_filtered(filtered_data, local=(not is_exposed and not is_critical)))
            else:
                print("No matching context found for the specified IP.")
        else:
            print(result["text"])
    elif output_format == "html":
        print(format_html(filtered_data))
    elif output_format == "markdown":
        print(format_markdown(filtered_data))
    elif output_format == "json":
        print(format_json(filtered_data))


if __name__ == "__main__":
    main()
