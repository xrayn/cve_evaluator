# CVE Evaluator - Core evaluation logic for CVE information
# This module contains the core CVE evaluation functionality without bot-specific code

import time
import urllib.request
import json
import re
import ipaddress
from urllib.error import HTTPError, URLError


# =============================================================================
# CONFIGURATION
# =============================================================================
# Define critical subnets that should be considered high priority
DEFAULT_CRITICAL_SUBNETS = [
    "10.10.1.0/24",   # Example: Server VLAN / Domain Controller / vCenter
    "192.168.100.5",  # Example: Single critical server IP
]

# Optional: Internal IPs that are exposed via NAT / Port Forwarding
ADDITIONAL_EXPOSED_SUBNETS = [
    # "10.20.0.0/24",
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


def get_epss_score(cve_id: str) -> dict | None:
    """
    Retrieves EPSS score from First.org EPSS API.
    
    Args:
        cve_id: The CVE identifier (e.g., "CVE-2026-4738")
    
    Returns:
        Dictionary with 'score', 'percentile' or None if not found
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
                # Convert float to percentage (multiply by 100)
                score_percent = float(epss.get("epss", "0")) * 100
                percentile = float(epss.get("percentile", "0")) * 100
                risk_level = get_epss_risk_level(percentile)
                return {
                    "score": score_percent,
                    "percentile": percentile,
                    "risk_level": risk_level
                }
    except (HTTPError, URLError, TimeoutError, ValueError) as e:
        print(f"[Warning] EPSS API error for {cve_id}: {e}")
    
    return None


def get_epss_risk_level(percentile: float) -> str:
    """Return EPSS risk level based on percentile."""
    if percentile < 25:
        return "(Lower risk)"
    elif percentile < 50:
        return "(Below average)"
    elif percentile < 75:
        return "(Above average)"
    elif percentile < 90:
        return "(High risk)"
    else:
        return "(Critical risk)"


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
SLA_MAPPING = {
    "Act": "24-48 hours (Emergency)",
    "Attend": "3-7 days (Urgent)",
    "Track*": "14-30 days (Monitor)",
    "Track": "Regular patch cycle",
}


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


def is_ip_internet_exposed(ip_str: str, extra_exposed: list[str]) -> bool:
    """Automatically detect if a system is exposed to the internet based on its IP."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        if ip_obj.is_global:
            return True
        return is_ip_in_networks(ip_str, extra_exposed)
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
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;").replace("'", "&#39;")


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


def format_response(cve_id: str, ssvc_data: dict | None, cvss_info: dict | None, 
                   epss_info: dict | None, cve_data: dict | None) -> dict:
    """Format the response using HTML for Matrix.
    
    Returns:
        Dictionary with 'html' and 'text' keys containing the formatted response.
    """
    # Header
    html = f'<div><h3>CVE Evaluation for {escape_html(cve_id)}</h3>'
    
    # CVE Details - compact format
    html += '<h4>CVE Details</h4>'
    html += '<p style="margin: 5px 0;">'
    
    details_parts = []
    if ssvc_data:
        exploitation = ssvc_data.get("exploitation", "Unknown").upper()
        auto = ssvc_data.get("automatable", "Unknown").upper()
        impact = ssvc_data.get("technical impact", "Unknown").upper()
        details_parts.append(f"Exploitation: {exploitation}")
        details_parts.append(f"Automatable: {auto}")
        details_parts.append(f"Impact: {impact}")
    
    if cvss_info:
        classification = cvss_info['classification']
        classification_html = f'<span style="background: {get_classification_color(classification)}; color: white; padding: 2px 8px; border-radius: 3px;">{classification}</span>'
        details_parts.append(f"CVSS {cvss_info['version']}: {cvss_info['score']} {classification_html}")
    
    if epss_info:
        epss_html = f'<span style="background: #2196f3; color: white; padding: 2px 8px; border-radius: 3px;">EPSS: {epss_info["score"]:.1f}%</span>'
        details_parts.append(f"{epss_html} {epss_info['risk_level']}")
    
    html += " | ".join(details_parts) if details_parts else "No details available"
    html += '</p>'
    
    # Summary and affected software (if available)
    if cve_data:
        summary, affected_products = get_cve_summary_and_affected(cve_data)
        if summary:
            html += f'<p><b>Summary:</b> {escape_html(summary[:800])}...</p>'
        if affected_products:
            html += f'<p><b>Affected:</b> {escape_html(", ".join(affected_products))}</p>'
    
    # Context-Based Evaluations
    html += '<h4>Context-Based Evaluations</h4>'
    html += '<table>'
    html += '<tr><th>Context</th><th>Decision</th><th>SLA</th><th>Details</th></tr>'
    
    # Evaluate for three different contexts
    contexts = [
        ("🌐 Internet-Exposed", False, True),    # Internet-exposed
        ("🏠 Local System", False, False),       # Local/internal
        ("⚠️ Critical System", True, False),     # Critical system
    ]
    
    results = []
    for context_name, is_critical, is_exposed in contexts:
        if ssvc_data:
            decision, details = evaluate_ssvc(ssvc_data, is_critical, is_exposed)
        else:
            # Fallback evaluation
            decision, details = evaluate_cvss_fallback(0.0, is_critical, is_exposed)
        
        sla = SLA_MAPPING.get(decision, "Unknown SLA")
        results.append((context_name, decision, sla, details))
    
    for context_name, decision, sla, details in results:
        decision_clean = decision.replace("**", "")
        html += f'<tr>'
        html += f'<td>{context_name}</td>'
        html += f'<td><b>{escape_html(decision_clean)}</b></td>'
        html += f'<td>{escape_html(sla)}</td>'
        html += f'<td>{escape_html(details)}</td>'
        html += '</tr>'
    
    html += '</table>'
    
    # Summary
    decisions = [r[1].replace("**", "") for r in results]
    html += f'<p><b>Summary:</b> Internet: <b>{escape_html(decisions[0])}</b> | Local: <b>{escape_html(decisions[1])}</b> | Critical: <b>{escape_html(decisions[2])}</b></p>'
    
    # Links
    cve_url = f"https://cve.mitre.org/cgi-bin/cvename.cgi?name={cve_id}"
    opencve_url = f"https://app.opencve.io/cve/{cve_id}"
    html += f'<p style="margin-top: 10px;"><b>Links:</b> '
    html += f'<a href="{cve_url}" style="color: #1a73e8;">CVE Details</a> | '
    html += f'<a href="{opencve_url}" style="color: #1a73e8;">OpenCVE</a>'
    html += '</p>'
    
    html += '<p><i>Choose the appropriate response based on your system context.</i></p>'
    html += '</div>'
    
    # Plain text fallback
    text_lines = []
    text_lines.append(f"CVE Evaluation for {cve_id}")
    
    # CVE Details
    text_lines.append("")
    text_lines.append("CVE Details:")
    details_parts = []
    if ssvc_data:
        details_parts.append(f"Exploitation: {ssvc_data.get('exploitation', 'Unknown').upper()}")
        details_parts.append(f"Automatable: {ssvc_data.get('automatable', 'Unknown').upper()}")
        details_parts.append(f"Impact: {ssvc_data.get('technical impact', 'Unknown').upper()}")
    if cvss_info:
        details_parts.append(f"CVSS {cvss_info['version']}: {cvss_info['score']} ({cvss_info['classification']})")
    if epss_info:
        details_parts.append(f"EPSS: {epss_info['score']:.1f}% {epss_info['risk_level']}")
    text_lines.append(" | ".join(details_parts) if details_parts else "No details available")
    
    # Summary and affected (if available)
    if cve_data:
        summary, affected_products = get_cve_summary_and_affected(cve_data)
        if summary:
            text_lines.append(f"Summary: {summary[:800]}...")
        if affected_products:
            text_lines.append(f"Affected: {', '.join(affected_products)}")
    
    # Context-Based Evaluations
    text_lines.append("")
    text_lines.append("Context-Based Evaluations:")
    for context_name, decision, sla, details in results:
        decision_clean = decision.replace("**", "")
        text_lines.append(f"{context_name}:")
        text_lines.append(f"  Decision: {decision_clean}")
        text_lines.append(f"  SLA: {sla}")
        text_lines.append(f"  {details}")
        text_lines.append("")
    
    text_lines.append(f"Summary: Internet: {decisions[0]} | Local: {decisions[1]} | Critical: {decisions[2]}")
    text_lines.append("")
    text_lines.append("Links:")
    text_lines.append(f"- CVE Details: {cve_url}")
    text_lines.append(f"- OpenCVE: {opencve_url}")
    text_lines.append("")
    text_lines.append("Choose the appropriate response based on your system context.")
    
    text_content = "\n".join(text_lines)
    
    return {
        "html": html,
        "text": text_content
    }


def get_classification_color(classification: str) -> str:
    """Return hex color for CVSS classification."""
    colors = {
        "None": "#9e9e9e",
        "Low": "#4caf50",
        "Medium": "#ff9800",
        "High": "#f44336",
        "Critical": "#7b1fa2"
    }
    return colors.get(classification, "#607d8b")


def evaluate_cve(cve_id: str) -> dict:
    """
    Main evaluation function that orchestrates all CVE data collection and formatting.
    
    Args:
        cve_id: The CVE identifier (e.g., "CVE-2026-4738")
    
    Returns:
        Dictionary with 'html', 'text', 'ssvc_data', 'cvss_info', 'epss_info', 'cve_data'
    """
    # Extract just the CVE ID (in case there's extra text)
    match = re.search(r"(CVE-\d{4}-\d{4,7})", cve_id, re.IGNORECASE)
    if not match:
        return {
            "error": f"Invalid CVE format: {cve_id}",
            "html": f"<div><h3>Invalid CVE ID</h3><p>Expected format: CVE-YYYY-NNNNN (e.g., CVE-2026-4738)</p></div>",
            "text": f"Invalid CVE ID: {cve_id}\nExpected format: CVE-YYYY-NNNNN (e.g., CVE-2026-4738)"
        }
    
    cve_id = match.group(1).upper()
    
    # Retrieve full CVE details first (needed for CVSS and EPSS)
    cve_data = get_cve_details(cve_id)
    
    if not cve_data:
        return {
            "error": f"Could not retrieve CVE data for {cve_id}",
            "html": f"<div><h3>Not Found</h3><p>Could not retrieve data for {cve_id}</p></div>",
            "text": f"Could not retrieve CVE data for {cve_id}"
        }
    
    # Extract EPSS info
    epss_info = get_epss_score(cve_id)
    epss_score = epss_info["score"] / 100 if epss_info else 0.0  # Convert to 0-1 for ssvc lookup
    
    # Retrieve CVE data from CISA SSVC (with dynamic KEV/EPSS escalation)
    ssvc_data = get_cisa_ssvc(cve_id, epss_score)
    
    # Extract CVSS info from CVE data
    cvss_info = get_cvss_score(cve_data) if cve_data else None
    
    # Format response
    response = format_response(cve_id, ssvc_data, cvss_info, epss_info, cve_data)
    
    return {
        "cve_id": cve_id,
        "ssvc_data": ssvc_data,
        "cvss_info": cvss_info,
        "epss_info": epss_info,
        "cve_data": cve_data,
        "html": response["html"],
        "text": response["text"]
    }


def main():
    """Main function for command-line usage."""
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python3 cve_evaluator.py <CVE-ID>")
        print("Example: python3 cve_evaluator.py CVE-2026-4738")
        sys.exit(1)
    
    cve_id = sys.argv[1]
    
    # Evaluate the CVE
    result = evaluate_cve(cve_id)
    
    if "error" in result:
        print(f"Error: {result['error']}")
        sys.exit(1)
    
    # Print formatted output
    print("=" * 60)
    print(result["text"])
    print("=" * 60)
    print()
    print("HTML Output:")
    print("-" * 40)
    print(result["html"])
    print("-" * 40)


if __name__ == "__main__":
    main()
