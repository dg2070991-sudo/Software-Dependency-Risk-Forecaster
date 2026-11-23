import re
import requests
from packaging import version
from concurrent.futures import ThreadPoolExecutor, as_completed

PYPI_URL = "https://pypi.org/pypi/{}/json"
OSV_URL = "https://api.osv.dev/v1/query"
TIMEOUT = 10
MAX_WORKERS = 5

SEVERITY_WEIGHTS = {
    "CRITICAL": 50,
    "HIGH": 35,
    "MEDIUM": 20,
    "LOW": 10,
    "UNKNOWN": 15
}


def clean_version(value):
    """Normalize common version specifier prefixes."""
    if value is None:
        return None

    value = str(value).strip()

    for prefix in ("==", "~=", ">=", "<=", "!=", ">", "<"):
        if value.startswith(prefix):
            value = value[len(prefix):].strip()
            break

    value = re.sub(r"^[vV]", "", value)
    return value or None


def compare_versions(current_version, latest_version):
    """Return whether a valid current version is older than latest."""
    current = clean_version(current_version)
    latest = clean_version(latest_version)

    if not current or not latest or current == "Not specified":
        return None, "unknown"

    try:
        current_parsed = version.parse(current)
        latest_parsed = version.parse(latest)

        if not isinstance(current_parsed, version.Version):
            return None, "unknown"

        if not isinstance(latest_parsed, version.Version):
            return None, "unknown"

        if current_parsed < latest_parsed:
            if current_parsed.major < latest_parsed.major:
                return True, "major"
            if current_parsed.minor < latest_parsed.minor:
                return True, "minor"
            return True, "patch"

        return False, "current"

    except (version.InvalidVersion, TypeError, ValueError):
        return None, "unknown"


def get_latest_version(package_name):
    """Return latest PyPI version and lookup status."""
    try:
        response = requests.get(
            PYPI_URL.format(package_name),
            timeout=TIMEOUT
        )

        if response.status_code == 200:
            latest = response.json().get("info", {}).get("version")
            if latest:
                return latest, "verified"

            return None, "unavailable"

        if response.status_code == 404:
            return None, "not_found"

        return None, "unavailable"

    except (requests.RequestException, ValueError, KeyError):
        return None, "unavailable"


def check_vulnerabilities(package_name, current_version):
    """Query OSV and distinguish an empty result from a failed query."""
    if not current_version or current_version == "Not specified":
        return [], "not_checked"

    try:
        payload = {
            "version": clean_version(current_version) or current_version,
            "package": {
                "name": package_name,
                "ecosystem": "PyPI"
            }
        }

        response = requests.post(
            OSV_URL,
            json=payload,
            timeout=TIMEOUT
        )

        if response.status_code == 200:
            return response.json().get("vulns", []), "verified"

        return [], "unavailable"

    except (requests.RequestException, ValueError, KeyError):
        return [], "unavailable"




def deduplicate_vulnerabilities(vulnerabilities):
    """Merge OSV records that refer to the same advisory through aliases."""
    records = list(vulnerabilities or [])
    parents = list(range(len(records)))

    def find(index):
        while parents[index] != index:
            parents[index] = parents[parents[index]]
            index = parents[index]
        return index

    def union(left, right):
        root_left = find(left)
        root_right = find(right)
        if root_left != root_right:
            parents[root_right] = root_left

    identifier_owner = {}

    for index, item in enumerate(records):
        identifiers = {str(item.get("id", "")).strip()}
        identifiers.update(
            str(alias).strip()
            for alias in item.get("aliases", []) or []
        )
        identifiers.discard("")

        for identifier in identifiers:
            if identifier in identifier_owner:
                union(index, identifier_owner[identifier])
            else:
                identifier_owner[identifier] = index

    groups = {}
    for index, item in enumerate(records):
        groups.setdefault(find(index), []).append(item)

    merged_records = []

    for group in groups.values():
        # Prefer a GHSA record because it commonly contains richer metadata.
        group.sort(
            key=lambda item: (
                str(item.get("id", "")).startswith("GHSA-"),
                bool(item.get("affected")),
                bool(item.get("severity")),
                bool(item.get("database_specific"))
            ),
            reverse=True
        )

        merged = dict(group[0])
        aliases = set()
        affected = []
        severity_items = []

        for item in group:
            identifier = str(item.get("id", "")).strip()
            if identifier and identifier != merged.get("id"):
                aliases.add(identifier)

            aliases.update(
                str(alias).strip()
                for alias in item.get("aliases", []) or []
                if str(alias).strip()
            )

            for affected_item in item.get("affected", []) or []:
                if affected_item not in affected:
                    affected.append(affected_item)

            for severity_item in item.get("severity", []) or []:
                if severity_item not in severity_items:
                    severity_items.append(severity_item)

            if not merged.get("summary") and item.get("summary"):
                merged["summary"] = item["summary"]

            if not merged.get("details") and item.get("details"):
                merged["details"] = item["details"]

            if not merged.get("database_specific") and item.get("database_specific"):
                merged["database_specific"] = item["database_specific"]

        merged["aliases"] = sorted(aliases)
        if affected:
            merged["affected"] = affected
        if severity_items:
            merged["severity"] = severity_items

        merged_records.append(merged)

    return merged_records


def get_fixed_versions(vulnerability, package_name=None):
    """Extract valid PyPI fixed versions from OSV ecosystem ranges."""
    fixed_versions = set()

    for affected_item in vulnerability.get("affected", []) or []:
        package_info = affected_item.get("package") or {}

        if package_info.get("ecosystem") != "PyPI":
            continue

        affected_name = package_info.get("name", "")
        if package_name and affected_name.lower() != package_name.lower():
            continue

        for range_item in affected_item.get("ranges", []) or []:
            if range_item.get("type") != "ECOSYSTEM":
                continue

            for event in range_item.get("events", []) or []:
                fixed_value = event.get("fixed")
                if not fixed_value:
                    continue

                candidate = clean_version(str(fixed_value))
                if not candidate:
                    continue

                try:
                    version.parse(candidate)
                    # Reject commit hashes and other non-version strings.
                    if re.fullmatch(
                        r"v?\d+(?:\.\d+)*(?:(?:a|b|rc)\d*)?(?:\.post\d+)?(?:\.dev\d+)?",
                        candidate,
                        re.IGNORECASE
                    ):
                        fixed_versions.add(candidate)
                except version.InvalidVersion:
                    continue

    return sorted(fixed_versions, key=version.parse)


def get_severity(vulnerability):
    """Determine severity from OSV metadata or a CVSS vector."""

    database_severity = (
        vulnerability.get("database_specific") or {}
    ).get("severity", "")

    severity_mapping = {
        "CRITICAL": "CRITICAL",
        "HIGH": "HIGH",
        "MODERATE": "MEDIUM",
        "MEDIUM": "MEDIUM",
        "LOW": "LOW",
        "IMPORTANT": "HIGH"
    }

    if isinstance(database_severity, str):
        mapped = severity_mapping.get(database_severity.upper())
        if mapped:
            return mapped

    try:
        from cvss import CVSS3, CVSS4

        for item in vulnerability.get("severity") or []:
            vector = str(item.get("score", "")).strip()
            vector_type = str(item.get("type", "")).upper()

            try:
                if vector.startswith("CVSS:4.0") or vector_type == "CVSS_V4":
                    calculator = CVSS4(vector)
                elif vector.startswith(("CVSS:3.0", "CVSS:3.1")) or vector_type == "CVSS_V3":
                    calculator = CVSS3(vector)
                else:
                    continue

                ratings = calculator.severities()
                if ratings and ratings[0]:
                    return str(ratings[0]).upper()

            except (ValueError, TypeError, KeyError) as error:
                print("CVSS vector parsing warning:", error)

    except ImportError:
        print("CVSS library unavailable; using fallback severity detection.")

    return "UNKNOWN"

def calculate_dependency_risk(
    current_version,
    latest_version,
    vulnerabilities
):
    """Calculate a transparent score from vulnerabilities and update distance."""
    score = 0

    for vulnerability in vulnerabilities:
        score += SEVERITY_WEIGHTS[get_severity(vulnerability)]

    outdated, update_type = compare_versions(
        current_version,
        latest_version
    )

    update_weights = {
        "major": 20,
        "minor": 10,
        "patch": 5
    }

    if outdated:
        score += update_weights.get(update_type, 5)

    score = min(score, 100)

    if score >= 75:
        level = "Critical"
    elif score >= 50:
        level = "High"
    elif score >= 25:
        level = "Medium"
    else:
        level = "Low"

    return score, level, outdated, update_type


def make_recommendation(
    vulnerabilities,
    outdated,
    update_type,
    analysis_status
):
    """Generate an actionable recommendation."""
    if analysis_status == "unverified":
        return "Security status could not be verified. Retry the scan."

    if analysis_status == "partial":
        return "Partial analysis only. Retry unavailable checks before relying on this result."

    if vulnerabilities:
        return "Review the reported vulnerabilities and update to a verified fixed version."

    if outdated:
        return "Update to the latest stable version. Review release notes before upgrading."

    if outdated is False:
        return "No known vulnerabilities found in the completed checks; version is up to date."

    return "Version comparison is inconclusive. Review the package version manually."


def analyze_single_dependency(dependency):
    """Analyze one dependency using unique OSV advisories."""
    package_name = dependency["package_name"]
    current_version = dependency.get("current_version") or "Not specified"

    latest_version, pypi_status = get_latest_version(package_name)

    raw_vulnerabilities, osv_status = check_vulnerabilities(
        package_name,
        current_version
    )

    vulnerabilities = deduplicate_vulnerabilities(raw_vulnerabilities)

    outdated, update_type = compare_versions(
        current_version,
        latest_version
    )

    if pypi_status == "verified" and osv_status == "verified":
        analysis_status = "verified"
    elif pypi_status == "unavailable" or osv_status == "unavailable":
        analysis_status = "partial"
    else:
        analysis_status = "unverified"

    if analysis_status == "verified":
        risk_score, risk_level, outdated, update_type = (
            calculate_dependency_risk(
                current_version,
                latest_version,
                vulnerabilities
            )
        )
    else:
        risk_score = None
        risk_level = "Unknown"

    vulnerability_details = []
    all_fixed_versions = set()

    for item in vulnerabilities:
        fixed_versions = get_fixed_versions(item, package_name)
        all_fixed_versions.update(fixed_versions)

        vulnerability_details.append({
            "id": item.get("id", "Unknown"),
            "aliases": item.get("aliases", []),
            "summary": item.get("summary", ""),
            "severity": get_severity(item),
            "fixed_versions": fixed_versions
        })

    recommendation = make_recommendation(
        vulnerabilities,
        outdated,
        update_type,
        analysis_status
    )

    recommended_fixed_version = None

    if all_fixed_versions:
        recommended_fixed_version = max(
            all_fixed_versions,
            key=version.parse
        )

        try:
            current_clean = clean_version(current_version)
            if current_clean and version.parse(current_clean) < version.parse(
                recommended_fixed_version
            ):
                recommendation += (
                    f" OSV fixed-version metadata indicates upgrading to "
                    f"{recommended_fixed_version} or later to address the "
                    f"identified advisories. Review release notes and "
                    f"compatibility before upgrading."
                )
        except version.InvalidVersion:
            recommendation += (
                f" OSV lists {recommended_fixed_version} as a fixed version; "
                f"verify the appropriate upgrade manually."
            )

    return {
        "package_name": package_name,
        "current_version": current_version,
        "latest_version": latest_version or "Unavailable",
        "is_outdated": outdated,
        "update_type": update_type,
        "vulnerability_count": len(vulnerabilities),
        "vulnerabilities": vulnerability_details,
        "recommended_fixed_version": recommended_fixed_version,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "analysis_status": analysis_status,
        "pypi_status": pypi_status,
        "osv_status": osv_status,
        "recommendation": recommendation
    }


def failed_dependency(dependency):
    """Preserve a dependency if an unexpected analysis error occurs."""
    return {
        "package_name": dependency.get("package_name", "Unknown"),
        "current_version": dependency.get("current_version", "Not specified"),
        "latest_version": "Unavailable",
        "is_outdated": None,
        "update_type": "unknown",
        "vulnerability_count": 0,
        "vulnerabilities": [],
        "risk_score": None,
        "risk_level": "Unknown",
        "analysis_status": "unverified",
        "pypi_status": "unavailable",
        "osv_status": "unavailable",
        "recommendation": "Analysis failed. Retry the scan and check network connectivity."
    }


def analyze_dependencies(dependencies):
    """Analyze all dependencies and report verification coverage."""
    results = []

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        future_map = {
            executor.submit(analyze_single_dependency, item): item
            for item in dependencies
        }

        for future in as_completed(future_map):
            original = future_map[future]
            try:
                results.append(future.result())
            except Exception as error:
                print(
                    "Dependency analysis error for",
                    original.get("package_name", "Unknown"),
                    ":",
                    error
                )
                results.append(failed_dependency(original))

    results.sort(
        key=lambda item: (
            item["risk_score"] is not None,
            item["risk_score"] if item["risk_score"] is not None else -1
        ),
        reverse=True
    )

    total = len(results)
    verified = sum(
        1 for item in results
        if item["analysis_status"] == "verified"
    )
    unverified = total - verified

    known_scores = [
        item["risk_score"]
        for item in results
        if item["risk_score"] is not None
    ]

    overall_score = (
        round(sum(known_scores) / len(known_scores), 2)
        if known_scores else None
    )

    if overall_score is None:
        overall_level = "Unknown"
    elif overall_score >= 75:
        overall_level = "Critical"
    elif overall_score >= 50:
        overall_level = "High"
    elif overall_score >= 25:
        overall_level = "Medium"
    else:
        overall_level = "Low"

    return {
        "total_dependencies": total,
        "overall_risk_score": overall_score,
        "overall_risk_level": overall_level,
        "verified_dependencies": verified,
        "unverified_dependencies": unverified,
        "vulnerable_dependencies": sum(
            1 for item in results
            if item["vulnerability_count"] > 0
        ),
        "outdated_dependencies": sum(
            1 for item in results
            if item["is_outdated"] is True
        ),
        "dependencies": results
    }
