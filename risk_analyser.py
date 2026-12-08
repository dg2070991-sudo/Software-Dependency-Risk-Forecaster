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
    "NONE": 0,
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

def score_level(score):
    """Map a 0-100 heuristic score to the project's risk bands."""
    if score is None:
        return "Unknown"
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def calculate_update_risk(current_version, latest_version):
    """Estimate update change risk from the version distance only.

    This transparent baseline is not a compatibility test or learned probability.
    Security advisories are scored separately by calculate_security_risk.
    """
    outdated, update_type = compare_versions(current_version, latest_version)
    if outdated is None:
        return None, "Unknown", outdated, update_type

    update_weights = {"major": 65, "minor": 35, "patch": 10}
    score = update_weights.get(update_type, 0) if outdated else 0
    return score, score_level(score), outdated, update_type


def calculate_security_risk(vulnerabilities):
    """Score known exposure in the current version from OSV severity."""
    score = min(
        sum(
            SEVERITY_WEIGHTS.get(
                str(get_severity(item)).upper(),
                SEVERITY_WEIGHTS["UNKNOWN"]
            )
            for item in vulnerabilities
        ),
        100
    )
    return score, score_level(score)


def make_recommendation(
    vulnerabilities,
    update_score,
    security_score,
    outdated,
    update_type,
    latest_version,
    pypi_status,
    osv_status
):
    """Explain update change risk and current security exposure separately."""
    guidance = []

    if security_score is None:
        if osv_status == "not_checked":
            guidance.append(
                "Security exposure was not assessed because an exact current version is unavailable."
            )
        else:
            guidance.append("Security exposure could not be verified; retry the OSV check.")
    elif vulnerabilities:
        guidance.append(
            f"Current version has {len(vulnerabilities)} known vulnerability issue(s); prioritize a verified fix."
        )
    else:
        guidance.append("OSV found no known vulnerabilities for the current version.")

    if update_score is None:
        guidance.append("Update change risk could not be estimated from the available version data.")
    elif outdated:
        guidance.append(
            f"Updating to {latest_version} is a {update_type} version change; review release notes and run project tests."
        )
    else:
        guidance.append("The current version is up to date according to PyPI.")

    if pypi_status != "verified":
        guidance.append("The latest-version check was unavailable; retry the PyPI check.")

    return " ".join(guidance)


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
    elif pypi_status == "verified" or osv_status == "verified":
        analysis_status = "partial"
    else:
        analysis_status = "unverified"

    if pypi_status == "verified":
        update_risk_score, update_risk_level, outdated, update_type = (
            calculate_update_risk(current_version, latest_version)
        )
    else:
        update_risk_score, update_risk_level = None, "Unknown"

    if osv_status == "verified":
        security_risk_score, security_risk_level = calculate_security_risk(
            vulnerabilities
        )
    else:
        security_risk_score, security_risk_level = None, "Unknown"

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
        update_risk_score,
        security_risk_score,
        outdated,
        update_type,
        latest_version,
        pypi_status,
        osv_status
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
        "score_model": "split-v1",
        "current_version": current_version,
        "latest_version": latest_version or "Unavailable",
        "is_outdated": outdated,
        "update_type": update_type,
        "vulnerability_count": len(vulnerabilities),
        "vulnerabilities": vulnerability_details,
        "recommended_fixed_version": recommended_fixed_version,
        "update_risk_score": update_risk_score,
        "update_risk_level": update_risk_level,
        "security_risk_score": security_risk_score,
        "security_risk_level": security_risk_level,
        # Keep the existing API and database names as update-risk aliases.
        "risk_score": update_risk_score,
        "risk_level": update_risk_level,
        "analysis_status": analysis_status,
        "pypi_status": pypi_status,
        "osv_status": osv_status,
        "recommendation": recommendation
    }


def failed_dependency(dependency):
    """Preserve a dependency if an unexpected analysis error occurs."""
    return {
        "package_name": dependency.get("package_name", "Unknown"),
        "score_model": "split-v1",
        "current_version": dependency.get("current_version", "Not specified"),
        "latest_version": "Unavailable",
        "is_outdated": None,
        "update_type": "unknown",
        "vulnerability_count": 0,
        "vulnerabilities": [],
        "update_risk_score": None,
        "update_risk_level": "Unknown",
        "security_risk_score": None,
        "security_risk_level": "Unknown",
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
    partially_verified = sum(
        1 for item in results
        if item["analysis_status"] == "partial"
    )
    unverified = sum(
        1 for item in results
        if item["analysis_status"] == "unverified"
    )

    def mean_score(key):
        known = [item[key] for item in results if item.get(key) is not None]
        return round(sum(known) / len(known), 2) if known else None

    overall_update_score = mean_score("update_risk_score")
    overall_security_score = mean_score("security_risk_score")
    overall_update_level = score_level(overall_update_score)
    overall_security_level = score_level(overall_security_score)

    return {
        "total_dependencies": total,
        "score_model": "split-v1",
        "verified_dependencies": verified,
        "partially_verified_dependencies": partially_verified,
        "unverified_dependencies": unverified,
        "overall_update_risk_score": overall_update_score,
        "overall_update_risk_level": overall_update_level,
        "overall_security_risk_score": overall_security_score,
        "overall_security_risk_level": overall_security_level,
        # Preserve previous clients while making the meaning explicit.
        "overall_risk_score": overall_update_score,
        "overall_risk_level": overall_update_level,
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
