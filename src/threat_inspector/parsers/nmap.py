"""
Parser for Nmap vulnerability scan exports.
Supports XML and TXT formats.
"""

import re
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

from .base import BaseParser, ParsedVulnerability, ParseResult

_CVE_ID = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)


def _as_cvss(raw: object) -> float | None:
    """Coerce a script table's CVSS cell to a float.

    Table cells arrive as text, and this went into `cvss_score` — declared
    `float | None` — as the raw string. Nothing complained until the report
    formatted it: `f"{vuln.cvss_score:.1f}"` raises

        ValueError: Unknown format code 'f' for object of type 'str'

    so any export whose script table carried a CVSS score made HTML report
    generation fail outright for that client.
    """
    if raw is None or isinstance(raw, bool):
        return None
    try:
        return float(raw)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


class NmapParser(BaseParser):
    """Parser for Nmap scan files."""

    SCANNER_TYPE = "nmap"
    SUPPORTED_EXTENSIONS = [".xml", ".txt", ".nmap"]

    def parse(self, file_path: Path) -> ParseResult:
        """Parse an Nmap export file."""
        if file_path.suffix.lower() == ".xml":
            return self._parse_xml(file_path)
        return self._parse_txt(file_path)

    def _parse_xml(self, file_path: Path) -> ParseResult:
        """Parse Nmap XML format."""
        vulnerabilities = []
        scan_date = None
        metadata = {"source_file": str(file_path), "format": "xml"}

        try:
            tree = ET.parse(file_path)
            root = tree.getroot()

            # Get scan metadata
            metadata["nmap_version"] = root.get("version", "unknown")
            metadata["args"] = root.get("args", "")

            start_time = root.get("start")
            if start_time:
                try:
                    scan_date = datetime.fromtimestamp(int(start_time))
                except (ValueError, TypeError):
                    pass

            # Parse each host
            for host in root.findall(".//host"):
                host_vulns = self._parse_host_xml(host)
                vulnerabilities.extend(host_vulns)

        except ET.ParseError as e:
            self.add_error(f"XML parse error: {e}")
        except Exception as e:
            self.add_error(f"Failed to parse Nmap XML: {e}")

        return ParseResult(
            scanner_type=self.SCANNER_TYPE,
            vulnerabilities=vulnerabilities,
            scan_date=scan_date,
            scan_metadata=metadata,
            errors=self.errors,
            warnings=self.warnings,
        )

    def _parse_host_xml(self, host: ET.Element) -> list[ParsedVulnerability]:
        """Parse a single host element from Nmap XML."""
        vulnerabilities = []

        # Get host address
        addr_elem = host.find("address[@addrtype='ipv4']")
        if addr_elem is None:
            addr_elem = host.find("address")
        host_ip = addr_elem.get("addr", "") if addr_elem is not None else ""

        # Get hostname
        hostname = ""
        hostname_elem = host.find(".//hostname")
        if hostname_elem is not None:
            hostname = hostname_elem.get("name", "")

        # Parse ports and scripts
        for port in host.findall(".//port"):
            port_id = port.get("portid", "")
            protocol = port.get("protocol", "tcp")

            # Get service info
            service = port.find("service")
            service_name = service.get("name", "") if service is not None else ""
            service_product = service.get("product", "") if service is not None else ""
            service_version = service.get("version", "") if service is not None else ""

            # Parse vulnerability scripts (vulners, vuln, etc.)
            for script in port.findall("script"):
                script_id = script.get("id", "")
                script_output = script.get("output", "")

                # Look for CVEs in script output
                cves = re.findall(r"CVE-\d{4}-\d+", script_output, re.IGNORECASE)

                # Parse vulnerability tables. `.//table` also returns the
                # metadata tables nested inside a vuln (ids, refs, description,
                # dates/disclosure) and the per-CPE wrapper vulners emits, so
                # only per-vuln tables are kept — see _is_vuln_table.
                for table in script.findall(".//table"):
                    vuln_data = self._parse_vuln_table(table)
                    if not self._is_vuln_table(vuln_data):
                        continue
                    if "state" in vuln_data and not self._state_is_vulnerable(vuln_data["state"]):
                        continue

                    raw_data = {
                        "service": service_name,
                        "product": service_product,
                        "version": service_version,
                        "protocol": protocol,
                        "script_output": script_output[:1000],
                    }
                    if "state" in vuln_data:
                        raw_data["state"] = vuln_data["state"]

                    if "id" in vuln_data and "title" not in vuln_data:
                        # vulners row: its own id is the only identifier it has.
                        # Never fall back to the script-wide first CVE — that is
                        # how every row used to show up as the same CVE.
                        row_id = vuln_data["id"]
                        cve_id = row_id.upper() if _CVE_ID.fullmatch(row_id) else ""
                        title = self._row_title(row_id, service_product, service_version)
                    else:
                        cve_id = vuln_data.get("cve") or self._ids_table_cve(table)
                        if not cve_id:
                            cve_id = cves[0] if cves else ""
                        title = vuln_data.get("title", f"{script_id} finding")

                    vuln = ParsedVulnerability(
                        title=title,
                        severity=self._determine_severity(vuln_data),
                        description=vuln_data.get("description", script_output[:500]),
                        asset_name=hostname or host_ip,
                        asset_ip=host_ip,
                        asset_port=int(port_id) if port_id.isdigit() else None,
                        cve_id=cve_id,
                        cvss_score=_as_cvss(vuln_data.get("cvss")),
                        scanner_id=script_id,
                        solution=vuln_data.get("solution", ""),
                        raw_data=raw_data,
                    )
                    vulnerabilities.append(vuln)

                # If no tables but script has vulnerability output
                if not script.findall(".//table") and self._is_vuln_script(script_id):
                    vuln = ParsedVulnerability(
                        title=f"{script_id}: {service_name} on port {port_id}",
                        severity=self._severity_from_script(script_id, script_output),
                        description=script_output[:1000],
                        asset_name=hostname or host_ip,
                        asset_ip=host_ip,
                        asset_port=int(port_id) if port_id.isdigit() else None,
                        cve_id=cves[0] if cves else "",
                        scanner_id=script_id,
                        raw_data={
                            "service": service_name,
                            "product": service_product,
                            "version": service_version,
                        },
                    )
                    vulnerabilities.append(vuln)

        return vulnerabilities

    def _parse_vuln_table(self, table: ET.Element) -> dict:
        """Parse a vulnerability table from Nmap script output."""
        data = {}
        for elem in table.findall("elem"):
            key = elem.get("key", "")
            value = elem.text or ""
            if key and value:
                data[key.lower()] = value
        return data

    @staticmethod
    def _is_vuln_table(vuln_data: dict) -> bool:
        """True only for a direct per-vulnerability table.

        The vulns library writes each vuln as a table with `title` and `state`
        elems; vulners writes one row table per vuln with an `id` elem. Anything
        else (dates/disclosure year-month-day, scores, the vulners per-CPE
        wrapper) is metadata and must not become a finding.
        """
        return "state" in vuln_data or "title" in vuln_data or "id" in vuln_data

    @staticmethod
    def _state_is_vulnerable(state: str) -> bool:
        """Whether a vulns-library `state` reports the host as vulnerable.

        States: VULNERABLE, VULNERABLE (DoS), VULNERABLE (Exploitable),
        LIKELY VULNERABLE, NOT VULNERABLE, UNKNOWN (unable to test).

        NOT VULNERABLE contains the word, so it is excluded explicitly. UNKNOWN
        means the check could not run, which is not evidence of a vulnerability.

        LIKELY VULNERABLE is kept on purpose: the scanner uses it when a check
        points at the flaw but stops short of confirming it (often a version
        match). Dropping it would hide a probable issue from the client; it is
        reported, and the state is carried in raw_data["state"] so it can be
        told apart from a confirmed one.
        """
        upper = state.upper()
        return "VULNERABLE" in upper and "NOT VULNERABLE" not in upper

    @staticmethod
    def _ids_table_cve(table: ET.Element) -> str:
        """First CVE in a vuln table's own `ids` table (`<elem>CVE:CVE-…</elem>`)."""
        for elem in table.findall("table[@key='ids']/elem"):
            match = _CVE_ID.search(elem.text or "")
            if match:
                return match.group(0).upper()
        return ""

    @staticmethod
    def _row_title(row_id: str, product: str, version: str) -> str:
        """Client-facing title for a vulners row; names the row's own id."""
        software = f"{product} {version}".strip()
        return (
            f"Known vulnerability {row_id} in {software}"
            if software
            else f"Known vulnerability {row_id}"
        )

    def _is_vuln_script(self, script_id: str) -> bool:
        """Check if script is a vulnerability detection script."""
        vuln_scripts = [
            "vulners",
            "vuln",
            "exploit",
            "ssl-heartbleed",
            "smb-vuln",
            "http-vuln",
            "smtp-vuln",
            "ftp-vuln",
            "ssh-vuln",
            "cve",
        ]
        return any(vs in script_id.lower() for vs in vuln_scripts)

    def _determine_severity(self, vuln_data: dict) -> str:
        """Determine severity from vulnerability data."""
        cvss = vuln_data.get("cvss")
        if cvss:
            try:
                score = float(cvss)
                if score >= 9.0:
                    return "critical"
                elif score >= 7.0:
                    return "high"
                elif score >= 4.0:
                    return "medium"
                elif score > 0:
                    return "low"
            except ValueError:
                pass

        # Check for severity in data
        severity = vuln_data.get("severity", vuln_data.get("risk", "")).lower()
        return self.normalize_severity(severity) if severity else "medium"

    def _severity_from_script(self, script_id: str, output: str) -> str:
        """Infer severity from script name and output."""
        critical_indicators = ["remote code execution", "rce", "critical", "heartbleed"]
        high_indicators = ["overflow", "injection", "authentication bypass"]

        combined = f"{script_id} {output}".lower()

        if any(ind in combined for ind in critical_indicators):
            return "critical"
        if any(ind in combined for ind in high_indicators):
            return "high"
        return "medium"

    def _parse_txt(self, file_path: Path) -> ParseResult:
        """Parse Nmap text/greppable format."""
        vulnerabilities = []
        metadata = {"source_file": str(file_path), "format": "txt"}

        try:
            with open(file_path, encoding="utf-8") as f:
                content = f.read()

            # Parse vulnerability findings from text
            current_host = None
            current_output: list[str] = []

            lines = content.split("\n")
            for line in lines:
                # Detect host
                host_match = re.search(r"Nmap scan report for (\S+)", line)
                if host_match:
                    if current_host and current_output:
                        vulns = self._parse_text_block(current_host, "\n".join(current_output))
                        vulnerabilities.extend(vulns)
                    current_host = host_match.group(1)
                    current_output = []

                # Detect nmap command with target
                cmd_match = re.search(r"nmap.*?(\d+\.\d+\.\d+\.\d+|\S+\.\S+)$", line)
                if cmd_match and not current_host:
                    current_host = cmd_match.group(1)

                current_output.append(line)

            # Don't forget the last host
            if current_host and current_output:
                vulns = self._parse_text_block(current_host, "\n".join(current_output))
                vulnerabilities.extend(vulns)

        except Exception as e:
            self.add_error(f"Failed to parse Nmap text: {e}")

        return ParseResult(
            scanner_type=self.SCANNER_TYPE,
            vulnerabilities=vulnerabilities,
            scan_metadata=metadata,
            errors=self.errors,
            warnings=self.warnings,
        )

    def _parse_text_block(self, host: str, block: str) -> list[ParsedVulnerability]:
        """Parse vulnerability findings from a text block."""
        vulnerabilities = []

        # Look for CVEs
        cves = re.findall(r"(CVE-\d{4}-\d+)", block, re.IGNORECASE)

        # Look for VULNERABLE markers
        vuln_matches = re.finditer(
            r"(VULNERABLE|State: VULNERABLE).*?(?=\n\n|\Z)", block, re.DOTALL | re.IGNORECASE
        )

        for match in vuln_matches:
            vuln_text = match.group(0)

            # Try to extract title
            title_match = re.search(r"(\S+.*?)(?:VULNERABLE|:)", vuln_text)
            title = title_match.group(1).strip() if title_match else "Nmap Vulnerability Finding"

            vuln = ParsedVulnerability(
                title=title,
                severity="high",  # VULNERABLE findings are typically high
                description=vuln_text[:500],
                asset_name=host,
                asset_ip=host if re.match(r"\d+\.\d+\.\d+\.\d+", host) else "",
                cve_id=cves[0] if cves else "",
                scanner_id="nmap-vuln-script",
                raw_data={"full_output": block[:2000]},
            )
            vulnerabilities.append(vuln)

        return vulnerabilities
