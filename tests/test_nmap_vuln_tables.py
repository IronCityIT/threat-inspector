"""Which script tables in a port-scan XML export are vulnerabilities.

The parser used to turn every `<table>` under a `<script>` that had a keyed
`<elem>` into a client-facing finding. Real exports from the vuln library
scripts (smb-vuln-*, http-vuln-*, ...) and from vulners showed three ways that
goes wrong:

1. nested metadata tables (`dates/disclosure` -> year/month/day) became bogus
   medium-severity findings;
2. checks that reported `State: NOT VULNERABLE` were reported as findings;
3. every vulners row got the script-wide first CVE and a generic title, so ten
   distinct CVEs showed up as ten copies of the first one.

The fixtures below follow the structured XML the scanner actually writes.
"""

from __future__ import annotations

from threat_inspector.parsers.nmap import NmapParser

# smb-vuln-ms17-010 style: one VULNERABLE per-vuln table whose ids, description,
# dates and refs are nested metadata tables.
SMB_VULNERABLE = """
<script id="smb-vuln-ms17-010" output="&#xa;  VULNERABLE:&#xa;  Remote Code Execution vulnerability in Microsoft SMBv1 servers (ms17-010)&#xa;    State: VULNERABLE&#xa;    IDs:  CVE:CVE-2017-0143&#xa;">
  <table key="CVE-2017-0143">
    <elem key="title">Remote Code Execution vulnerability in Microsoft SMBv1 servers (ms17-010)</elem>
    <elem key="state">VULNERABLE</elem>
    <table key="ids">
      <elem>CVE:CVE-2017-0143</elem>
    </table>
    <table key="description">
      <elem>A critical remote code execution vulnerability exists in Microsoft SMBv1&#xa; servers (ms17-010).&#xa;</elem>
    </table>
    <table key="dates">
      <table key="disclosure">
        <elem key="year">2017</elem>
        <elem key="month">03</elem>
        <elem key="day">14</elem>
      </table>
    </table>
    <elem key="disclosure">2017-03-14</elem>
    <table key="refs">
      <elem>https://technet.microsoft.com/en-us/library/security/ms17-010.aspx</elem>
      <elem>https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2017-0143</elem>
    </table>
  </table>
</script>
"""

# Same library, but the check ran and the host is not vulnerable (vulns.showall).
SMB_NOT_VULNERABLE = """
<script id="smb-vuln-ms10-054" output="&#xa;  NOT VULNERABLE:&#xa;  SMB remote memory corruption vulnerability&#xa;    State: NOT VULNERABLE&#xa;    IDs:  CVE:CVE-2010-2550&#xa;">
  <table key="CVE-2010-2550">
    <elem key="title">SMB remote memory corruption vulnerability</elem>
    <elem key="state">NOT VULNERABLE</elem>
    <table key="ids">
      <elem>CVE:CVE-2010-2550</elem>
    </table>
    <table key="dates">
      <table key="disclosure">
        <elem key="year">2010</elem>
        <elem key="month">08</elem>
        <elem key="day">11</elem>
      </table>
    </table>
    <table key="refs">
      <elem>https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2010-2550</elem>
    </table>
  </table>
</script>
"""

# vulners: one table per CPE, one untitled row table per known vulnerability.
VULNERS = """
<script id="vulners" output="&#xa;  cpe:/a:nginx:nginx:1.18.0: &#xa;    CVE-2021-23017  7.7  https://vulners.com/cve/CVE-2021-23017&#xa;    CVE-2023-44487  5.3  https://vulners.com/cve/CVE-2023-44487&#xa;    CVE-2021-3618  3.1  https://vulners.com/cve/CVE-2021-3618&#xa;">
  <table key="cpe:/a:nginx:nginx:1.18.0">
    <table>
      <elem key="id">CVE-2021-23017</elem>
      <elem key="cvss">7.7</elem>
      <elem key="type">cve</elem>
      <elem key="is_exploit">false</elem>
    </table>
    <table>
      <elem key="id">CVE-2023-44487</elem>
      <elem key="cvss">5.3</elem>
      <elem key="type">cve</elem>
      <elem key="is_exploit">false</elem>
    </table>
    <table>
      <elem key="id">CVE-2021-3618</elem>
      <elem key="cvss">3.1</elem>
      <elem key="type">cve</elem>
      <elem key="is_exploit">false</elem>
    </table>
  </table>
</script>
"""


def export(port_scripts: dict[str, str]) -> str:
    ports = "".join(
        f'<port protocol="tcp" portid="{port}">'
        f'<state state="open"/><service name="svc{port}" product="nginx" version="1.18.0"/>'
        f"{scripts}</port>"
        for port, scripts in port_scripts.items()
    )
    return (
        '<?xml version="1.0"?>'
        '<nmaprun version="7.94" args="nmap -sV --script vuln,vulners 10.255.255.9" start="1600000000">'
        '<host><address addr="10.255.255.9" addrtype="ipv4"/>'
        f"<ports>{ports}</ports></host></nmaprun>"
    )


def parse(tmp_path, body: str):
    path = tmp_path / "scan.xml"
    path.write_text(body, encoding="utf-8")
    result = NmapParser().parse(path)
    assert result.errors == []
    return result.vulnerabilities


def test_vulnerable_check_is_one_finding_and_its_metadata_tables_are_not(tmp_path):
    vulns = parse(tmp_path, export({"445": SMB_VULNERABLE}))

    assert len(vulns) == 1
    v = vulns[0]
    assert v.title == "Remote Code Execution vulnerability in Microsoft SMBv1 servers (ms17-010)"
    assert v.cve_id == "CVE-2017-0143"
    assert v.asset_port == 445
    # Nothing from dates/disclosure (year/month/day) leaked in as a finding.
    assert not any(t.endswith(" finding") for t in (x.title for x in vulns))


def test_not_vulnerable_check_is_not_a_finding(tmp_path):
    assert parse(tmp_path, export({"445": SMB_NOT_VULNERABLE})) == []


def test_unknown_state_is_not_a_finding(tmp_path):
    body = SMB_NOT_VULNERABLE.replace(
        '<elem key="state">NOT VULNERABLE</elem>',
        '<elem key="state">UNKNOWN (unable to test)</elem>',
    )
    assert parse(tmp_path, export({"445": body})) == []


def test_likely_vulnerable_is_kept_and_marked(tmp_path):
    body = SMB_VULNERABLE.replace(
        '<elem key="state">VULNERABLE</elem>', '<elem key="state">LIKELY VULNERABLE</elem>'
    )
    vulns = parse(tmp_path, export({"445": body}))
    assert len(vulns) == 1
    assert vulns[0].raw_data["state"] == "LIKELY VULNERABLE"


def test_each_vulners_row_is_its_own_finding_with_its_own_cve_and_severity(tmp_path):
    vulns = parse(tmp_path, export({"443": VULNERS}))

    assert [(v.cve_id, v.cvss_score, v.severity) for v in vulns] == [
        ("CVE-2021-23017", 7.7, "high"),
        ("CVE-2023-44487", 5.3, "medium"),
        ("CVE-2021-3618", 3.1, "low"),
    ]
    for v in vulns:
        assert v.cve_id in v.title
        assert v.title != "vulners finding"


def test_a_vulners_row_without_a_cve_id_does_not_borrow_another_rows_cve(tmp_path):
    body = VULNERS.replace(
        '<elem key="id">CVE-2023-44487</elem>', '<elem key="id">EDB-ID:50973</elem>'
    )
    vulns = parse(tmp_path, export({"443": body}))

    assert len(vulns) == 3
    exploit = vulns[1]
    assert exploit.cve_id == ""
    assert "EDB-ID:50973" in exploit.title


def test_mixed_export_yields_only_the_vulnerable_rows(tmp_path):
    vulns = parse(
        tmp_path,
        export({"445": SMB_VULNERABLE + SMB_NOT_VULNERABLE, "443": VULNERS}),
    )

    assert sorted(v.cve_id for v in vulns) == [
        "CVE-2017-0143",
        "CVE-2021-23017",
        "CVE-2021-3618",
        "CVE-2023-44487",
    ]
