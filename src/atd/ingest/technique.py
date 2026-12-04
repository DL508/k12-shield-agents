"""Technique enrichment (ATD-H-003).

Adaptivity — the load-bearing signal — fires on "failure -> *different technique*
on the same target". Raw logs rarely carry a clean `technique`, so without
enrichment adaptivity silently undercounts (false negatives). This module maps
source-specific signals (WAF rule IDs, nuclei tags, IDS messages, access-log
payloads, auth events) to a **canonical technique class**.

Canonicalisation matters twice over:
  * COVERAGE  — populate technique where raw logs have none.
  * PRECISION — collapse to an attack *class*, so two SQLi payloads are one
    technique (not a fake pivot) while SQLi->XSS remains a real pivot.

Unclassifiable input returns technique=None (never a guess), so unknown activity
can't manufacture phantom pivots. The raw signal is always preserved for an
analyst / learning layer to improve the mappings.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional


class Technique:
    """Canonical technique classes (dot-namespaced by kill-chain area)."""
    PORTSCAN = "recon.portscan"
    VULNSCAN = "recon.vulnscan"
    DIR_ENUM = "recon.dir_enum"
    SERVICE_PROBE = "recon.service_probe"
    BRUTEFORCE = "auth.bruteforce"
    CRED_SPRAY = "auth.cred_spray"
    DEFAULT_CREDS = "auth.default_creds"
    SQLI = "web.sqli"
    XSS = "web.xss"
    LFI = "web.lfi"
    RFI = "web.rfi"
    PATH_TRAVERSAL = "web.path_traversal"
    SSRF = "web.ssrf"
    CMD_INJECTION = "web.cmd_injection"
    XXE = "web.xxe"
    DESERIALIZATION = "rce.deserialization"
    LOG4SHELL = "rce.jndi_injection"
    SSTI = "rce.template_injection"
    FILE_UPLOAD = "rce.file_upload"
    KNOWN_CVE = "exploit.known_cve"
    LATERAL = "lateral.remote_exec"
    PRIV_ESC = "action.priv_esc"
    EXFIL = "action.exfil"


# Indicative MITRE ATT&CK mapping. Exploit-of-public-facing-app collapses to
# T1190; these are best-effort and should be reviewed for your reporting needs.
# [needs verification] for exact sub-technique precision.
ATTACK: Dict[str, str] = {
    Technique.PORTSCAN: "T1046",
    Technique.VULNSCAN: "T1595.002",
    Technique.DIR_ENUM: "T1595.003",
    Technique.SERVICE_PROBE: "T1046",
    Technique.BRUTEFORCE: "T1110.001",
    Technique.CRED_SPRAY: "T1110.003",
    Technique.DEFAULT_CREDS: "T1078.001",
    Technique.SQLI: "T1190",
    Technique.XSS: "T1190",
    Technique.LFI: "T1190",
    Technique.RFI: "T1190",
    Technique.PATH_TRAVERSAL: "T1190",
    Technique.SSRF: "T1190",
    Technique.CMD_INJECTION: "T1190",
    Technique.XXE: "T1190",
    Technique.DESERIALIZATION: "T1190",
    Technique.LOG4SHELL: "T1190",
    Technique.SSTI: "T1190",
    Technique.FILE_UPLOAD: "T1190",
    Technique.KNOWN_CVE: "T1190",
    Technique.LATERAL: "T1021",
    Technique.PRIV_ESC: "T1068",
    Technique.EXFIL: "T1041",
}


# Ordered keyword rules shared by several extractors. Order is significant:
# more specific terms (log4j, deserialize) precede generic ones (rce).
_KEYWORDS: List[tuple] = [
    ("log4shell", Technique.LOG4SHELL), ("log4j", Technique.LOG4SHELL), ("jndi", Technique.LOG4SHELL),
    ("deserial", Technique.DESERIALIZATION), ("ysoserial", Technique.DESERIALIZATION),
    ("ssti", Technique.SSTI), ("template-injection", Technique.SSTI), ("template injection", Technique.SSTI),
    ("ssrf", Technique.SSRF),
    ("xxe", Technique.XXE),
    ("sqli", Technique.SQLI), ("sql-injection", Technique.SQLI), ("sql injection", Technique.SQLI),
    ("xss", Technique.XSS), ("cross-site-scripting", Technique.XSS), ("cross site scripting", Technique.XSS),
    ("path-traversal", Technique.PATH_TRAVERSAL), ("path traversal", Technique.PATH_TRAVERSAL),
    ("directory-traversal", Technique.PATH_TRAVERSAL),
    ("lfi", Technique.LFI), ("local-file", Technique.LFI), ("local file inclusion", Technique.LFI),
    ("rfi", Technique.RFI), ("remote-file", Technique.RFI), ("remote file inclusion", Technique.RFI),
    ("command-injection", Technique.CMD_INJECTION), ("command injection", Technique.CMD_INJECTION),
    ("os-command", Technique.CMD_INJECTION), ("cmd-injection", Technique.CMD_INJECTION),
    ("rce", Technique.CMD_INJECTION), ("remote-code", Technique.CMD_INJECTION),
    ("file-upload", Technique.FILE_UPLOAD), ("unrestricted-upload", Technique.FILE_UPLOAD),
    ("default-login", Technique.DEFAULT_CREDS), ("default-credential", Technique.DEFAULT_CREDS),
    ("default password", Technique.DEFAULT_CREDS),
    ("brute", Technique.BRUTEFORCE), ("password-spray", Technique.CRED_SPRAY),
    ("dir-enum", Technique.DIR_ENUM), ("directory-listing", Technique.DIR_ENUM), ("fuzz", Technique.DIR_ENUM),
    ("vuln", Technique.VULNSCAN), ("exposure", Technique.VULNSCAN), ("portscan", Technique.PORTSCAN),
    ("cve-", Technique.KNOWN_CVE),
]


def _from_keywords(text: str) -> Optional[str]:
    hay = (text or "").lower()
    for needle, cls in _KEYWORDS:
        if needle in hay:
            return cls
    return None


_DEFAULT_USERS = {"admin", "administrator", "root", "guest", "test", "oracle", "sa", "ubuntu"}


# ---- extractor registry -----------------------------------------------------

Extractor = Callable[[dict], Optional[str]]
_EXTRACTORS: Dict[str, Extractor] = {}


def register(source_type: str):
    def deco(fn: Extractor) -> Extractor:
        _EXTRACTORS[source_type] = fn
        return fn
    return deco


@register("modsecurity")
def _modsecurity(rec: dict) -> Optional[str]:
    """OWASP CRS rule-id ranges -> class; fall back to the message text."""
    rid = str(rec.get("rule_id") or rec.get("id") or "")
    prefix_map = {
        "913": Technique.VULNSCAN,        # scanner detection
        "930": Technique.LFI,
        "931": Technique.RFI,
        "932": Technique.CMD_INJECTION,   # RCE / OS command
        "933": Technique.CMD_INJECTION,   # PHP injection (code exec)
        "934": Technique.SSRF,
        "941": Technique.XSS,
        "942": Technique.SQLI,
        "944": Technique.KNOWN_CVE,       # Java attacks (deserialization/CVEs)
    }
    if rid[:3] in prefix_map:
        return prefix_map[rid[:3]]
    return _from_keywords(rec.get("message", "") or rec.get("msg", ""))


@register("nuclei")
def _nuclei(rec: dict) -> Optional[str]:
    tags = " ".join(rec.get("tags", []) or [])
    name = rec.get("template_id") or rec.get("templateID") or rec.get("name") or ""
    return _from_keywords(f"{tags} {name}")


@register("suricata")
@register("snort")
def _ids(rec: dict) -> Optional[str]:
    text = f"{rec.get('msg', '')} {rec.get('signature', '')} {rec.get('category', '')}"
    cls = _from_keywords(text)
    if cls:
        return cls
    if "scan" in text.lower():
        return Technique.VULNSCAN
    return None


@register("edr")
def _edr(rec: dict) -> Optional[str]:
    name = (rec.get("detection") or rec.get("detection_name") or rec.get("name") or "").lower()
    if "mimikatz" in name or "lsass" in name:
        return Technique.PRIV_ESC
    if "psexec" in name or "wmi" in name or "smbexec" in name:
        return Technique.LATERAL
    return _from_keywords(name)


@register("web_access")
def _web_access(rec: dict) -> Optional[str]:
    """nginx/apache access record: classify by payload in URL/body, or scanner UA."""
    url = rec.get("url") or rec.get("uri") or rec.get("request") or ""
    body = rec.get("body") or ""
    ua = (rec.get("user_agent") or rec.get("ua") or "").lower()
    hay = f"{url} {body}".lower()

    if "${jndi:" in hay or "jndi:ldap" in hay or "jndi:rmi" in hay:
        return Technique.LOG4SHELL
    if re.search(r"union\s+select|or\s+1=1|'\s+or\s+'|sleep\(|benchmark\(|waitfor\s+delay", hay):
        return Technique.SQLI
    if re.search(r"<script|onerror\s*=|onload\s*=|javascript:|%3cscript", hay):
        return Technique.XSS
    if re.search(r"\.\./|\.\.%2f|/etc/passwd|boot\.ini|%2e%2e", hay):
        return Technique.PATH_TRAVERSAL
    if re.search(r";\s*(cat|ls|id|whoami|curl|wget|bash|sh)\b|\$\(|\|\s*(cat|id|whoami)", hay):
        return Technique.CMD_INJECTION
    if re.search(r"https?://(169\.254\.169\.254|127\.0\.0\.1|localhost|metadata)", hay):
        return Technique.SSRF
    if re.search(r"nuclei|nmap|sqlmap|nikto|masscan|zgrab|acunetix|nessus|dirb|gobuster|ffuf", ua):
        return Technique.VULNSCAN
    return None


@register("auth")
def _auth(rec: dict) -> Optional[str]:
    user = (rec.get("user") or rec.get("username") or "").lower()
    distinct_users = int(rec.get("distinct_users", 1) or 1)
    failed_count = int(rec.get("failed_count", 0) or 0)
    if distinct_users > 1 and failed_count:
        return Technique.CRED_SPRAY
    if user in _DEFAULT_USERS and failed_count:
        return Technique.DEFAULT_CREDS
    if failed_count >= 1:
        return Technique.BRUTEFORCE
    return None


# ---- public enricher --------------------------------------------------------

@dataclass
class EnrichResult:
    technique: Optional[str]           # canonical class, or None if unclassifiable
    attack_id: Optional[str]           # indicative MITRE ATT&CK id
    raw_signal: str                    # what the classification was based on
    source_type: str

    def to_detail(self) -> dict:
        return {
            "technique_raw": self.raw_signal,
            "attack_id": self.attack_id,
            "enrichment_source": self.source_type,
        }


class TechniqueEnricher:
    def __init__(self, extra_extractors: Optional[Dict[str, Extractor]] = None):
        self.extractors: Dict[str, Extractor] = dict(_EXTRACTORS)
        if extra_extractors:
            self.extractors.update(extra_extractors)

    def supported_sources(self) -> List[str]:
        return sorted(self.extractors)

    def classify(self, source_type: str, raw: dict) -> EnrichResult:
        fn = self.extractors.get(source_type)
        technique = fn(raw) if fn else None
        raw_signal = self._raw_signal(source_type, raw)
        return EnrichResult(
            technique=technique,
            attack_id=ATTACK.get(technique) if technique else None,
            raw_signal=raw_signal,
            source_type=source_type,
        )

    @staticmethod
    def _raw_signal(source_type: str, raw: dict) -> str:
        for key in ("rule_id", "id", "template_id", "templateID", "msg", "signature",
                    "detection", "detection_name", "name", "url", "uri", "request"):
            if raw.get(key):
                return f"{key}={raw[key]}"
        return source_type
