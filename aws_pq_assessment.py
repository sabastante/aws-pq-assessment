#!/usr/bin/env python3
"""AWS post-quantum cryptography (PQC) readiness assessment.

Discovers every account reachable through your AWS IAM Identity Center (SSO) session,
signs in to each one with a read-only role, and inventories the places where AWS
terminates TLS/SSH for you or holds asymmetric keys:

  in transit  CloudFront (distributions and multi-tenant tenants), ALB/NLB, Classic ELB,
              API Gateway (REST, HTTP, WebSocket and custom domains), Transfer Family,
              OpenSearch, IoT Core, every A/AAAA/CNAME hostname in Route 53 hosted zones,
              RDS/Aurora/DocumentDB/Neptune, ElastiCache, MemoryDB, MSK, Amazon MQ,
              Site-to-Site VPN (ML-KEM IKEv2 rounds) and Client VPN
  keys/certs  KMS asymmetric keys, ACM certificates, AWS Private CA, CloudHSM clusters, EC2 key pairs
  github      with --github-org: runtimes, base images, TLS settings, IaC policies and crypto in code
              (see repo_scanner.py)

Public TLS endpoints also get a live handshake with OpenSSL >= 3.5 offering the hybrid
X25519MLKEM768 group, so the PQ column reflects what the endpoint actually negotiates,
not only what its policy says. Nothing is modified in any account.

The HTML report (--html) is a single offline file built from report_template.html, which must
stay next to this script.

Requirements: Python 3.9+, boto3, rich. OpenSSL >= 3.5 for live probing
(brew install openssl@3).

Examples:
  aws sso login --sso-session my-sso
  python3 aws_pq_assessment.py
  python3 aws_pq_assessment.py --accounts 'prod-*,shared-services' --csv report.csv
  python3 aws_pq_assessment.py --html reports/pq.html --json reports/pq.json
  python3 aws_pq_assessment.py --from-json reports/pq.json --html reports/pq.html   # rebuild, no scan
  python3 aws_pq_assessment.py --github-org my-org,my-other-org --html reports/pq.html  # AWS + GitHub
  python3 aws_pq_assessment.py --skip-aws --github-org my-org --repos 'infra-*' --json gh.json
  python3 aws_pq_assessment.py --from-json aws.json,gh.json --html combined.html    # merge two runs
  python3 aws_pq_assessment.py --sensitive-accounts 'prod|pci' --min-risk MEDIUM
  python3 aws_pq_assessment.py --profiles all          # configured profiles instead of SSO discovery
"""
from __future__ import annotations

import argparse
import configparser
import csv
import datetime as dt
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Callable, Optional

try:
    import boto3
    from botocore.config import Config
    from botocore.exceptions import BotoCoreError, ClientError, EndpointConnectionError
except ImportError:
    sys.exit("boto3 is required:  pip install boto3 rich")
try:
    from rich import box
    from rich.console import Console
    from rich.progress import BarColumn, MofNCompleteColumn, Progress, TextColumn, TimeElapsedColumn
    from rich.table import Table
except ImportError:
    sys.exit("rich is required:  pip install boto3 rich")

console = Console()

BOTO_CFG = Config(
    retries={"max_attempts": 10, "mode": "adaptive"},
    connect_timeout=10,
    read_timeout=40,
    max_pool_connections=10,
)

RISKS = ["CRITICAL", "HIGH", "MEDIUM", "UNKNOWN", "LOW", "OK", "N/A"]
RISK_STYLE = {
    "CRITICAL": "bold white on red",
    "HIGH": "bold red",
    "MEDIUM": "yellow",
    "UNKNOWN": "magenta",
    "LOW": "cyan",
    "OK": "green",
    "N/A": "dim",
}
BUMP = {"HIGH": "CRITICAL", "MEDIUM": "HIGH", "LOW": "MEDIUM"}
TLS_RANK = {"SSLv3": 0, "TLSv1.0": 1, "TLSv1.1": 2, "TLSv1.2": 3, "TLSv1.3": 4}
LEGACY_TLS = {"SSLv3", "TLSv1.0", "TLSv1.1", "plaintext"}

CF_POLICY_MIN_TLS = {
    "SSLv3": "SSLv3",
    "TLSv1": "TLSv1.0",
    "TLSv1_2016": "TLSv1.0",
    "TLSv1.1_2016": "TLSv1.1",
    "TLSv1.2_2018": "TLSv1.2",
    "TLSv1.2_2019": "TLSv1.2",
    "TLSv1.2_2021": "TLSv1.2",
    "TLSv1.2_2025": "TLSv1.2",
    "TLSv1.3_2025": "TLSv1.3",
}
ACM_KEY_TYPES = ["RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096", "EC_prime256v1", "EC_secp384r1", "EC_secp521r1"]

# Errors meaning "this service/region is not usable here", not a coverage gap.
QUIET_ERRORS = {
    "OptInRequired",
    "SubscriptionRequiredException",
    "UnrecognizedClientException",
    "InvalidClientTokenId",
    "AuthFailure",
    "UnsupportedOperation",
}


# --------------------------------------------------------------------------- helpers

def norm_tls(p: str) -> str:
    return "TLSv1.0" if p in ("TLSv1", "TLSv1.0") else p


def min_tls_of(protocols) -> str:
    protos = [norm_tls(p) for p in protocols if p]
    return min(protos, key=lambda x: TLS_RANK.get(x, 9)) if protos else ""


def tls_from_policy_name(name: str) -> str:
    """Best-effort minimum TLS version from a policy name (API Gateway, OpenSearch...)."""
    if not name:
        return ""
    m = re.search(r"TLS13[-_]1[-_](\d)", name, re.I)  # e.g. ..._TLS13_1_2_... = supports 1.3, min 1.2
    if m:
        return f"TLSv1.{m.group(1)}"
    m = re.search(r"TLS[-_v]?1[-_.](\d)", name, re.I)
    if m:
        return f"TLSv1.{m.group(1)}"
    return ""


def name_says_pq(name: str) -> bool:
    return bool(name and re.search(r"(^|[-_])PQ([-_]|$)", name, re.I))


def paginate(client, op, key, **kw):
    if client.can_paginate(op):
        for page in client.get_paginator(op).paginate(**kw):
            yield from page.get(key) or []
    else:
        yield from getattr(client, op)(**kw).get(key) or []


def marker_loop(fn, key, **kw):
    marker = None
    while True:
        resp = fn(**kw, **({"Marker": marker} if marker else {}))
        yield from resp.get(key) or []
        marker = resp.get("NextMarker")
        if not marker:
            break


def short_err(e: Exception) -> str:
    if isinstance(e, ClientError):
        err = e.response.get("Error", {})
        return f"{err.get('Code')}: {err.get('Message', '')}"[:160]
    return f"{type(e).__name__}: {e}"[:160]


# --------------------------------------------------------------------------- data

@dataclass
class ProbeResult:
    status: str  # yes | no | unreachable
    protocol: str = ""
    group: str = ""
    detail: str = ""
    cert_issue: str = ""


@dataclass
class Finding:
    account_id: str
    account_name: str
    region: str
    service: str
    resource: str
    endpoint: str = ""
    exposure: str = ""  # public | internal | code | n/a
    kind: str = "transport"  # transport | key | cert | ca
    policy: str = ""
    min_tls: str = ""
    config_pq: str = "unknown"  # what the configuration says: yes | no | unknown
    pq: str = "unknown"
    evidence: str = ""
    negotiated: str = ""
    risk: str = ""
    notes: list = field(default_factory=list)
    probe: Optional[tuple] = None  # (connect_host, port, sni)
    probe_result: Optional[ProbeResult] = None
    source: str = "aws"  # aws | github
    url: str = ""  # link to the finding (GitHub file and line)
    pq_required: bool = False  # VPN: the ML-KEM key exchange round is mandatory (no classical fallback)


@dataclass
class Account:
    id: str
    name: str
    connect: Callable[[], tuple]  # -> (boto3.Session, role_name)
    session: object = None  # filled by the up-front authentication pass
    role: str = ""
    auth_error: str = ""


@dataclass
class AccountResult:
    account: Account
    findings: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    fatal: str = ""
    role: str = ""
    source: str = "aws"
    repos: list = field(default_factory=list)  # GitHub: [{"name", "error"}] for every repository scanned


def _no_keepalive(request, **_):
    request.headers["Connection"] = "close"


class Clients:
    """boto3 clients for one scan job of one account.

    Every job (one service in one region) gets its own Clients and closes it when done. Requests also ask the
    server to close the connection: error responses (AccessDenied, services not enabled in a region) otherwise
    leave keep-alive sockets behind, and an account touches ~150 service/region pairs, so parallel accounts
    exhaust the open-files limit (macOS defaults to 256). Each job makes few calls, so keep-alive saves little.
    """

    def __init__(self, session, lock):
        self.session = session
        self.lock = lock  # shared per account: boto3 Sessions are not thread-safe
        self.cache = {}

    def __call__(self, service, region):
        key = (service, region)
        if key not in self.cache:
            with self.lock:
                client = self.session.client(service, region_name=region, config=BOTO_CFG)
            client.meta.events.register("before-send", _no_keepalive)
            self.cache[key] = client
        return self.cache[key]

    def close(self):
        for client in self.cache.values():
            try:
                client.close()
            except Exception:  # noqa: BLE001 - best effort cleanup
                pass
        self.cache.clear()


def run_job(fn, session, lock, acct, region):
    clients = Clients(session, lock)
    try:
        return fn(clients, acct, region)
    finally:
        clients.close()


def raise_open_files_limit(target=8192):
    """Lift the soft open-files limit (macOS: 256) as a safety margin for many parallel accounts and probes."""
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        want = target if hard == resource.RLIM_INFINITY else min(target, hard)
        if soft < want:
            resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
    except (ImportError, ValueError, OSError):
        pass


# --------------------------------------------------------------------------- live TLS probe

class Prober:
    OFFER = "X25519MLKEM768:X25519:secp256r1:secp384r1"
    REPORTED_VERIFY_CODES = {"9", "10", "18", "62"}  # not yet valid, expired, self-signed, hostname mismatch

    def __init__(self, openssl: str, timeout: int = 8):
        self.openssl = openssl
        self.timeout = timeout
        self._cache = {}
        self._lock = threading.Lock()

    def probe(self, host, port, sni, starttls=None) -> ProbeResult:
        key = (host, int(port), sni, starttls)
        with self._lock:
            if key in self._cache:
                return self._cache[key]
        res = self._run(host, int(port), sni, starttls)
        with self._lock:
            self._cache[key] = res
        return res

    def _run(self, host, port, sni, starttls=None) -> ProbeResult:
        cmd = [self.openssl, "s_client", "-connect", f"{host}:{port}", "-servername", sni,
               "-verify_hostname", sni, "-groups", self.OFFER]
        if starttls:  # postgres / mysql: TLS is negotiated inside the database protocol
            cmd += ["-starttls", starttls]
        try:
            cp = subprocess.run(cmd, input=b"", capture_output=True, timeout=self.timeout)
        except subprocess.TimeoutExpired:
            return ProbeResult("unreachable", detail="timeout")
        out = (cp.stdout + cp.stderr).decode(errors="replace")
        m = re.search(r"New, (TLSv[\d.]+|SSLv3), Cipher is (\S+)", out)
        proto = m.group(1) if m and m.group(2) != "(NONE)" else ""
        if not proto:
            if re.search(r"nodename nor servname|Name or service not known|No address associated|getaddrinfo", out):
                return ProbeResult("unreachable", detail="DNS does not resolve")
            if re.search(r"Connection refused|timed out|connect:errno|Network is unreachable", out):
                return ProbeResult("unreachable", detail="connection failed")
            a = re.search(r"alert ([a-z ]+?)(?::|\n|$)", out)
            return ProbeResult("unreachable", detail=f"handshake failed ({a.group(1).strip()})" if a else "handshake failed")
        g = re.search(r"Negotiated TLS1\.3 group: (\S+)", out)
        group = g.group(1) if g else ""
        if not group:
            t = re.search(r"(?:Peer|Server) Temp Key: ([^,\n]+)", out)
            group = t.group(1).strip() if t else ""
        v = re.search(r"Verify return code: (\d+) \(([^)]*)\)", out)
        cert_issue = v.group(2) if v and v.group(1) in self.REPORTED_VERIFY_CODES else ""
        pq = "yes" if re.search(r"MLKEM|KYBER", group, re.I) else "no"
        return ProbeResult(pq, proto, group, cert_issue=cert_issue)


def find_openssl(explicit: Optional[str]):
    candidates = [explicit] if explicit else [
        shutil.which("openssl"),
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/opt/homebrew/opt/openssl/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
        "/usr/bin/openssl",
    ]
    for c in filter(None, candidates):
        try:
            out = subprocess.run([c, "version"], capture_output=True, text=True, timeout=5).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        m = re.match(r"OpenSSL (\d+)\.(\d+)\.?(\d*)", out)
        if m and (int(m.group(1)), int(m.group(2))) >= (3, 5):
            return c, m.group(0)
    return None, None


# --------------------------------------------------------------------------- collectors

def collect_cloudfront(c, acct: Account, region):
    cf = c("cloudfront", "us-east-1")
    out, multi_tenant = [], {}
    base = dict(account_id=acct.id, account_name=acct.name, region="global", exposure="public", config_pq="yes")
    for page in cf.get_paginator("list_distributions").paginate():
        for d in (page.get("DistributionList") or {}).get("Items") or []:
            if not d.get("Enabled"):
                continue
            vc = d.get("ViewerCertificate") or {}
            policy = vc.get("MinimumProtocolVersion") or ("TLSv1" if vc.get("CloudFrontDefaultCertificate") else "")
            min_tls = CF_POLICY_MIN_TLS.get(policy, tls_from_policy_name(policy))
            if d.get("DomainName") in ("-", "", None):
                multi_tenant[d["Id"]] = (policy, min_tls)
                continue
            for name in [d["DomainName"]] + ((d.get("Aliases") or {}).get("Items") or []):
                out.append(Finding(**base, service="CloudFront", resource=d["Id"], endpoint=name,
                                   policy=policy, min_tls=min_tls, probe=(d["DomainName"], 443, name)))
    if multi_tenant and hasattr(cf, "list_distribution_tenants"):
        groups = list(marker_loop(cf.list_connection_groups, "ConnectionGroups"))
        routing = {g["Id"]: g.get("RoutingEndpoint") for g in groups}
        default_cg = next((g.get("RoutingEndpoint") for g in groups if g.get("IsDefault")), None)
        for t in marker_loop(cf.list_distribution_tenants, "DistributionTenantList"):
            if not t.get("Enabled", True) or t.get("DistributionId") not in multi_tenant:
                continue
            policy, min_tls = multi_tenant[t["DistributionId"]]
            endpoint = routing.get(t.get("ConnectionGroupId")) or default_cg
            for dom in t.get("Domains") or []:
                f = Finding(**base, service="CloudFront tenant",
                            resource=f"{t['DistributionId']}/{t.get('Name') or t['Id']}",
                            endpoint=dom["Domain"], policy=policy, min_tls=min_tls)
                if dom.get("Status", "active") != "active":
                    f.notes.append(f"domain {dom.get('Status')}")
                else:
                    f.probe = (endpoint or dom["Domain"], 443, dom["Domain"])
                out.append(f)
    return out


def collect_elbv2(c, acct, region):
    elb = c("elbv2", region)
    out, policies = [], {}
    for lb in paginate(elb, "describe_load_balancers", "LoadBalancers"):
        if lb.get("Type") == "gateway":
            continue
        public = lb.get("Scheme") == "internet-facing"
        for lst in paginate(elb, "describe_listeners", "Listeners", LoadBalancerArn=lb["LoadBalancerArn"]):
            if lst.get("Protocol") not in ("HTTPS", "TLS"):
                continue
            pol = lst.get("SslPolicy", "")
            if pol not in policies:
                try:
                    sp = elb.describe_ssl_policies(Names=[pol])["SslPolicies"][0]
                    policies[pol] = min_tls_of(sp.get("SslProtocols", []))
                except (ClientError, IndexError):
                    policies[pol] = tls_from_policy_name(pol)
            f = Finding(acct.id, acct.name, region, "ALB" if lb.get("Type") == "application" else "NLB",
                        f"{lb['LoadBalancerName']}:{lst['Port']}", endpoint=f"{lb['DNSName']}:{lst['Port']}",
                        exposure="public" if public else "internal", policy=pol, min_tls=policies[pol],
                        config_pq="yes" if name_says_pq(pol) else "no",
                        probe=(lb["DNSName"], lst["Port"], lb["DNSName"]))
            out.append(f)
    return out


def collect_classic_elb(c, acct, region):
    elb = c("elb", region)
    out = []
    for lb in paginate(elb, "describe_load_balancers", "LoadBalancerDescriptions"):
        for ld in lb.get("ListenerDescriptions") or []:
            lst = ld["Listener"]
            if lst.get("Protocol", "").upper() not in ("HTTPS", "SSL"):
                continue
            policy, protos = "", []
            if ld.get("PolicyNames"):
                try:
                    descs = elb.describe_load_balancer_policies(
                        LoadBalancerName=lb["LoadBalancerName"], PolicyNames=ld["PolicyNames"])["PolicyDescriptions"]
                    for p in descs:
                        attrs = {a["AttributeName"]: a.get("AttributeValue") for a in p.get("PolicyAttributeDescriptions") or []}
                        if any(k.startswith("Protocol-") for k in attrs):
                            policy = attrs.get("Reference-Security-Policy") or p["PolicyName"]
                            protos = [k[len("Protocol-"):] for k, v in attrs.items() if k.startswith("Protocol-") and v == "true"]
                except ClientError:
                    pass
            f = Finding(acct.id, acct.name, region, "CLB", f"{lb['LoadBalancerName']}:{lst['LoadBalancerPort']}",
                        endpoint=f"{lb['DNSName']}:{lst['LoadBalancerPort']}",
                        exposure="public" if lb.get("Scheme") == "internet-facing" else "internal",
                        policy=policy, min_tls=min_tls_of(protos), config_pq="no",
                        notes=["Classic ELB has no post-quantum TLS policies: PQ requires migrating to ALB/NLB"],
                        probe=(lb["DNSName"], lst["LoadBalancerPort"], lb["DNSName"]))
            out.append(f)
    return out


def collect_apigateway(c, acct, region):
    out, seen_domains = [], set()
    ag = c("apigateway", region)
    for api in paginate(ag, "get_rest_apis", "items"):
        if api.get("disableExecuteApiEndpoint"):
            continue
        types = (api.get("endpointConfiguration") or {}).get("types") or []
        private = "PRIVATE" in types
        host = f"{api['id']}.execute-api.{region}.amazonaws.com"
        pol = api.get("securityPolicy", "")
        f = Finding(acct.id, acct.name, region, "API GW REST", f"{api.get('name')} ({api['id']})", endpoint=host,
                    exposure="internal" if private else "public", policy=pol or "default",
                    min_tls=tls_from_policy_name(pol), config_pq="yes" if name_says_pq(pol) else "unknown",
                    notes=["/".join(types)] if types else [])
        if not private:
            f.probe = (host, 443, host)
        out.append(f)
    for d in paginate(ag, "get_domain_names", "items"):
        name = d["domainName"]
        seen_domains.add(name)
        types = (d.get("endpointConfiguration") or {}).get("types") or []
        private = "PRIVATE" in types
        target = d.get("regionalDomainName") or d.get("distributionDomainName")
        pol = d.get("securityPolicy", "")
        f = Finding(acct.id, acct.name, region, "API GW domain", name, endpoint=name,
                    exposure="internal" if private else "public", policy=pol,
                    min_tls=tls_from_policy_name(pol), config_pq="yes" if name_says_pq(pol) else "unknown",
                    notes=["/".join(types)] if types else [])
        if not private and target:
            f.probe = (target, 443, name)
        out.append(f)

    ag2 = c("apigatewayv2", region)
    for api in paginate(ag2, "get_apis", "Items"):
        if api.get("DisableExecuteApiEndpoint") or not api.get("ApiEndpoint"):
            continue
        host = re.sub(r"^\w+://", "", api["ApiEndpoint"]).split("/")[0]
        svc = "API GW HTTP" if api.get("ProtocolType") == "HTTP" else "API GW WebSocket"
        out.append(Finding(acct.id, acct.name, region, svc, f"{api.get('Name')} ({api['ApiId']})", endpoint=host,
                           exposure="public", policy="default", probe=(host, 443, host)))
    for d in paginate(ag2, "get_domain_names", "Items"):
        name = d["DomainName"]
        if name in seen_domains:
            continue
        cfg = (d.get("DomainNameConfigurations") or [{}])[0]
        pol = cfg.get("SecurityPolicy", "")
        target = cfg.get("ApiGatewayDomainName")
        f = Finding(acct.id, acct.name, region, "API GW domain", name, endpoint=name, exposure="public",
                    policy=pol, min_tls=tls_from_policy_name(pol),
                    config_pq="yes" if name_says_pq(pol) else "unknown")
        if target:
            f.probe = (target, 443, name)
        out.append(f)
    return out


def collect_transfer(c, acct, region):
    tf = c("transfer", region)
    out, policies = [], {}
    for s in paginate(tf, "list_servers", "Servers"):
        d = tf.describe_server(ServerId=s["ServerId"])["Server"]
        pol = d.get("SecurityPolicyName", "")
        if pol not in policies:
            try:
                policies[pol] = tf.describe_security_policy(SecurityPolicyName=pol)["SecurityPolicy"]
            except ClientError:
                policies[pol] = {}
        kex = policies[pol].get("SshKexs") or []
        if kex:
            pq = "yes" if any(re.search(r"mlkem|kyber|sntrup", k, re.I) for k in kex) else "no"
        else:
            pq = "yes" if name_says_pq(pol) else "unknown"
        et = d.get("EndpointType", "PUBLIC")
        public = et == "PUBLIC" or (et == "VPC" and (d.get("EndpointDetails") or {}).get("AddressAllocationIds"))
        protos = d.get("Protocols") or []
        notes = ["/".join(protos), d.get("State", "")]
        if "FTPS" in protos:
            notes.append("FTPS TLS not assessed")
        out.append(Finding(acct.id, acct.name, region, "Transfer Family", d["ServerId"],
                           endpoint=f"{d['ServerId']}.server.transfer.{region}.amazonaws.com",
                           exposure="public" if public else "internal", policy=pol, min_tls="SSH",
                           config_pq=pq, notes=[n for n in notes if n]))
    return out


def collect_opensearch(c, acct, region):
    osc = c("opensearch", region)
    out = []
    names = [d["DomainName"] for d in osc.list_domain_names().get("DomainNames") or []]
    for i in range(0, len(names), 5):
        for d in osc.describe_domains(DomainNames=names[i:i + 5]).get("DomainStatusList") or []:
            opts = d.get("DomainEndpointOptions") or {}
            pol = opts.get("TLSSecurityPolicy", "")
            vpc = bool((d.get("VPCOptions") or {}).get("VPCId"))
            ep = d.get("Endpoint") or next(iter((d.get("Endpoints") or {}).values()), "")
            name = opts.get("CustomEndpoint") if opts.get("CustomEndpointEnabled") else ep
            f = Finding(acct.id, acct.name, region, "OpenSearch", d["DomainName"], endpoint=name or ep,
                        exposure="internal" if vpc else "public", policy=pol,
                        min_tls=tls_from_policy_name(pol), config_pq="unknown")
            if not vpc and ep:
                f.probe = (ep, 443, name or ep)
            out.append(f)
    return out


def collect_kms(c, acct, region):
    kms = c("kms", region)
    out, aliases = [], {}
    for a in paginate(kms, "list_aliases", "Aliases"):
        if a.get("TargetKeyId"):
            aliases.setdefault(a["TargetKeyId"], a["AliasName"])
    for k in paginate(kms, "list_keys", "Keys"):
        try:
            md = kms.describe_key(KeyId=k["KeyId"])["KeyMetadata"]
        except ClientError:
            continue
        if md.get("KeyManager") != "CUSTOMER" or md.get("KeyState") != "Enabled":
            continue
        spec = md.get("KeySpec") or md.get("CustomerMasterKeySpec") or ""
        if spec.startswith(("SYMMETRIC", "HMAC")):
            continue  # symmetric/HMAC keys are considered quantum-safe
        out.append(Finding(acct.id, acct.name, region, "KMS key", aliases.get(k["KeyId"], k["KeyId"]),
                           endpoint=k["KeyId"], exposure="n/a", kind="key",
                           policy=f"{spec} / {md.get('KeyUsage', '')}",
                           config_pq="yes" if spec.startswith("ML_DSA") else "no"))
    return out


def collect_acm(c, acct, region):
    acm = c("acm", region)
    out = []
    for s in paginate(acm, "list_certificates", "CertificateSummaryList",
                      CertificateStatuses=["ISSUED"], Includes={"keyTypes": ACM_KEY_TYPES}):
        algo, typ = s.get("KeyAlgorithm"), s.get("Type")
        if algo is None:
            cert = acm.describe_certificate(CertificateArn=s["CertificateArn"])["Certificate"]
            algo, typ = cert.get("KeyAlgorithm", ""), cert.get("Type", "")
        notes = [typ] if typ else []
        out.append(Finding(acct.id, acct.name, region, "ACM cert", s.get("DomainName", ""),
                           endpoint=s["CertificateArn"].split("/")[-1], kind="cert",
                           exposure="internal" if typ == "PRIVATE" else "public",
                           policy=algo or "", config_pq="yes" if "ML_DSA" in (algo or "").upper() else "no",
                           notes=notes))
    return out


def collect_private_ca(c, acct, region):
    pca = c("acm-pca", region)
    out = []
    for ca in paginate(pca, "list_certificate_authorities", "CertificateAuthorities"):
        if ca.get("Status") != "ACTIVE":
            continue
        cfg = ca.get("CertificateAuthorityConfiguration") or {}
        algo = cfg.get("KeyAlgorithm", "")
        cn = (cfg.get("Subject") or {}).get("CommonName") or ca["Arn"].split("/")[-1]
        out.append(Finding(acct.id, acct.name, region, "Private CA", cn, endpoint=ca["Arn"].split("/")[-1],
                           kind="ca", exposure="internal", policy=f"{algo} / {cfg.get('SigningAlgorithm', '')}",
                           config_pq="yes" if "ML_DSA" in algo.upper() else "no", notes=[ca.get("Type", "")]))
    return out


def collect_route53(c, acct, region):
    """Every A/AAAA/CNAME in every hosted zone: what each hostname really points to and negotiates."""
    r53 = c("route53", "us-east-1")
    out = []
    for zone in paginate(r53, "list_hosted_zones", "HostedZones"):
        private = (zone.get("Config") or {}).get("PrivateZone", False)
        zone_name = zone["Name"].rstrip(".")
        by_name = {}
        for rr in paginate(r53, "list_resource_record_sets", "ResourceRecordSets", HostedZoneId=zone["Id"]):
            if rr.get("Type") not in ("A", "AAAA", "CNAME"):
                continue
            name = rr["Name"].rstrip(".").replace("\\052", "*")
            if name.split(".")[0].startswith("_"):
                continue  # ACM/DKIM validation and other service records
            alias = (rr.get("AliasTarget") or {}).get("DNSName", "").rstrip(".")
            values = [v["Value"].rstrip(".") for v in rr.get("ResourceRecords") or []]
            target = alias or ", ".join(values)
            entry = by_name.setdefault(name, {"types": [], "targets": [], "alias": False})
            entry["types"].append(rr["Type"] + (" alias" if alias else ""))
            entry["alias"] |= bool(alias)
            if target and target not in entry["targets"]:
                entry["targets"].append(target)
        for name, e in by_name.items():
            targets = " | ".join(e["targets"])
            f = Finding(acct.id, acct.name, "global", "Route 53 record", name, endpoint=name,
                        exposure="internal" if private else "public",
                        policy=f"{'/'.join(sorted(set(e['types'])))} → {targets}"[:200],
                        config_pq="yes" if "cloudfront.net" in targets else "unknown",
                        notes=[f"zone {zone_name}{' (private)' if private else ''}"])
            if name.startswith("*"):
                f.notes.append("wildcard record, not probed")
            else:
                f.probe = (name, 443, name)
            out.append(f)
    return out


# ----- databases, caches and brokers (inside a VPC unless marked publicly accessible)

PLAINTEXT = "plaintext"  # min_tls value when the service also accepts unencrypted connections
DB_STARTTLS = {"postgres": "postgres", "aurora-postgresql": "postgres",
               "mysql": "mysql", "mariadb": "mysql", "aurora-mysql": "mysql", "aurora": "mysql"}
DB_DIRECT_TLS = {"docdb", "neptune"}  # TLS from the first byte: a plain handshake works
DB_LABEL = {"postgres": "RDS PostgreSQL", "mysql": "RDS MySQL", "mariadb": "RDS MariaDB",
            "aurora-postgresql": "Aurora PostgreSQL", "aurora-mysql": "Aurora MySQL", "aurora": "Aurora MySQL",
            "docdb": "DocumentDB", "neptune": "Neptune"}
DB_TLS_PARAMS = {"rds.force_ssl", "ssl_min_protocol_version", "require_secure_transport", "tls_version", "tls",
                 "neptune_enforce_ssl", "rds.tls10", "rds.tls11"}
OFF = {"0", "off", "false", "disabled"}


def db_label(engine):
    if engine in DB_LABEL:
        return DB_LABEL[engine]
    if engine.startswith("sqlserver"):
        return "RDS SQL Server"
    if engine.startswith("oracle"):
        return "RDS Oracle"
    if engine.startswith("db2"):
        return "RDS Db2"
    return f"RDS {engine}"


def db_tls_settings(params):
    """(min_tls, notes) from the TLS-related parameters of a DB (cluster) parameter group."""
    notes, min_tls = [], ""
    enforce = next((params[k] for k in ("rds.force_ssl", "require_secure_transport", "neptune_enforce_ssl")
                    if params.get(k) is not None), None)
    tls = params.get("tls")  # DocumentDB: disabled | enabled | tls1.2+ | tls1.3+ | fips-140-3
    if tls is not None:
        if tls.lower() == "disabled":
            return PLAINTEXT, ["TLS disabled in the cluster parameter group"]
        m = re.match(r"tls1\.(\d)\+", tls.lower())
        min_tls = f"TLSv1.{m.group(1)}" if m else ""
        notes.append(f"tls={tls}")
    elif enforce is not None and enforce.lower() in OFF:
        return PLAINTEXT, ["TLS not enforced: clients may connect unencrypted"]
    elif enforce is None:
        notes.append("TLS enforcement: engine default")
    if params.get("ssl_min_protocol_version"):
        min_tls = norm_tls(params["ssl_min_protocol_version"])
    elif params.get("tls_version"):
        min_tls = min_tls_of(v.strip() for v in params["tls_version"].split(","))
    elif params.get("rds.tls10", "").lower() == "enabled":
        min_tls = "TLSv1.0"
    elif params.get("rds.tls11", "").lower() == "enabled":
        min_tls = "TLSv1.1"
    return min_tls, notes


def collect_rds(c, acct, region):
    """RDS instances, Aurora, DocumentDB and Neptune clusters (the RDS API returns all of them)."""
    rds = c("rds", region)
    out, groups = [], {}

    def params(kind, name):
        if not name:
            return {}
        if (kind, name) not in groups:
            op, arg = (("describe_db_cluster_parameters", "DBClusterParameterGroupName") if kind == "cluster"
                       else ("describe_db_parameters", "DBParameterGroupName"))
            try:
                groups[(kind, name)] = {p["ParameterName"]: p.get("ParameterValue")
                                        for p in paginate(rds, op, "Parameters", **{arg: name})
                                        if p["ParameterName"] in DB_TLS_PARAMS}
            except ClientError:
                groups[(kind, name)] = {}
        return groups[(kind, name)]

    def finding(ident, engine, version, host, port, public, ca, min_tls, notes):
        label = db_label(engine)
        f = Finding(acct.id, acct.name, region, label, ident, endpoint=f"{host}:{port}" if host else "",
                    exposure="public" if public else "internal", policy=f"{engine} {version}".strip(),
                    min_tls=min_tls, config_pq="no" if min_tls == PLAINTEXT and "disabled" in " ".join(notes) else "unknown",
                    notes=([f"CA {ca}"] if ca else []) + notes)
        if host and port and not (min_tls == PLAINTEXT and "disabled" in " ".join(notes)):
            if engine in DB_STARTTLS:
                f.probe = (host, int(port), host, DB_STARTTLS[engine])
            elif engine in DB_DIRECT_TLS:
                f.probe = (host, int(port), host)
            else:
                f.notes.append("TLS runs inside the database protocol: not probed")
        return f

    for cl in paginate(rds, "describe_db_clusters", "DBClusters"):
        if cl.get("Status") in ("deleting", "stopped"):
            continue
        min_tls, notes = db_tls_settings(params("cluster", cl.get("DBClusterParameterGroup")))
        out.append(finding(cl["DBClusterIdentifier"], cl.get("Engine", ""), cl.get("EngineVersion", ""),
                           cl.get("Endpoint"), cl.get("Port"), cl.get("PubliclyAccessible"),
                           (cl.get("CertificateDetails") or {}).get("CAIdentifier", ""), min_tls, notes))
    for db in paginate(rds, "describe_db_instances", "DBInstances"):
        if db.get("DBClusterIdentifier") or db.get("DBInstanceStatus") in ("deleting", "stopped"):
            continue  # cluster members are covered by their cluster
        pg = next((g["DBParameterGroupName"] for g in db.get("DBParameterGroups") or []), None)
        min_tls, notes = db_tls_settings(params("instance", pg))
        ep = db.get("Endpoint") or {}
        out.append(finding(db["DBInstanceIdentifier"], db.get("Engine", ""), db.get("EngineVersion", ""),
                           ep.get("Address"), ep.get("Port"), db.get("PubliclyAccessible"),
                           db.get("CACertificateIdentifier", ""), min_tls, notes))
    return out


def cache_transit(enabled, mode):
    """(config_pq, min_tls, notes) for ElastiCache/MemoryDB in-transit encryption settings."""
    if not enabled:
        return "no", PLAINTEXT, ["in-transit encryption off"]
    if (mode or "").lower() == "preferred":
        return "unknown", PLAINTEXT, ["TLS preferred: unencrypted connections also accepted"]
    return "unknown", "", []


def collect_elasticache(c, acct, region):
    ec = c("elasticache", region)
    out = []

    def add(svc, ident, engine, version, ep, enabled, mode, extra=()):
        pq, min_tls, notes = cache_transit(enabled, mode)
        f = Finding(acct.id, acct.name, region, svc, ident, exposure="internal", policy=f"{engine} {version}".strip(),
                    min_tls=min_tls, config_pq=pq, notes=notes + list(extra))
        if ep and ep.get("Address"):
            f.endpoint = f"{ep['Address']}:{ep.get('Port', '')}"
            if enabled:
                f.probe = (ep["Address"], int(ep.get("Port") or 6379), ep["Address"])
        out.append(f)

    versions = {}
    for cc in paginate(ec, "describe_cache_clusters", "CacheClusters"):
        if cc.get("ReplicationGroupId"):
            versions.setdefault(cc["ReplicationGroupId"], cc.get("EngineVersion", ""))
            continue
        ep = cc.get("ConfigurationEndpoint") or next((n.get("Endpoint") for n in cc.get("CacheNodes") or []), None)
        add("ElastiCache", cc["CacheClusterId"], cc.get("Engine", ""), cc.get("EngineVersion", ""), ep,
            cc.get("TransitEncryptionEnabled"), cc.get("TransitEncryptionMode"))
    for rg in paginate(ec, "describe_replication_groups", "ReplicationGroups"):
        ep = rg.get("ConfigurationEndpoint") or next((g.get("PrimaryEndpoint") for g in rg.get("NodeGroups") or []), None)
        add("ElastiCache", rg["ReplicationGroupId"], rg.get("Engine", "redis"), versions.get(rg["ReplicationGroupId"], ""),
            ep, rg.get("TransitEncryptionEnabled"), rg.get("TransitEncryptionMode"))
    for sc in paginate(ec, "describe_serverless_caches", "ServerlessCaches"):
        add("ElastiCache", sc["ServerlessCacheName"], sc.get("Engine", ""), sc.get("FullEngineVersion", ""),
            sc.get("Endpoint"), True, "required", ["serverless: TLS always on"])
    return out


def collect_memorydb(c, acct, region):
    mdb = c("memorydb", region)
    out = []
    for cl in paginate(mdb, "describe_clusters", "Clusters"):
        pq, min_tls, notes = cache_transit(cl.get("TLSEnabled"), "required")
        ep = cl.get("ClusterEndpoint") or {}
        f = Finding(acct.id, acct.name, region, "MemoryDB", cl["Name"], exposure="internal",
                    endpoint=f"{ep['Address']}:{ep.get('Port', '')}" if ep.get("Address") else "",
                    policy=f"{cl.get('Engine', '')} {cl.get('EngineVersion', '')}".strip(),
                    min_tls=min_tls, config_pq=pq, notes=notes)
        if ep.get("Address") and cl.get("TLSEnabled"):
            f.probe = (ep["Address"], int(ep.get("Port") or 6379), ep["Address"])
        out.append(f)
    return out


def first_hostport(s):
    m = re.search(r"(?:^|[,/])([A-Za-z0-9.-]+\.[A-Za-z]{2,}):(\d+)", s or "")
    return (m.group(1), int(m.group(2))) if m else (None, None)


def collect_msk(c, acct, region):
    kafka = c("kafka", region)
    out = []
    for cl in paginate(kafka, "list_clusters_v2", "ClusterInfoList"):
        if cl.get("State") in ("DELETING", "FAILED"):
            continue
        prov = cl.get("Provisioned")
        notes = []
        if prov:
            client_broker = (((prov.get("EncryptionInfo") or {}).get("EncryptionInTransit") or {})
                             .get("ClientBroker", "TLS"))
            public = ((((prov.get("BrokerNodeGroupInfo") or {}).get("ConnectivityInfo") or {})
                       .get("PublicAccess") or {}).get("Type", "DISABLED")) != "DISABLED"
            version = (prov.get("CurrentBrokerSoftwareInfo") or {}).get("KafkaVersion", "")
        else:
            client_broker, public, version = "TLS", False, "serverless"
        pq, min_tls = "unknown", ""
        if client_broker == "PLAINTEXT":
            pq, min_tls, notes = "no", PLAINTEXT, ["client-broker encryption off"]
        elif client_broker == "TLS_PLAINTEXT":
            min_tls, notes = PLAINTEXT, ["client-broker: TLS and plaintext both accepted"]
        host = port = None
        if pq != "no":
            try:
                bb = kafka.get_bootstrap_brokers(ClusterArn=cl["ClusterArn"])
                keys = (["BootstrapBrokerStringPublicSaslIam", "BootstrapBrokerStringPublicTls",
                         "BootstrapBrokerStringPublicSaslScram"] if public else []) + [
                    "BootstrapBrokerStringSaslIam", "BootstrapBrokerStringTls", "BootstrapBrokerStringSaslScram"]
                host, port = next((hp for hp in (first_hostport(bb.get(k)) for k in keys) if hp[0]), (None, None))
            except ClientError:
                pass
        f = Finding(acct.id, acct.name, region, "MSK", cl.get("ClusterName", ""),
                    endpoint=f"{host}:{port}" if host else "", exposure="public" if public else "internal",
                    policy=f"Kafka {version}".strip(), min_tls=min_tls, config_pq=pq,
                    notes=notes + ["brokers run on the JVM: PQ depends on the broker's Java TLS stack"])
        if host:
            f.probe = (host, port, host)
        out.append(f)
    return out


def collect_mq(c, acct, region):
    mq = c("mq", region)
    out = []
    for b in paginate(mq, "list_brokers", "BrokerSummaries"):
        d = mq.describe_broker(BrokerId=b["BrokerId"])
        for inst in (d.get("BrokerInstances") or [])[:1]:  # every instance of a broker runs the same build
            host, port = next((hp for hp in (first_hostport(e) for e in inst.get("Endpoints") or []) if hp[0]),
                              first_hostport(inst.get("ConsoleURL", "").replace("https://", "/") + ":443"))
            f = Finding(acct.id, acct.name, region, "Amazon MQ", d.get("BrokerName", b["BrokerId"]),
                        endpoint=f"{host}:{port}" if host else "",
                        exposure="public" if d.get("PubliclyAccessible") else "internal",
                        policy=f"{d.get('EngineType', '')} {d.get('EngineVersion', '')}".strip(),
                        notes=[d.get("DeploymentMode", "")] if d.get("DeploymentMode") else [])
            if host:
                f.probe = (host, port, host)
            out.append(f)
    return out


# ----- VPN, IoT, HSM and SSH keys

MLKEM_IKE_METHODS = {35: "ML-KEM-512", 36: "ML-KEM-768", 37: "ML-KEM-1024"}  # IANA IKEv2 key exchange method IDs


def ike_pq(tunnel):
    """(config_pq, required, label) from the RFC 9370 additional key exchange rounds of a VPN tunnel."""
    found, required = [], False
    for phase in ("Phase1AdditionalKeyExchanges", "Phase2AdditionalKeyExchanges"):
        for rnd in tunnel.get(phase) or []:
            methods = [m.get("Value") for m in rnd.get("KeyExchangeMethods") or []]
            pq = [MLKEM_IKE_METHODS[m] for m in methods if m in MLKEM_IKE_METHODS]
            if pq:
                found += pq
                if phase.startswith("Phase1") and rnd.get("Requirement") == "required":
                    required = True
    return ("yes" if found else "no"), required, "/".join(sorted(set(found)))


def collect_vpn(c, acct, region):
    ec2 = c("ec2", region)
    out = []
    for v in ec2.describe_vpn_connections(Filters=[{"Name": "state", "Values": ["available", "pending"]}]).get("VpnConnections") or []:
        name = next((t["Value"] for t in v.get("Tags") or [] if t["Key"] == "Name"), v["VpnConnectionId"])
        tunnels = (v.get("Options") or {}).get("TunnelOptions") or []
        for t in tunnels:
            pq, required, label = ike_pq(t)
            ike = "/".join(x.get("Value", "") for x in t.get("IkeVersions") or []) or "ikev1/ikev2"
            dh = ",".join(str(x.get("Value")) for x in t.get("Phase1DHGroupNumbers") or []) or "default"
            notes = [f"IKE {ike}", f"phase 1 DH groups {dh}"]
            if pq == "yes":
                notes.append(f"{label} {'required' if required else 'optional: peers without ML-KEM fall back to classical'}")
            else:
                notes.append("no ML-KEM additional key exchange (RFC 9370) configured")
            if "ikev1" in ike:
                notes.append("IKEv1 allowed: no additional key exchanges, classical only")
            out.append(Finding(acct.id, acct.name, region, "Site-to-Site VPN", f"{name} tunnel {t.get('OutsideIpAddress', '')}",
                               endpoint=t.get("OutsideIpAddress", ""), exposure="public", policy=f"IKE {ike}",
                               min_tls="IKE", config_pq=pq, pq_required=required, notes=notes))
    for e in paginate(ec2, "describe_client_vpn_endpoints", "ClientVpnEndpoints"):
        if (e.get("Status") or {}).get("Code") == "deleted":
            continue
        out.append(Finding(acct.id, acct.name, region, "Client VPN", e["ClientVpnEndpointId"],
                           endpoint=(e.get("DnsName") or "").lstrip("*."), exposure="public",
                           policy=f"{e.get('VpnProtocol', 'openvpn')} {e.get('TransportProtocol', '')}/{e.get('VpnPort', '')}",
                           notes=["OpenVPN TLS channel: AWS does not publish its key exchange groups and it cannot be "
                                  "probed with a TLS handshake"]))
    return out


def collect_iot(c, acct, region):
    iot = c("iot", region)
    configs = [d for d in paginate(iot, "list_domain_configurations", "domainConfigurations")]
    custom = [d for d in configs if not d.get("domainConfigurationName", "").startswith("iot:")]
    if not custom and not iot.list_things(maxResults=1).get("things"):
        return []  # every region has default IoT endpoints: only report regions that use IoT Core
    out = []
    for d in configs:
        dc = iot.describe_domain_configuration(domainConfigurationName=d["domainConfigurationName"])
        if dc.get("domainConfigurationStatus") != "ENABLED" or not dc.get("domainName"):
            continue
        pol = (dc.get("tlsConfig") or {}).get("securityPolicy", "")
        host = dc["domainName"]
        out.append(Finding(acct.id, acct.name, region, "IoT Core", dc["domainConfigurationName"], endpoint=host,
                           exposure="public", policy=pol, min_tls=tls_from_policy_name(pol),
                           config_pq="yes" if name_says_pq(pol) else "unknown",
                           notes=[x for x in (dc.get("serviceType"), dc.get("domainType")) if x],
                           probe=(host, 443, host)))
    if not out:
        host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
        out.append(Finding(acct.id, acct.name, region, "IoT Core", "iot:Data-ATS", endpoint=host, exposure="public",
                           probe=(host, 443, host)))
    return out


def collect_cloudhsm(c, acct, region):
    hsm = c("cloudhsmv2", region)
    out = []
    for cl in paginate(hsm, "describe_clusters", "Clusters"):
        if cl.get("State") in ("DELETED", "DELETE_IN_PROGRESS"):
            continue
        out.append(Finding(acct.id, acct.name, region, "CloudHSM", cl["ClusterId"], endpoint=cl.get("VpcId", ""),
                           exposure="internal", kind="key", policy=f"{cl.get('HsmType', '')} / {cl.get('Mode', '')}".strip(" /"),
                           notes=[f"{len(cl.get('Hsms') or [])} HSMs", "keys inside the HSM are not visible through the "
                                  "AWS API: inventory them with the CloudHSM CLI"]))
    return out


def collect_ec2_keypairs(c, acct, region):
    ec2 = c("ec2", region)
    return [Finding(acct.id, acct.name, region, "EC2 key pair", k["KeyName"], endpoint=k.get("KeyPairId", ""),
                    exposure="n/a", kind="key", policy=f"{k.get('KeyType', 'rsa').upper()} / SSH_LOGIN", config_pq="no",
                    notes=["SSH authentication key: classical signature, no harvest-now-decrypt-later exposure"])
            for k in ec2.describe_key_pairs().get("KeyPairs") or []]


REGIONAL_COLLECTORS = [
    ("ELBv2", collect_elbv2),
    ("Classic ELB", collect_classic_elb),
    ("API Gateway", collect_apigateway),
    ("Transfer Family", collect_transfer),
    ("OpenSearch", collect_opensearch),
    ("KMS", collect_kms),
    ("ACM", collect_acm),
    ("Private CA", collect_private_ca),
    ("RDS/Aurora/DocumentDB/Neptune", collect_rds),
    ("ElastiCache", collect_elasticache),
    ("MemoryDB", collect_memorydb),
    ("MSK", collect_msk),
    ("Amazon MQ", collect_mq),
    ("VPN", collect_vpn),
    ("IoT Core", collect_iot),
    ("CloudHSM", collect_cloudhsm),
    ("EC2 key pairs", collect_ec2_keypairs),
]


# --------------------------------------------------------------------------- risk

def transport_risk(exposure, pq, min_tls, pq_required=False):
    legacy = min_tls in LEGACY_TLS
    if pq == "unknown":
        return "UNKNOWN"
    if pq == "yes":
        if legacy:
            return "MEDIUM"
        return "OK" if min_tls == "TLSv1.3" or pq_required else "LOW"
    if exposure == "public":
        return "CRITICAL" if legacy else "HIGH"
    return "HIGH" if legacy else "MEDIUM"


def bump_sensitive(f: Finding, sensitive: Optional[re.Pattern]):
    if sensitive and sensitive.search(f.account_name) and f.risk in BUMP:
        f.risk = BUMP[f.risk]
        f.notes.append("raised: sensitive account")


def finalize(f: Finding, sensitive: Optional[re.Pattern]):
    if f.kind == "repo":  # static analysis: pq and risk were decided by repo_scanner
        f.pq, f.evidence = f.config_pq, "static"
        bump_sensitive(f, sensitive)
        return
    pr = f.probe_result
    if f.kind == "transport":
        if pr and pr.status in ("yes", "no"):
            f.pq, f.evidence = pr.status, "handshake"
            f.negotiated = f"{pr.protocol} {pr.group}".strip()
            if pr.cert_issue:
                f.notes.append(f"certificate: {pr.cert_issue}")
        else:
            f.pq = f.config_pq
            f.evidence = "policy" if f.config_pq != "unknown" else "-"
            if pr:
                f.notes.append(f"probe: {pr.detail}")
        f.risk = transport_risk(f.exposure, f.pq, f.min_tls, f.pq_required)
        if f.service == "Route 53 record" and f.pq == "unknown":
            f.risk = "N/A"  # hostname serves no HTTPS on :443 (or was not probed): nothing to negotiate
            if not pr and "not probed" not in " ".join(f.notes):
                f.notes.append("not probed")
        if f.min_tls == "plaintext":
            pass  # the collector already explains why
        elif f.min_tls in LEGACY_TLS:
            f.notes.append(f"allows {f.min_tls} (no PQ below TLS 1.3)")
        elif f.pq == "yes" and f.min_tls == "TLSv1.2":
            f.notes.append("TLS 1.2 clients get classical key exchange")
    else:
        f.pq, f.evidence = f.config_pq, "key spec"
        if f.pq == "unknown":
            f.risk, f.evidence = "UNKNOWN", "-"
        elif f.pq == "yes":
            f.risk = "OK"
        elif f.kind == "key":
            usage = f.policy.split(" / ")[-1]
            f.risk = "MEDIUM" if usage in ("ENCRYPT_DECRYPT", "KEY_AGREEMENT") else "LOW"
            if f.risk == "MEDIUM":
                f.notes.append("encryption/agreement key: harvest-now-decrypt-later exposure")
        elif f.kind == "ca":
            f.risk = "MEDIUM"
            f.notes.append("long-lived trust anchor; Private CA supports ML-DSA")
        else:
            f.risk = "LOW"
    bump_sensitive(f, sensitive)


# --------------------------------------------------------------------------- per-account scan

def discover_regions(clients):
    try:
        return sorted(r["RegionName"] for r in clients("ec2", "us-east-1").describe_regions()["Regions"])
    except (ClientError, BotoCoreError):
        return ["us-east-1"]


def assess_account(acct: Account, args, prober: Optional[Prober], progress: Progress, tid,
                   sensitive: Optional[re.Pattern]) -> AccountResult:
    res = AccountResult(acct)
    try:
        if acct.auth_error:
            raise RuntimeError(acct.auth_error)
        session, res.role = acct.session, acct.role
        session_lock = threading.Lock()
        progress.update(tid, status="discovering regions")
        regions = args.regions or run_job(lambda c, a, r: discover_regions(c), session, session_lock, acct, None)
        jobs = [("global", "CloudFront", collect_cloudfront)]
        if not args.skip_route53:
            jobs.append(("global", "Route 53", collect_route53))
        jobs += [(r, name, fn) for r in regions for name, fn in REGIONAL_COLLECTORS]
        total = 1 + len(jobs)
        progress.update(tid, total=total, completed=1, status=f"scanning {len(regions)} regions")

        with ThreadPoolExecutor(args.region_workers) as pool:
            futs = {pool.submit(run_job, fn, session, session_lock, acct, r): (r, name) for r, name, fn in jobs}
            for fut in as_completed(futs):
                region, name = futs[fut]
                try:
                    res.findings.extend(fut.result())
                except EndpointConnectionError:
                    pass  # service not offered in this region
                except ClientError as e:
                    if e.response.get("Error", {}).get("Code") not in QUIET_ERRORS:
                        res.errors.append(f"{name} {region}: {short_err(e)}")
                except Exception as e:  # noqa: BLE001 - keep scanning the rest of the account
                    res.errors.append(f"{name} {region}: {short_err(e)}")
                progress.advance(tid)

            targets = [f for f in res.findings if f.probe and prober
                       and (args.probe == "all" or f.exposure == "public")]
            if targets:
                total += len(targets)
                progress.update(tid, total=total, status=f"probing {len(targets)} endpoints")
                pfuts = {pool.submit(prober.probe, *f.probe): f for f in targets}
                for fut in as_completed(pfuts):
                    pfuts[fut].probe_result = fut.result()
                    progress.advance(tid)

        for f in res.findings:
            finalize(f, sensitive)
        worst = min((RISKS.index(f.risk) for f in res.findings), default=None)
        worst_txt = f" · worst [{RISK_STYLE[RISKS[worst]]}]{RISKS[worst]}[/]" if worst is not None else ""
        err_txt = f" · [yellow]{len(res.errors)} errors[/]" if res.errors else ""
        progress.update(tid, completed=total, status=f"[green]done[/] · {len(res.findings)} items{worst_txt}{err_txt}")
    except Exception as e:  # noqa: BLE001
        res.fatal = short_err(e)
        progress.update(tid, total=1, completed=1, status=f"[red]failed[/] · {res.fatal[:70]}")
    return res


def assess_github_org(org, repos, args, progress, tid, sensitive) -> AccountResult:
    from urllib.parse import quote

    from repo_scanner import scan_repo, sync_repo

    res = AccountResult(Account(f"github:{org}", org, None), source="github")
    if isinstance(repos, str):  # listing the org failed
        res.fatal = repos
        progress.update(tid, total=1, completed=1, status=f"[red]failed[/] · {repos[:70]}")
        return res
    cache = os.path.expanduser(args.repo_cache)
    progress.update(tid, total=len(repos) or 1, completed=0, status=f"cloning & scanning {len(repos)} repositories")

    def one(repo):
        dest = os.path.join(cache, org, repo["name"])
        try:
            sync_repo(org, repo["name"], dest)
            return repo, scan_repo(dest, repo["name"]), ""
        except Exception as e:  # noqa: BLE001 - one bad repository must not stop the org
            return repo, [], short_err(e)

    with ThreadPoolExecutor(args.repo_workers) as pool:
        for fut in as_completed([pool.submit(one, r) for r in repos]):
            repo, found, err = fut.result()
            res.repos.append({"name": repo["name"], "error": err})
            if err:
                res.errors.append(f"{repo['name']}: {err}")
            for x in found:
                url = repo["url"]
                if x.path:
                    url += f"/blob/{quote(repo['branch'])}/{quote(x.path)}" + (f"#L{x.line}" if x.line else "")
                f = Finding(f"github:{org}", repo["name"], "github", f"Repo: {x.service}",
                            f"{x.path}:{x.line}" if x.line else (x.path or "(repository)"),
                            endpoint=x.snippet, exposure="code", kind="repo", policy=x.detail, config_pq=x.pq,
                            risk=x.risk, notes=list(x.notes), source="github", url=url)
                finalize(f, sensitive)
                res.findings.append(f)
            progress.advance(tid)
    worst = min((RISKS.index(f.risk) for f in res.findings), default=None)
    worst_txt = f" · worst [{RISK_STYLE[RISKS[worst]]}]{RISKS[worst]}[/]" if worst is not None else ""
    err_txt = f" · [yellow]{len(res.errors)} clone errors[/]" if res.errors else ""
    progress.update(tid, completed=len(repos) or 1,
                    status=f"[green]done[/] · {len(repos)} repos · {len(res.findings)} items{worst_txt}{err_txt}")
    return res


# --------------------------------------------------------------------------- authentication

def load_aws_config():
    cfg = configparser.RawConfigParser()
    cfg.read(os.environ.get("AWS_CONFIG_FILE", os.path.expanduser("~/.aws/config")))
    return cfg


def pick_sso_session(cfg, wanted):
    sessions = {s.split(" ", 1)[1]: dict(cfg[s]) for s in cfg.sections() if s.startswith("sso-session ")}
    if wanted:
        if wanted not in sessions:
            sys.exit(f"sso-session '{wanted}' not found in ~/.aws/config (have: {', '.join(sessions) or 'none'})")
        return wanted, sessions[wanted]
    if len(sessions) == 1:
        return next(iter(sessions.items()))
    if not sessions:
        sys.exit("No [sso-session] in ~/.aws/config. Configure one with `aws configure sso` or use --profiles.")
    sys.exit(f"Several sso-sessions configured ({', '.join(sessions)}); choose one with --sso-session.")


def refresh_sso_token(cfg, session_name):
    """Get a valid access token the way the AWS CLI does: from cache, refreshing it if expired."""
    profile = next((s[len("profile "):] for s in cfg.sections()
                    if s.startswith("profile ") and cfg[s].get("sso_session") == session_name), None)
    if not profile:
        return None
    try:
        from botocore.session import Session as BotocoreSession
        from botocore.tokens import SSOTokenProvider
        token = SSOTokenProvider(BotocoreSession(profile=profile)).load_token()
        return token.get_frozen_token().token if token else None
    except Exception:  # noqa: BLE001 - refresh token expired/revoked: caller falls back to login
        return None


def load_sso_token(session_name):
    path = os.path.expanduser(f"~/.aws/sso/cache/{hashlib.sha1(session_name.encode()).hexdigest()}.json")
    try:
        with open(path) as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    try:
        exp = dt.datetime.fromisoformat(data["expiresAt"].replace("Z", "+00:00").replace("UTC", "+00:00"))
    except (KeyError, ValueError):
        return None
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=dt.timezone.utc)
    if exp <= dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=2):
        return None
    return data.get("accessToken")


UI = {"progress": None}  # the live progress display, paused while `aws sso login` runs


class SSOAuth:
    """The SSO access token shared by every account.

    When AWS rejects the token mid-scan it is refreshed the way the AWS CLI does; if the refresh token is gone
    too, `aws sso login` runs once (progress bars paused) and every account carries on with the new token.
    """

    def __init__(self, cfg, name, sess_cfg, allow_login):
        self.cfg, self.name, self.allow_login = cfg, name, allow_login
        self.sso = boto3.client("sso", region_name=sess_cfg.get("sso_region", "us-east-1"), config=BOTO_CFG)
        self.lock = threading.Lock()
        self.token = None
        self.logins = 0

    def get(self, stale=None):
        """A valid token. Pass the token AWS just rejected as `stale` to force a refresh."""
        with self.lock:
            if self.token and self.token != stale:
                return self.token  # another thread already re-authenticated
            token = load_sso_token(self.name)
            if not token or token == stale:
                token = refresh_sso_token(self.cfg, self.name)
            if (not token or token == stale) and self.allow_login:
                self._login()
                token = load_sso_token(self.name)
            if not token or token == stale:
                raise RuntimeError(f"SSO session '{self.name}' expired: run `aws sso login --sso-session {self.name}` "
                                   "(or re-run this script from a terminal so it can sign you in)")
            self.token = token
            return token

    def _login(self):
        self.logins += 1
        progress = UI["progress"]
        if progress:
            progress.stop()
        console.print(f"\n[yellow]SSO session '{self.name}' expired. Opening your browser to sign in again; "
                      "the scan resumes once you approve.[/]")
        subprocess.run(["aws", "sso", "login", "--sso-session", self.name], check=False)
        if progress:
            progress.start()

    def call(self, fn, **kw):
        """Call an SSO API with the token, re-authenticating once if AWS rejects it."""
        token = self.get()
        try:
            return fn(accessToken=token, **kw)
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") != "UnauthorizedException":
                raise
            return fn(accessToken=self.get(stale=token), **kw)


def sso_accounts(args):
    from botocore.credentials import RefreshableCredentials
    from botocore.session import get_session

    cfg = load_aws_config()
    name, sess_cfg = pick_sso_session(cfg, args.sso_session)
    allow_login = (args.login or sys.stdin.isatty()) and not args.no_login
    auth = SSOAuth(cfg, name, sess_cfg, allow_login)
    auth.get()  # fail fast (or sign in) before any progress bar is drawn

    def make_connect(account_id):
        def fetch(role):
            rc = auth.call(auth.sso.get_role_credentials, roleName=role, accountId=account_id)["roleCredentials"]
            return {"access_key": rc["accessKeyId"], "secret_key": rc["secretAccessKey"], "token": rc["sessionToken"],
                    "expiry_time": dt.datetime.fromtimestamp(rc["expiration"] / 1000, dt.timezone.utc).isoformat()}

        def connect():
            role = args.role
            try:
                first = fetch(role)
            except ClientError as e:
                if e.response.get("Error", {}).get("Code") == "UnauthorizedException":
                    raise
                roles = [r["roleName"] for r in auth.call(auth.sso.list_account_roles, accountId=account_id,
                                                          maxResults=100).get("roleList", [])]
                role = next((r for r in roles if re.search(r"ReadOnly|SecurityAudit|ViewOnly", r, re.I)), None)
                if not role:
                    raise RuntimeError(f"role {args.role} not assigned (available: {', '.join(roles) or 'none'})")
                first = fetch(role)
            # botocore renews these ~15 minutes before they expire, re-authenticating SSO if needed.
            creds = RefreshableCredentials.create_from_metadata(
                metadata=first, refresh_using=lambda: fetch(role), method="sso-auto-refresh")
            botocore_session = get_session()
            botocore_session._credentials = creds
            return boto3.Session(botocore_session=botocore_session), role
        return connect

    accounts = []
    next_token = None
    while True:
        kw = {"nextToken": next_token} if next_token else {}
        page = auth.call(auth.sso.list_accounts, maxResults=100, **kw)
        accounts += [Account(a["accountId"], a.get("accountName", a["accountId"]), make_connect(a["accountId"]))
                     for a in page.get("accountList", [])]
        next_token = page.get("nextToken")
        if not next_token:
            break
    return accounts, f"SSO session '{name}', role {args.role}", auth


def profile_accounts(args):
    cfg = load_aws_config()
    configured = [s[len("profile "):] if s.startswith("profile ") else s
                  for s in cfg.sections() if s.startswith("profile ") or s == "default"]
    names = configured if args.profiles == "all" else [p.strip() for p in args.profiles.split(",") if p.strip()]

    def make_connect(profile):
        def connect():
            session = boto3.Session(profile_name=profile)
            return session, f"profile {profile}"
        return connect

    accounts = []
    for p in names:
        if p not in configured:
            sys.exit(f"Profile '{p}' is not in ~/.aws/config")
        account_id = cfg[f"profile {p}" if p != "default" else "default"].get("sso_account_id", "?")
        accounts.append(Account(account_id, p, make_connect(p)))
    return accounts, f"{len(names)} configured profiles"


def select_accounts(accounts, include, exclude):
    def match(a, patterns):
        return any(fnmatch.fnmatch(a.name.lower(), p.lower()) or a.id == p for p in patterns)

    if include:
        accounts = [a for a in accounts if match(a, include)]
    if exclude:
        accounts = [a for a in accounts if not match(a, exclude)]
    seen, unique = set(), []
    for a in sorted(accounts, key=lambda a: a.name.lower()):
        key = a.id if a.id != "?" else a.name
        if key not in seen:
            seen.add(key)
            unique.append(a)
    return unique


# --------------------------------------------------------------------------- output

CSV_FIELDS = ["source", "risk", "account_id", "account_name", "region", "service", "resource", "endpoint", "exposure",
              "pq", "pq_evidence", "negotiated", "min_tls", "policy", "notes", "url"]


def finding_row(f: Finding):
    return {
        "risk": f.risk, "account_id": f.account_id, "account_name": f.account_name, "region": f.region,
        "service": f.service, "resource": f.resource, "endpoint": f.endpoint, "exposure": f.exposure,
        "pq": f.pq, "pq_evidence": f.evidence, "negotiated": f.negotiated, "min_tls": f.min_tls,
        "policy": f.policy, "notes": "; ".join(n for n in f.notes if n), "source": f.source, "url": f.url,
    }


def print_findings(findings, min_risk):
    cutoff = RISKS.index(min_risk)
    shown = [f for f in findings if RISKS.index(f.risk) <= cutoff]
    table = Table(title=f"Findings ({len(shown)} of {len(findings)} shown, risk ≥ {min_risk})",
                  box=box.SIMPLE_HEAVY, show_lines=False, header_style="bold")
    for col, kw in [("Risk", {}), ("Account", {}), ("Region", {}), ("Service", {}), ("Resource", {"overflow": "fold"}),
                    ("Endpoint", {"overflow": "fold"}), ("Exposure", {}), ("PQ", {}), ("Min TLS", {}),
                    ("Policy / algorithm", {"overflow": "fold"}), ("Notes", {"overflow": "fold"})]:
        table.add_column(col, **kw)
    for f in shown:
        pq_style = {"yes": "green", "no": "red"}.get(f.pq, "magenta")
        pq_cell = f"[{pq_style}]{f.pq}[/] [dim]({f.evidence})[/]" if f.evidence not in ("", "-") else f"[{pq_style}]{f.pq}[/]"
        table.add_row(f"[{RISK_STYLE[f.risk]}]{f.risk}[/]", f"{f.account_name}\n[dim]{f.account_id}[/]", f.region, f.service, f.resource,
                      f.endpoint, f.exposure, pq_cell, f.min_tls, f.policy, "; ".join(n for n in f.notes if n))
    console.print(table)
    console.print("[dim]Risk: CRITICAL public, no PQ, legacy TLS · HIGH public no PQ (or internal + legacy TLS) · "
                  "MEDIUM internal no PQ, PQ but legacy TLS allowed, RSA/ECC encryption keys, non-PQ CAs · "
                  "UNKNOWN not determinable (no probe) · LOW PQ with TLS 1.2 fallback, classical signing keys/certs · "
                  "OK PQ-only path · N/A hostname with no HTTPS service[/]")


def print_summary(results):
    table = Table(title="Summary per account", box=box.SIMPLE_HEAVY, header_style="bold")
    table.add_column("Account")
    table.add_column("Account ID")
    table.add_column("Items", justify="right")
    for r in RISKS:
        table.add_column(f"[{RISK_STYLE[r]}]{r}[/]", justify="right")
    table.add_column("PQ in transit", justify="right")
    table.add_column("Scan errors", overflow="fold")
    totals = {r: 0 for r in RISKS}
    for res in sorted(results, key=lambda r: r.account.name.lower()):
        if res.fatal:
            table.add_row(res.account.name, res.account.id, "-", *["-"] * len(RISKS), "-", f"[red]{res.fatal}[/]")
            continue
        counts = {r: sum(1 for f in res.findings if f.risk == r) for r in RISKS}
        for r in RISKS:
            totals[r] += counts[r]
        transport = [f for f in res.findings if f.kind == "transport"]
        pq_yes = sum(1 for f in transport if f.pq == "yes")
        pq_txt = f"{pq_yes}/{len(transport)}" if transport else "-"
        errs = "; ".join(res.errors[:3]) + (f" (+{len(res.errors) - 3} more)" if len(res.errors) > 3 else "")
        table.add_row(res.account.name, res.account.id, str(len(res.findings)),
                      *[str(counts[r]) if counts[r] else "[dim]0[/]" for r in RISKS], pq_txt, errs)
    table.add_section()
    table.add_row("[bold]Total[/]", "", str(sum(totals.values())), *[f"[bold]{totals[r]}[/]" for r in RISKS], "", "")
    console.print(table)


def write_csv(path, findings, results):
    with open(path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=CSV_FIELDS)
        w.writeheader()
        for f in findings:
            w.writerow(finding_row(f))
        for res in results:  # coverage gaps, so the CSV is self-describing
            for msg in ([res.fatal] if res.fatal else []) + res.errors:
                w.writerow({"risk": "UNKNOWN", "account_id": res.account.id, "account_name": res.account.name,
                            "service": "(scan error)", "notes": msg})


RISK_LEGEND = [
    ("CRITICAL", "Public endpoint, no post-quantum key exchange, and legacy TLS (1.0/1.1) or plaintext still accepted. "
                 "Classic ELBs (CLB) usually land here: they have no post-quantum TLS policies at all, so the only "
                 "way to get PQ is migrating them to ALB/NLB with an ELBSecurityPolicy-TLS13-*-PQ-* policy."),
    ("HIGH", "Public endpoint or VPN tunnel without post-quantum key exchange, or internal endpoint that also accepts "
             "legacy TLS or has encryption in transit switched off (databases, caches, Kafka)."),
    ("MEDIUM", "Internal endpoint without post-quantum; post-quantum but legacy TLS still accepted; RSA/ECC keys "
               "used for encryption or key agreement (harvest-now-decrypt-later); non-PQ Private CAs."),
    ("UNKNOWN", "Could not be determined: no PQ hint in the policy and the endpoint was not probed (usually in a VPC: "
                "databases, caches and brokers need --probe all from inside the network). Also Client VPN and CloudHSM, "
                "whose key exchange and keys AWS does not expose."),
    ("LOW", "Post-quantum on TLS 1.3, but TLS 1.2 clients fall back to classical key exchange; VPN tunnels where "
            "ML-KEM is optional; classical signing-only keys, certificates and EC2 SSH key pairs."),
    ("OK", "Post-quantum only path (TLS 1.3 minimum, or a required ML-KEM round on a VPN tunnel), or ML-DSA keys/CAs."),
    ("N/A", "Route 53 hostname with no HTTPS service on :443 (does not resolve, closed, or not probed)."),
]


REPO_LEGEND = [
    ("HIGH", "Post-quantum explicitly switched off (curve pinning, TLS capped below 1.3, tlsmlkem=0), a "
             "legacy-TLS policy declared in IaC."),
    ("MEDIUM", "Runtime, base image or IaC TLS policy without ML-KEM; RSA/ECDH encryption in code "
               "(harvest-now-decrypt-later)."),
    ("UNKNOWN", "Version not pinned (floating tag, build argument, custom image) or depends on the exact release."),
    ("LOW", "Classical signatures in code (RSA/ECDSA/JWT); post-quantum only for modern clients."),
    ("OK", "Runtime or policy offers ML-KEM by default, or explicit ML-KEM/ML-DSA usage."),
]


def payload_accounts(results):
    out = []
    for r in sorted(results, key=lambda r: (r.source, r.account.name.lower())):
        if r.source == "github":
            for repo in sorted(r.repos, key=lambda x: x["name"].lower()):
                out.append({"id": r.account.id, "name": repo["name"], "role": "", "fatal": repo["error"],
                            "errors": [], "source": "github"})
            if r.fatal:
                out.append({"id": r.account.id, "name": r.account.name, "role": "", "fatal": r.fatal,
                            "errors": [], "source": "github"})
        else:
            out.append({"id": r.account.id, "name": r.account.name, "role": r.role or r.account.role,
                        "fatal": r.fatal, "errors": r.errors, "source": "aws"})
    return out


def report_payload(findings, results, meta):
    return {
        "meta": {**meta, "risks": RISKS, "fields": CSV_FIELDS, "legend": RISK_LEGEND, "repo_legend": REPO_LEGEND},
        "accounts": payload_accounts(results),
        "findings": [finding_row(f) for f in findings],
    }


def write_json(path, payload):
    with open(path, "w") as fh:
        json.dump(payload, fh, indent=2, default=str)


def write_html(path, payload):
    template_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "report_template.html")
    with open(template_path) as fh:
        template = fh.read()
    data = json.dumps(payload, default=str).replace("</", "<\\/")  # never close the <script> early
    with open(path, "w") as fh:
        fh.write(template.replace("__DATA__", data))


# --------------------------------------------------------------------------- main

def parse_args():
    p = argparse.ArgumentParser(description="Assess post-quantum cryptography readiness across AWS accounts.",
                                formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__.split("Examples:")[1])
    auth = p.add_argument_group("authentication")
    auth.add_argument("--sso-session", help="sso-session name from ~/.aws/config (default: the only one configured)")
    auth.add_argument("--role", default="ReadOnlyAccess",
                      help="permission set to use in each account (default: ReadOnlyAccess; falls back to "
                           "another ReadOnly/SecurityAudit/ViewOnly role if missing)")
    auth.add_argument("--login", action="store_true",
                      help="allow `aws sso login` when the session expires even if stdin is not a terminal "
                           "(from a terminal this is the default)")
    auth.add_argument("--no-login", action="store_true",
                      help="never open a browser to sign in: fail instead when the SSO session expires")
    auth.add_argument("--profiles", help="use configured profiles instead of SSO discovery: comma list or 'all'")
    scope = p.add_argument_group("scope")
    scope.add_argument("--accounts", help="only these accounts: comma list of IDs or name globs (e.g. 'prod-*,shared-services')")
    scope.add_argument("--exclude", help="skip these accounts: comma list of IDs or name globs")
    scope.add_argument("--regions", help="comma list of regions (default: every region enabled in each account)")
    scope.add_argument("--probe", choices=["public", "all", "none"], default="public",
                       help="live TLS handshake: public endpoints (default), all (incl. internal, needs network "
                            "reachability), or none (configuration only)")
    scope.add_argument("--skip-route53", action="store_true",
                       help="do not enumerate and probe Route 53 hosted zone records")
    scope.add_argument("--openssl", help="path to an OpenSSL >= 3.5 binary (default: auto-detect)")
    gh = p.add_argument_group("github repositories (static analysis, needs the gh CLI)")
    gh.add_argument("--github-org", metavar="ORG", help="also scan the repositories of these GitHub orgs (comma list)")
    gh.add_argument("--repos", help="only repositories whose name matches these globs (comma list)")
    gh.add_argument("--include-archived", action="store_true", help="also scan archived repositories")
    gh.add_argument("--include-forks", action="store_true", help="also scan forks")
    gh.add_argument("--repo-cache", default="~/.cache/aws-pq-assessment/repos",
                    help="where shallow clones are kept and updated between runs (default: %(default)s)")
    gh.add_argument("--repo-workers", type=int, default=6, help="repositories cloned/scanned in parallel (default 6)")
    gh.add_argument("--skip-aws", action="store_true", help="only scan GitHub, not AWS")
    out = p.add_argument_group("output")
    out.add_argument("--csv", metavar="PATH", help="also write every finding to this CSV file")
    out.add_argument("--html", metavar="PATH",
                     help="write an interactive HTML report (filter, sort, export filtered rows to CSV/JSON)")
    out.add_argument("--json", metavar="PATH", help="write every finding, account and scan error as JSON")
    out.add_argument("--from-json", metavar="PATH",
                     help="do not scan: rebuild --html/--csv/--json from JSON files written earlier with --json; "
                          "comma list to merge runs (e.g. an AWS run and a GitHub run)")
    out.add_argument("--min-risk", choices=RISKS, default="OK",
                     help="only show findings at or above this risk in the table (CSV always has everything)")
    out.add_argument("--sensitive-accounts", metavar="REGEX",
                     help="raise risk one level for accounts whose name matches (e.g. 'prod|pci')")
    perf = p.add_argument_group("performance")
    perf.add_argument("--workers", type=int, default=6, help="accounts assessed in parallel (default 6)")
    perf.add_argument("--region-workers", type=int, default=6,
                      help="parallel API calls/probes inside each account (default 6)")
    args = p.parse_args()
    args.regions = [r.strip() for r in args.regions.split(",")] if args.regions else None
    args.accounts = [a.strip() for a in args.accounts.split(",")] if args.accounts else None
    args.exclude = [a.strip() for a in args.exclude.split(",")] if args.exclude else None
    args.github_org = [o.strip() for o in args.github_org.split(",") if o.strip()] if args.github_org else []
    args.repos = [r.strip() for r in args.repos.split(",")] if args.repos else None
    if args.skip_aws and not args.github_org:
        p.error("--skip-aws needs --github-org")
    return args


def rebuild_from_json(args):
    """Rebuild reports from one or more --json files, merging them (e.g. an AWS run and a GitHub run)."""
    payload = None
    for path in [p.strip() for p in args.from_json.split(",") if p.strip()]:
        with open(path) as fh:
            part = json.load(fh)
        for row in part["findings"]:  # files written before the GitHub scanner existed
            row.setdefault("source", "aws")
            row.setdefault("url", "")
        for acct in part["accounts"]:
            acct.setdefault("source", "aws")
        if payload is None:
            payload = part
            continue
        payload["findings"] += part["findings"]
        payload["accounts"] += part["accounts"]
        for key in ("probing", "regions", "auth"):
            if part["meta"].get(key) and not payload["meta"].get(key):
                payload["meta"][key] = part["meta"][key]
    aws_n = sum(1 for a in payload["accounts"] if a["source"] == "aws")
    repo_n = sum(1 for a in payload["accounts"] if a["source"] == "github")
    payload["meta"].update({"risks": RISKS, "fields": CSV_FIELDS, "legend": RISK_LEGEND, "repo_legend": REPO_LEGEND,
                            "scope": " · ".join(x for x in [f"{aws_n} AWS accounts" if aws_n else "",
                                                            f"{repo_n} GitHub repositories" if repo_n else ""] if x)})
    payload["findings"].sort(key=lambda r: (RISKS.index(r["risk"]), r["account_name"].lower(), r["service"], r["resource"]))
    if not (args.html or args.csv or args.json):
        sys.exit("--from-json needs --html, --csv and/or --json")
    if args.html:
        write_html(args.html, payload)
        console.print(f"HTML report written to [bold]{os.path.abspath(args.html)}[/]")
    if args.json:
        write_json(args.json, payload)
        console.print(f"JSON written to [bold]{os.path.abspath(args.json)}[/]")
    if args.csv:
        with open(args.csv, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=CSV_FIELDS, extrasaction="ignore")
            w.writeheader()
            w.writerows(payload["findings"])
        console.print(f"CSV written to [bold]{os.path.abspath(args.csv)}[/]")


def main():
    args = parse_args()
    raise_open_files_limit()
    if args.from_json:
        return rebuild_from_json(args)
    sensitive = re.compile(args.sensitive_accounts, re.I) if args.sensitive_accounts else None

    accounts, auth_desc, sso_auth = [], "", None
    if not args.skip_aws:
        if args.profiles:
            accounts, auth_desc = profile_accounts(args)
        else:
            accounts, auth_desc, sso_auth = sso_accounts(args)
        accounts = select_accounts(accounts, args.accounts, args.exclude)
        if not accounts and not args.github_org:
            sys.exit("No accounts matched.")

    org_repos = {}
    if args.github_org:
        if not shutil.which("gh"):
            sys.exit("--github-org needs the GitHub CLI (brew install gh; gh auth login)")
        from repo_scanner import list_repos
        for org in args.github_org:
            try:
                org_repos[org] = list_repos(org, args.repos, args.include_archived, args.include_forks)
            except Exception as e:  # noqa: BLE001
                org_repos[org] = f"listing repositories failed: {short_err(e)}"
    repo_count = sum(len(r) for r in org_repos.values() if isinstance(r, list))

    prober, probe_desc = None, "disabled (configuration only)"
    if accounts and args.probe != "none":
        path, version = find_openssl(args.openssl)
        if path:
            prober = Prober(path)
            probe_desc = f"{args.probe} endpoints via {version}"
        else:
            probe_desc = "[yellow]disabled: no OpenSSL >= 3.5 found (brew install openssl@3 or --openssl PATH)[/]"

    intro = []
    if accounts:
        intro.append(
            "This scan signs in to each AWS account through your SSO session with a read-only role. It lists every "
            "place AWS terminates TLS or SSH for you (CloudFront, load balancers, API Gateway, Transfer Family, "
            "OpenSearch), every hostname in your Route 53 hosted zones, and every asymmetric key or certificate in "
            "KMS, ACM and Private CA. Public endpoints get a live TLS handshake offering the hybrid X25519MLKEM768 "
            "key exchange, to confirm what they actually negotiate.")
    if org_repos:
        intro.append(
            f"It {'also ' if accounts else ''}shallow-clones the repositories of the GitHub org"
            f"{'s' if len(org_repos) > 1 else ''} {', '.join(org_repos)} into a local cache (read-only: nothing "
            "from them is executed) and statically checks runtimes, base images, TLS settings, IaC policies and "
            "cryptography in the code.")
    intro.append("Each item is classified as public or internal, PQ or not, and given a risk level. "
                 "Nothing is changed in any account or repository.")
    console.print("\n[bold]Post-quantum cryptography assessment[/]\n" + " ".join(intro) + "\n")
    target = []
    if accounts:
        target.append(f"[bold]{len(accounts)}[/] AWS accounts ({auth_desc}; regions: "
                      f"{', '.join(args.regions) if args.regions else 'all enabled per account'}; "
                      f"live probing: {probe_desc})")
    if org_repos:
        target.append(f"[bold]{repo_count}[/] GitHub repositories in {', '.join(org_repos)}")
    console.print("Targeting " + " and ".join(target) + "\n")

    labels = [a.name for a in accounts] + [f"github:{o}" for o in org_repos]
    name_width = max(len(x) for x in labels)
    progress = Progress(
        TextColumn(f"{{task.description:<{name_width}}}"),
        BarColumn(bar_width=30),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
        TextColumn("{task.fields[status]}"),
        console=console,
    )
    results = []
    UI["progress"] = progress
    with progress:
        tasks = {a.id + a.name: progress.add_task(a.name, total=None, status="[dim]authenticating[/]")
                 for a in accounts}
        org_tasks = {o: progress.add_task(f"github:{o}", total=None, status="[dim]queued[/]") for o in org_repos}

        # Authenticate every account first so role/permission problems show up before scanning. Credentials
        # then renew themselves (re-authenticating SSO if needed), so long scans do not fail halfway through.
        def authenticate(a):
            try:
                a.session, a.role = a.connect()
                progress.update(tasks[a.id + a.name], status="[dim]queued[/]")
            except Exception as e:  # noqa: BLE001
                a.auth_error = f"auth: {short_err(e)}"
        with ThreadPoolExecutor(8) as pool:
            list(pool.map(authenticate, accounts))

        with ThreadPoolExecutor(args.workers + len(org_repos)) as pool:
            futs = [pool.submit(assess_account, a, args, prober, progress, tasks[a.id + a.name], sensitive)
                    for a in accounts]
            futs += [pool.submit(assess_github_org, o, r, args, progress, org_tasks[o], sensitive)
                     for o, r in org_repos.items()]
            for fut in as_completed(futs):
                results.append(fut.result())

    UI["progress"] = None
    if sso_auth and sso_auth.logins:
        console.print(f"[dim]Signed in to SSO again {sso_auth.logins} time(s) during the scan.[/]")
    findings = [f for r in results for f in r.findings]
    findings.sort(key=lambda f: (RISKS.index(f.risk), f.account_name.lower(), f.service, f.resource, f.endpoint))
    console.print()
    print_findings(findings, args.min_risk)
    print_summary(results)
    if args.csv:
        write_csv(args.csv, findings, results)
        console.print(f"CSV written to [bold]{os.path.abspath(args.csv)}[/] ({len(findings)} findings)")
    if args.html or args.json:
        payload = report_payload(findings, results, {
            "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "regions": ", ".join(args.regions) if args.regions else "all enabled per account",
            "probing": re.sub(r"\[/?[^\]]*\]", "", probe_desc),
            "auth": auth_desc,
            "scope": " · ".join(x for x in [f"{len(accounts)} AWS accounts" if accounts else "",
                                            f"{repo_count} GitHub repositories" if org_repos else ""] if x),
        })
        if args.json:
            write_json(args.json, payload)
            console.print(f"JSON written to [bold]{os.path.abspath(args.json)}[/]")
        if args.html:
            write_html(args.html, payload)
            console.print(f"HTML report written to [bold]{os.path.abspath(args.html)}[/]")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        console.print("\n[red]Interrupted.[/]")
        os._exit(130)
