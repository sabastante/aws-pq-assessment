"""Static post-quantum readiness checks for GitHub repositories.

Repositories are shallow-cloned with the gh CLI and only read: no code, hook, build step or
Git LFS download from a repository is ever run.

What is checked (one finding per file and line):
  * runtimes that decide whether TLS offers hybrid ML-KEM: Go, Node.js and Java versions,
    Dockerfile base images (their OS decides the OpenSSL version), Lambda runtimes
  * AWS TLS policies declared in Terraform / CloudFormation
  * settings that switch post-quantum off: curve pinning, TLS capped below 1.3, tlsmlkem=0
  * classical public-key cryptography in code (RSA/ECDH encryption, RSA/ECDSA signing, JWT)
  * explicit ML-KEM / ML-DSA usage

The version -> post-quantum mappings live in the *_rule functions and OS_RULES below. They reflect
upstream defaults as of late 2026; verify a runtime with `openssl version`, `node -p
process.versions.openssl` or `go version` inside the deployed image when it matters.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import subprocess
from dataclasses import dataclass, field

SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", ".terraform", "target", ".venv", "venv",
             "__pycache__", ".next", "Pods", "coverage", ".gradle", ".idea", "bower_components"}
MAX_FILE_BYTES = 1_000_000
CODE_EXT = {".go", ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".java", ".kt", ".kts", ".scala",
            ".groovy", ".rb", ".php", ".cs", ".rs", ".swift"}
CONFIG_EXT = {".tf", ".hcl", ".yml", ".yaml", ".json", ".conf", ".cnf", ".toml", ".xml", ".gradle",
              ".properties", ".env", ".sh", ".ini", ".template", ".tpl"}
NAMED_FILES = {"go.mod", "package.json", ".nvmrc", ".node-version", "pom.xml", "nginx.conf", "openssl.cnf",
               "Package.swift", "AndroidManifest.xml"}
LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "go.sum", "poetry.lock", "Pipfile.lock",
             "composer.lock", "Cargo.lock", "Gemfile.lock"}

PQ_RISK = {"yes": "OK", "no": "MEDIUM", "unknown": "UNKNOWN"}
NODE_LTS = {"hydrogen": 18, "iron": 20, "jod": 22, "krypton": 24}


@dataclass
class RepoFinding:
    repo: str
    path: str
    line: int
    service: str
    pq: str
    risk: str
    detail: str
    snippet: str = ""
    notes: list = field(default_factory=list)


# --------------------------------------------------------------------------- version rules

def go_rule(version):
    if version >= (1, 24):
        return "yes", f"Go {version[0]}.{version[1]}: crypto/tls offers X25519MLKEM768 by default"
    return "no", f"Go {version[0]}.{version[1]}: crypto/tls has no ML-KEM before Go 1.24; upgrade"


def node_rule(major):
    if major >= 24:
        return "yes", f"Node {major}: bundled OpenSSL 3.5 offers X25519MLKEM768 (verify process.versions.openssl)"
    if major >= 22:
        return "unknown", f"Node {major}: depends on the exact release's bundled OpenSSL; verify process.versions.openssl >= 3.5"
    return "no", f"Node {major}: bundled OpenSSL < 3.5, no ML-KEM; upgrade to Node >= 24"


def java_rule(major):
    if major >= 26:
        return "unknown", f"Java {major}: check whether JSSE enables hybrid ML-KEM named groups"
    return "no", f"Java {major}: JSSE offers no hybrid ML-KEM key exchange by default"


# (regex on the lowercase image reference, pq, explanation). First match wins.
OS_RULES = [
    (r"trixie|debian-?13", "yes", "Debian 13 (trixie): OpenSSL 3.5"),
    (r"bookworm|debian-?12", "no", "Debian 12 (bookworm): OpenSSL 3.0, no ML-KEM"),
    (r"bullseye|buster|stretch|debian-?1[01]\b", "no", "Debian <= 11: OpenSSL <= 1.1.1"),
    (r"amazonlinux|al2023|\bal2\b|lambda/(python|ruby|dotnet)", "no", "Amazon Linux: OpenSSL < 3.5, no ML-KEM"),
    (r"\bubi[789]|rockylinux:[89]|almalinux:[89]|centos", "no", "RHEL 8/9 family: OpenSSL < 3.5"),
    (r"jammy|noble|focal|ubuntu:(1\d|2[0-4])\.", "no", "Ubuntu <= 24.04: OpenSSL 3.0, no ML-KEM"),
    (r"ubuntu:(25\.10|2[6-9]\.)", "yes", "Ubuntu >= 25.10: OpenSSL 3.5"),
]


def alpine_rule(ref):
    m = re.search(r"alpine:?(\d+)\.(\d+)", ref)
    if m:
        v = (int(m.group(1)), int(m.group(2)))
        if v >= (3, 22):
            return "yes", f"Alpine {v[0]}.{v[1]}: OpenSSL 3.5"
        return "no", f"Alpine {v[0]}.{v[1]}: OpenSSL < 3.5, no ML-KEM; use alpine3.22+"
    if "alpine" in ref:
        return "unknown", "floating 'alpine' tag: pin alpine3.22+ to guarantee OpenSSL 3.5"
    return None


def classify_image(ref):
    """Return (service, pq, detail) tuples for one FROM image reference."""
    if "$" in ref:
        return [("Base image", "unknown", f"{ref}: image set by a build argument")]
    low = ref.split("@")[0].lower()
    last = low.split("/")[-1]
    name, _, tag = last.partition(":")
    tag = tag or "latest"

    if name == "golang":
        m = re.match(r"(\d+)\.(\d+)", tag)
        if m:
            pq, d = go_rule((int(m.group(1)), int(m.group(2))))
            return [("Go toolchain", pq, f"{ref}: {d}")]
        return [("Go toolchain", "unknown", f"{ref}: Go version not pinned")]

    node = re.search(r"(?:^node:|lambda/nodejs:|distroless/nodejs)(\d+)", low) or \
        (re.match(r"(\d+)", tag) if name == "node" else None)
    if node or name == "node":
        if node:
            pq, d = node_rule(int(node.group(1)))
            return [("Node runtime", pq, f"{ref}: {d}")]
        lts = NODE_LTS.get(tag.replace("lts-", "").split("-")[0])
        if lts:
            pq, d = node_rule(lts)
            return [("Node runtime", pq, f"{ref}: {d}")]
        return [("Node runtime", "unknown", f"{ref}: Node version not pinned")]

    java_image = re.search(r"temurin|corretto|openjdk|jdk|jre|semeru|sapmachine|lambda/java|distroless/java", low) \
        or name in ("maven", "gradle")
    if java_image:
        m = (re.search(r"(?:temurin|corretto|openjdk|jdk|jre|java|semeru|sapmachine)[-:]?(\d{1,2})\b", low)
             or re.match(r"(\d{1,2})(?:[.\-u]|$)", tag))
        if m:
            pq, d = java_rule(int(m.group(1)))
            return [("Java runtime", pq, f"{ref}: {d}")]
        return [("Java runtime", "unknown", f"{ref}: Java version not pinned")]

    if "distroless" in low and re.search(r"distroless/(static|base|cc)", low):
        return []  # statically linked binary: its own TLS stack decides (see the Go/Rust findings)
    if "lambda/provided" in low:
        return [("Base image", "unknown", f"{ref}: custom runtime, the binary's TLS stack decides")]

    alpine = alpine_rule(low)
    if alpine:
        return [("Base image OS", alpine[0], f"{ref}: {alpine[1]}")]
    for pattern, pq, why in OS_RULES:
        if re.search(pattern, low):
            return [("Base image OS", pq, f"{ref}: {why}")]
    if name in ("python", "ruby", "php", "nginx", "httpd", "debian", "ubuntu", "aspnet", "runtime", "sdk",
                "runtime-deps", "perl", "haproxy", "envoy", "caddy", "traefik"):
        return [("Base image OS", "unknown", f"{ref}: tag does not pin the OS release (OpenSSL version unknown)")]
    if name == "scratch":
        return []
    return [("Base image OS", "unknown", f"{ref}: custom image, check its OpenSSL version")]


# --------------------------------------------------------------------------- pattern rules

TLS_POLICY_RE = re.compile(
    r"""(?P<key>ssl_policy|SslPolicy|minimum_protocol_version|MinimumProtocolVersion|security_policy|SecurityPolicy|"""
    r"""tls_security_policy|TLSSecurityPolicy)\s*[=:]\s*["']?(?P<val>(?:ELBSecurityPolicy|TLS_|TLSv|SSLv3|SecurityPolicy_|Policy-Min)[A-Za-z0-9_.\-]*)""")
LEGACY_CF = {"SSLv3", "TLSv1", "TLSv1_2016", "TLSv1.1_2016"}
LAMBDA_RUNTIME_RE = re.compile(r"""\b[Rr]untime["']?\s*[:=]\s*["']?(nodejs(\d+)\.x|python3\.\d+|java(\d+)|provided\.al2023|provided\.al2|provided|ruby3\.\d+|dotnet\d+)\b""")
CDK_RUNTIME_RE = re.compile(r"Runtime\.(NODEJS_(\d+)_X|PYTHON_3_\d+|JAVA_(\d+)(?:_CORRETTO)?|PROVIDED_AL2023|PROVIDED_AL2|RUBY_3_\d+|DOTNET_\d+)")

ENCRYPTION_PATTERNS = [
    r"\bpublicEncrypt\s*\(", r"RSA_PKCS1_OAEP_PADDING", r"\bPKCS1_OAEP\b", r"padding\.OAEP\s*\(",
    r"\brsa\.Encrypt(?:OAEP|PKCS1v15)\s*\(", r"Cipher\.getInstance\(\s*\"RSA", r"\bcreateECDH\s*\(",
    r"\becdh\.(?:P256|P384|P521|X25519)\s*\(\)", r"RSAES_OAEP_SHA_(?:1|256)", r"\bRSAEncryptionPadding\b",
    r"\bECDiffieHellman\b", r"\bX25519PrivateKey\.generate\s*\(",
]
SIGNING_PATTERNS = [
    r"jwt\.SigningMethod(?:RS|ES|PS)\d{3}", r"\b(?:rsa|ecdsa|ed25519)\.GenerateKey\s*\(",
    r"generateKeyPair(?:Sync)?\s*\(\s*['\"](?:rsa|rsa-pss|ec|ed25519)['\"]",
    r"KeyPairGenerator\.getInstance\(\s*\"(?:RSA|EC|Ed25519)\"", r"\b(?:rsa|ec|ed25519)\.generate_private_key\s*\(",
    r"\bRSA\.generate\s*\(", r"RSASSA_(?:PKCS1_V1_5|PSS)_SHA_\d+", r"\bECDSA_SHA_\d+",
]
JWT_ALG_RE = re.compile(r"""['"](?:RS|ES|PS)(?:256|384|512)['"]""")
PQ_POSITIVE_RE = re.compile(r"X25519MLKEM768|SecP256r1MLKEM768|\bML[-_]?KEM\b|\bmlkem\d*\b|\bML[-_]?DSA\b|\bKyber\d*\b", re.I)
ENC_RE = re.compile("|".join(ENCRYPTION_PATTERNS))
SIGN_RE = re.compile("|".join(SIGNING_PATTERNS))


def line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def line_text(text, pos):
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    return text[start:end if end != -1 else None]


class RepoScan:
    def __init__(self, repo):
        self.repo = repo
        self.findings = []
        self._seen = set()

    def add(self, path, line, service, pq, detail, snippet="", risk=None, notes=()):
        key = (path, line, service, detail)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(RepoFinding(self.repo, path, line, service, pq, risk or PQ_RISK[pq], detail,
                                         snippet.strip()[:160], [n for n in notes if n]))

    # ----------------------------------------------------------------- per-file checks
    def check(self, rel, fn, ext, text):
        is_code = ext in CODE_EXT
        if fn == "go.mod":
            self._go_mod(rel, text)
        if fn.startswith("Dockerfile") or fn.endswith(".dockerfile") or fn == "Containerfile":
            self._dockerfile(rel, text)
        if fn == "package.json":
            self._package_json(rel, text)
        if fn in (".nvmrc", ".node-version"):
            self._nvmrc(rel, text)
        if fn == "pom.xml" or fn.startswith("build.gradle"):
            self._java_build(rel, text)
        if ext in (".tf", ".hcl", ".yml", ".yaml", ".json", ".template"):
            self._iac(rel, text)
        if ext in (".ts", ".js", ".py", ".java", ".kt", ".cs", ".go"):
            self._cdk_runtime(rel, text)
        self._tls_disablers(rel, fn, ext, text)
        if is_code or ext in (".conf", ".cnf", ".yml", ".yaml", ".tf", ".properties"):
            for m in PQ_POSITIVE_RE.finditer(text):
                lt = line_text(text, m.start())
                if re.search(r"tlsmlkem\s*=\s*0", lt):
                    continue
                self.add(rel, line_of(text, m.start()), "Explicit PQ algorithm", "yes",
                         f"References {m.group(0)}", lt)
                break
        if is_code:
            self._classical_crypto(rel, text)

    def _go_mod(self, rel, text):
        versions = []
        for m in re.finditer(r"^\s*(?:go|toolchain\s+go)\s*(\d+)\.(\d+)", text, re.M):
            versions.append(((int(m.group(1)), int(m.group(2))), m.start()))
        if versions:
            version, pos = max(versions)
            pq, d = go_rule(version)
            self.add(rel, line_of(text, pos), "Go version", pq, d, line_text(text, pos),
                     notes=["go.mod sets the minimum; the build image's Go version is what ships"])

    def _dockerfile(self, rel, text):
        stages = set()
        for m in re.finditer(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", text, re.M | re.I):
            ref, alias = m.group(1), m.group(2)
            if ref.lower() in stages:
                continue
            if alias:
                stages.add(alias.lower())
            for service, pq, detail in classify_image(ref):
                self.add(rel, line_of(text, m.start()), service, pq, detail, m.group(0))
        for m in re.finditer(r"GODEBUG[^\n]*tlsmlkem\s*=\s*0", text):
            self.add(rel, line_of(text, m.start()), "PQ disabled in TLS config", "no",
                     "GODEBUG tlsmlkem=0 turns off ML-KEM in Go", line_text(text, m.start()), risk="HIGH")

    def _package_json(self, rel, text):
        try:
            engines = (json.loads(text).get("engines") or {}).get("node")
        except (ValueError, AttributeError):
            return
        m = re.search(r"(\d+)", str(engines or ""))
        if m:
            pq, d = node_rule(int(m.group(1)))
            pos = text.find('"engines"')
            self.add(rel, line_of(text, max(pos, 0)), "Node runtime", pq, d, f'"node": "{engines}"',
                     notes=["engines.node is a constraint; the deployed Node version is what ships"])

    def _nvmrc(self, rel, text):
        v = text.strip().lower().lstrip("v")
        lts = NODE_LTS.get(v.replace("lts/", ""))
        m = re.match(r"(\d+)", v)
        major = int(m.group(1)) if m else lts
        if major:
            pq, d = node_rule(major)
            self.add(rel, 1, "Node runtime", pq, d, text.strip())

    def _java_build(self, rel, text):
        pats = [r"<java\.version>\s*(?:1\.)?(\d+)", r"<maven\.compiler\.(?:release|source|target)>\s*(?:1\.)?(\d+)",
                r"<release>\s*(\d+)\s*</release>", r"JavaLanguageVersion\.of\(\s*(\d+)", r"JavaVersion\.VERSION_(?:1_)?(\d+)",
                r"jvmTarget\s*[=:]\s*['\"]?(?:1\.)?(\d+)", r"sourceCompatibility\s*=\s*['\"]?(?:1\.)?(\d+)"]
        for p in pats:
            m = re.search(p, text)
            if m:
                pq, d = java_rule(int(m.group(1)))
                self.add(rel, line_of(text, m.start()), "Java runtime", pq, d, line_text(text, m.start()),
                         notes=["build target; the runtime JDK is what ships"])
                return

    def _iac(self, rel, text):
        for m in LAMBDA_RUNTIME_RE.finditer(text):
            self._lambda(rel, text, m.start(), m.group(1))
        for m in TLS_POLICY_RE.finditer(text):
            key, val = m.group("key").lower(), m.group("val")
            pos, lt = m.start(), line_text(text, m.start())
            line = line_of(text, pos)
            if key in ("ssl_policy", "sslpolicy"):
                pq = "yes" if re.search(r"(^|[-_])PQ([-_]|$)", val, re.I) else "no"
                legacy = re.fullmatch(r"ELBSecurityPolicy-(2016-08|2015-05|TLS-1-0-2015-04|TLS-1-1-2017-01|FS-2018-06|FS-1-1-2019-08)", val)
                risk = "HIGH" if pq == "no" and legacy else None
                why = "ELB listener policy with ML-KEM" if pq == "yes" else \
                    "ELB listener policy without ML-KEM; use an ELBSecurityPolicy-TLS13-*-PQ-* policy"
                self.add(rel, line, "IaC TLS policy", pq, f"{val}: {why}", lt, risk=risk)
            elif key in ("minimum_protocol_version", "minimumprotocolversion"):
                risk = "MEDIUM" if val in LEGACY_CF else ("OK" if val.startswith("TLSv1.3") else "LOW")
                self.add(rel, line, "IaC TLS policy", "yes",
                         f"{val}: CloudFront offers ML-KEM on TLS 1.3" + (", but still accepts legacy TLS" if risk == "MEDIUM" else ""),
                         lt, risk=risk)
            elif key in ("security_policy", "securitypolicy"):
                pq = "yes" if re.search(r"(^|[-_])PQ([-_]|$)", val, re.I) else "no"
                risk = "HIGH" if val == "TLS_1_0" else None
                self.add(rel, line, "IaC TLS policy", pq,
                         f"{val}: API Gateway policy " + ("with ML-KEM" if pq == "yes" else "without ML-KEM"), lt, risk=risk)
            else:
                self.add(rel, line, "IaC TLS policy", "unknown", f"{val}: OpenSearch TLS policy", lt)

    def _lambda(self, rel, text, pos, runtime):
        lt = line_text(text, pos)
        node = re.match(r"nodejs(\d+)", runtime)
        java = re.match(r"java(\d+)", runtime)
        if node:
            pq, d = node_rule(int(node.group(1)))
        elif java:
            pq, d = java_rule(int(java.group(1)))
        elif runtime.startswith(("python", "ruby", "dotnet")):
            pq, d = "no", "Amazon Linux runtime: system OpenSSL < 3.5, no ML-KEM"
        else:
            pq, d = "unknown", "custom runtime: the bundled binary's TLS stack decides"
        self.add(rel, line_of(text, pos), "Lambda runtime", pq, f"{runtime}: {d}", lt)

    def _cdk_runtime(self, rel, text):
        for m in CDK_RUNTIME_RE.finditer(text):
            token = m.group(1)
            runtime = (f"nodejs{m.group(2)}.x" if m.group(2) else f"java{m.group(3)}" if m.group(3)
                       else token.lower().replace("_", "."))
            self._lambda(rel, text, m.start(), runtime)

    def _tls_disablers(self, rel, fn, ext, text):
        def flag(pos, detail):
            self.add(rel, line_of(text, pos), "PQ disabled in TLS config", "no", detail, line_text(text, pos), risk="HIGH")

        for m in re.finditer(r"tlsmlkem\s*=\s*0", text):
            flag(m.start(), "tlsmlkem=0 turns off ML-KEM in Go's crypto/tls")
        if ext == ".go":
            for m in re.finditer(r"CurvePreferences\s*[:=]", text):
                if not re.search(r"MLKEM", text[m.start():m.start() + 400], re.I):
                    flag(m.start(), "CurvePreferences pins classical curves, which removes X25519MLKEM768")
            for m in re.finditer(r"MaxVersion\s*[:=]\s*tls\.VersionTLS1[012]\b", text):
                flag(m.start(), "TLS capped below 1.3: ML-KEM needs TLS 1.3")
        if ext in (".js", ".mjs", ".cjs", ".ts", ".tsx"):
            for m in re.finditer(r"ecdhCurve\s*:\s*['\"`]([^'\"`]+)", text):
                if "mlkem" not in m.group(1).lower():
                    flag(m.start(), "ecdhCurve pins classical curves, which removes X25519MLKEM768")
            for m in re.finditer(r"maxVersion\s*:\s*['\"`]TLSv1(?:\.[012])?['\"`]", text):
                flag(m.start(), "TLS capped below 1.3: ML-KEM needs TLS 1.3")
        if ext == ".py":
            for m in re.finditer(r"maximum_version\s*=\s*ssl\.TLSVersion\.TLSv1(?:_[012])?\b", text):
                flag(m.start(), "TLS capped below 1.3: ML-KEM needs TLS 1.3")
            for m in re.finditer(r"\.set_ecdh_curve\s*\(", text):
                flag(m.start(), "set_ecdh_curve pins a classical curve")
        if ext in (".java", ".kt", ".properties", ".conf", ".yml", ".yaml", ".sh") or fn.startswith("Dockerfile"):
            for m in re.finditer(r"jdk\.tls\.namedGroups\s*[=:]?\s*([^\n]*)", text):
                if "mlkem" not in m.group(1).lower():
                    flag(m.start(), "jdk.tls.namedGroups restricts TLS to classical groups")
        if ext in (".conf", ".template", ".tpl") or "nginx" in fn:
            for m in re.finditer(r"\bssl_ecdh_curve\s+([^;]+);", text):
                if "mlkem" not in m.group(1).lower():
                    flag(m.start(), "nginx ssl_ecdh_curve pins classical curves, which removes X25519MLKEM768")
            for m in re.finditer(r"\bssl_protocols\s+([^;]+);", text):
                if "TLSv1.3" not in m.group(1):
                    flag(m.start(), "nginx ssl_protocols without TLSv1.3: no ML-KEM possible")
        if ext in (".cnf", ".conf"):
            for m in re.finditer(r"^\s*(?:Groups|Curves)\s*=\s*(.+)$", text, re.M):
                if "mlkem" not in m.group(1).lower():
                    flag(m.start(), "OpenSSL Groups/Curves setting without an ML-KEM group")

    def _classical_crypto(self, rel, text):
        enc = list(ENC_RE.finditer(text))
        if enc:
            self.add(rel, line_of(text, enc[0].start()), "Classical encryption in code", "no",
                     f"RSA/ECDH encryption or key agreement ({len(enc)} use{'s' if len(enc) > 1 else ''} in file): "
                     f"data protected this way is exposed to harvest-now-decrypt-later",
                     line_text(text, enc[0].start()))
        sign = list(SIGN_RE.finditer(text))
        sign += [m for m in JWT_ALG_RE.finditer(text)
                 if re.search(r"alg|jwt|sign|token", line_text(text, m.start()), re.I)]
        if sign:
            first = min(sign, key=lambda m: m.start())
            self.add(rel, line_of(text, first.start()), "Classical signatures in code", "no",
                     f"RSA/ECDSA/EdDSA keys or JWT signing ({len(sign)} use{'s' if len(sign) > 1 else ''} in file)",
                     line_text(text, first.start()), risk="LOW")


def scan_repo(root, repo):
    """Walk a checked-out repository and return its RepoFindings."""
    sc = RepoScan(repo)
    apple = android = False
    for dirpath, dirnames, filenames in os.walk(root):
        if any(d.endswith(".xcodeproj") for d in dirnames):
            apple = True
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.endswith((".xcassets", ".xcodeproj"))]
        for fn in filenames:
            ext = os.path.splitext(fn)[1].lower()
            if fn == "Package.swift":
                apple = True
            if fn == "AndroidManifest.xml":
                android = True
            relevant = (fn in NAMED_FILES or fn.startswith("Dockerfile") or fn.endswith(".dockerfile")
                        or fn == "Containerfile" or fn.startswith("build.gradle")
                        or ext in CODE_EXT or ext in CONFIG_EXT)
            if not relevant or fn in LOCKFILES:
                continue
            path = os.path.join(dirpath, fn)
            try:
                if os.path.islink(path) or os.path.getsize(path) > MAX_FILE_BYTES:
                    continue
                with open(path, "rb") as fh:
                    raw = fh.read()
            except OSError:
                continue
            if b"\x00" in raw[:2048]:
                continue
            sc.check(os.path.relpath(path, root), fn, ext, raw.decode("utf-8", errors="replace"))
    if apple:
        sc.add("", 0, "Apple client (URLSession)", "yes",
               "iOS/macOS 26+ negotiate hybrid ML-KEM in URLSession/Network.framework by default; older OS versions do not",
               risk="LOW", notes=["depends on the user's device OS version"])
    if android:
        sc.add("", 0, "Android client", "unknown",
               "Depends on the Android version and HTTP stack (OkHttp/Conscrypt); verify on target devices")
    return sc.findings


# --------------------------------------------------------------------------- GitHub access

def _run(cmd, timeout=300, cwd=None):
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1", "GH_PROMPT_DISABLED": "1"}
    cp = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env, cwd=cwd)
    if cp.returncode != 0:
        raise RuntimeError((cp.stderr or cp.stdout).strip().splitlines()[-1][:200] if (cp.stderr or cp.stdout) else
                           f"{cmd[0]} exited {cp.returncode}")
    return cp.stdout


def list_repos(org, patterns=None, include_archived=False, include_forks=False):
    out = _run(["gh", "repo", "list", org, "--limit", "5000", "--json",
                "name,isArchived,isFork,isEmpty,defaultBranchRef,url"], timeout=120)
    repos = []
    for r in json.loads(out):
        if r.get("isEmpty") or (r.get("isArchived") and not include_archived) or (r.get("isFork") and not include_forks):
            continue
        if patterns and not any(fnmatch.fnmatch(r["name"].lower(), p.lower()) for p in patterns):
            continue
        repos.append({"name": r["name"], "url": r["url"],
                      "branch": (r.get("defaultBranchRef") or {}).get("name") or "HEAD"})
    return sorted(repos, key=lambda r: r["name"].lower())


def sync_repo(org, name, dest):
    """Shallow clone, or update an existing shallow clone, of org/name into dest."""
    if os.path.isdir(os.path.join(dest, ".git")):
        _run(["git", "-C", dest, "fetch", "--depth", "1", "--quiet", "origin", "HEAD"])
        _run(["git", "-C", dest, "reset", "--hard", "--quiet", "FETCH_HEAD"])
    else:
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        _run(["gh", "repo", "clone", f"{org}/{name}", dest, "--",
              "--depth", "1", "--quiet", "--filter=blob:limit=2m", "--no-tags"])
