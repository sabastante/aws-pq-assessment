# aws-pq-assessment

Find out where your AWS estate and your code use **post-quantum cryptography** (PQC), and where they don't yet.

The tool signs in to every account in your AWS IAM Identity Center (SSO) organization with a read-only role. It lists every place where AWS terminates TLS/SSH for you or holds asymmetric keys, and checks whether each one supports the hybrid post-quantum key exchange **X25519MLKEM768**. Public endpoints also get a live TLS handshake, so the result shows what the endpoint actually negotiates, not only what its policy says. You can also scan the repositories of a GitHub organization statically, to find runtimes, base images and settings that block PQ on the application side.

It is read-only. It never creates, changes or deletes anything in your accounts or repositories.

## What it checks

**AWS, in transit (TLS/SSH)**

| Service | How PQ is detected |
|---|---|
| CloudFront distributions and multi-tenant distribution tenants | Viewer security policy + live handshake |
| Application / Network Load Balancers | `ELBSecurityPolicy-*-PQ-*` listener policies + handshake |
| Classic Load Balancers | Always classical: CLB has no PQ policies, so the fix is migrating to ALB/NLB |
| API Gateway (REST, HTTP, WebSocket, custom domains) | Security policy + handshake |
| Transfer Family (SFTP/FTPS) | `mlkem` SSH key exchange in the server security policy |
| OpenSearch | Domain endpoint TLS policy + handshake |
| Route 53 | Every A/AAAA/CNAME/alias record in the hosted zones is probed on :443 (private zones only with `--probe all`) |
| IoT Core | Domain configuration TLS policy + handshake (only regions that use IoT Core) |
| Site-to-Site VPN | ML-KEM (IANA 35/36/37) in the tunnel's RFC 9370 additional key exchange rounds, required or optional; IKEv1 flagged |
| Client VPN | Listed as UNKNOWN: AWS doesn't expose the OpenVPN key exchange and it can't be probed with a TLS handshake |

**AWS, data stores and brokers** (usually inside a VPC: the live check needs `--probe all` from a host that can reach them)

| Service | How PQ is detected |
|---|---|
| RDS (PostgreSQL, MySQL, MariaDB, SQL Server, Oracle, Db2), Aurora, DocumentDB, Neptune | Engine version, CA, TLS enforcement and minimum version from the parameter group; handshake via STARTTLS for PostgreSQL/MySQL, direct TLS for DocumentDB/Neptune |
| ElastiCache (Redis OSS, Valkey, Memcached, serverless), MemoryDB | In-transit encryption on, off or "preferred" (plaintext also accepted) + handshake |
| MSK | Client-broker encryption (TLS, TLS + plaintext, plaintext), public access, Kafka version + handshake on a broker |
| Amazon MQ (ActiveMQ, RabbitMQ) | Engine version, public access + handshake on the broker endpoint |

A data store that accepts plaintext gets `plaintext` as its minimum version and is treated like legacy TLS. With encryption switched off, there's no PQ at all.

**AWS, keys and certificates**

| Service | What is reported |
|---|---|
| KMS | Asymmetric keys: ML-DSA (PQ) vs RSA/ECC, and whether they're used for encryption or signing |
| ACM | Certificate key algorithm, public vs private |
| AWS Private CA | CA key algorithm (ML-DSA vs classical) |
| CloudHSM | Clusters are listed as UNKNOWN: the keys inside are only visible with the CloudHSM CLI |
| EC2 key pairs | RSA/ED25519 SSH keys: classical, authentication only (LOW) |

**GitHub repositories** (`--github-org`, static analysis of shallow clones)

- Language runtimes that enable ML-KEM by default: Go ≥ 1.24 and Node.js ≥ 24 (22 depends on the OpenSSL build). Java has no hybrid ML-KEM in TLS yet. Python, Ruby and PHP use the system OpenSSL, so they are judged by their base image.
- Container base images: whether the distribution ships OpenSSL ≥ 3.5, as Debian 13, Ubuntu ≥ 25.10 and Alpine ≥ 3.22 do, while Debian 12, Ubuntu 24.04 and Amazon Linux don't.
- Lambda runtimes declared in SAM, Serverless, CloudFormation, Terraform and CDK.
- TLS policies declared in IaC (ALB listeners, CloudFront, API Gateway).
- Settings that switch PQ off: curve pinning, TLS capped below 1.3, `GODEBUG=tlsmlkem=0`.
- Classical crypto in code: RSA/ECDH encryption (harvest-now-decrypt-later) and RSA/ECDSA/JWT signatures.

## Risk levels

| Risk | Meaning (AWS) |
|---|---|
| CRITICAL | Public endpoint, no PQ key exchange, and TLS 1.0/1.1 or plaintext still accepted (Classic ELBs usually land here) |
| HIGH | Public endpoint or VPN tunnel without PQ, or internal endpoint that accepts legacy TLS or has encryption in transit off |
| MEDIUM | Internal endpoint without PQ; PQ but legacy TLS still accepted; RSA/ECC keys used for encryption/key agreement; non-PQ Private CAs |
| UNKNOWN | Not determinable: no PQ hint in the policy and the endpoint wasn't probed (usually inside a VPC); Client VPN; CloudHSM |
| LOW | PQ on TLS 1.3, but TLS 1.2 clients fall back to classical; VPN tunnels with optional ML-KEM; classical signing-only keys, certificates and SSH key pairs |
| OK | PQ-only path (TLS 1.3 minimum, or required ML-KEM on a VPN tunnel), or ML-DSA keys/CAs |
| N/A | Route 53 hostname with no HTTPS service on :443 |

Repository findings use the same scale: **HIGH** when PQ is explicitly switched off or IaC declares a legacy-TLS policy, **MEDIUM** when a runtime, image or policy has no ML-KEM, and **OK** when ML-KEM is on by default or used explicitly. `--sensitive-accounts REGEX` raises the risk of every finding one level in matching accounts, such as production or PCI.

## Requirements

- Python 3.9+
- `boto3` and `rich` (`requirements.txt`)
- AWS CLI v2, with an `sso-session` configured in `~/.aws/config`
- OpenSSL **≥ 3.5** for the live handshakes (`brew install openssl@3` on macOS). Without it, results come from configuration only.
- [GitHub CLI](https://cli.github.com/) (`gh`), signed in, only when you use `--github-org`

### AWS permissions

A read-only permission set in each account. The default is `ReadOnlyAccess`; choose another with `--role`. If that one is missing, the tool falls back to any role named ReadOnly, SecurityAudit or ViewOnly. Accounts or regions where an SCP denies some calls are still scanned, and the denied calls are listed as scan errors.

## Install

```bash
git clone https://github.com/sabastante/aws-pq-assessment.git
cd aws-pq-assessment
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

Sign in to SSO, then run it:

```bash
aws sso login --sso-session my-sso
python3 aws_pq_assessment.py --html reports/pq.html --json reports/pq.json
```

The tool prints what it is going to do and how many accounts it targets, shows a progress bar per account, and ends with a summary table. If the SSO session expires mid-run, it refreshes the token. If the session can't be refreshed, it runs `aws sso login` again, which opens your browser, and carries on. Pass `--no-login` to fail instead.

### Common examples

```bash
# Only some accounts and regions, with a CSV
python3 aws_pq_assessment.py --accounts 'prod-*,shared-services' --regions us-east-1,eu-west-1 --csv pq.csv

# Configuration only, no live handshakes
python3 aws_pq_assessment.py --probe none

# Also probe internal endpoints (run from a host that can reach them)
python3 aws_pq_assessment.py --probe all

# AWS + GitHub in one report
python3 aws_pq_assessment.py --github-org my-org --html reports/pq.html

# GitHub only, some repositories
python3 aws_pq_assessment.py --skip-aws --github-org my-org --repos 'api-*,web-*' --json gh.json

# Merge earlier runs into one report without scanning again
python3 aws_pq_assessment.py --from-json aws.json,gh.json --html combined.html

# Raise risk for sensitive accounts, show only MEDIUM and above in the terminal
python3 aws_pq_assessment.py --sensitive-accounts 'prod|pci' --min-risk MEDIUM

# Use configured profiles instead of SSO discovery
python3 aws_pq_assessment.py --profiles all
```

Run `python3 aws_pq_assessment.py --help` for every flag.

### Options

| Group | Flag | Default | Description |
|---|---|---|---|
| Auth | `--sso-session NAME` | the only one configured | `sso-session` from `~/.aws/config` |
| | `--role NAME` | `ReadOnlyAccess` | Permission set to use in each account |
| | `--login` / `--no-login` | login when run from a terminal | Allow / forbid `aws sso login` when the session expires |
| | `--profiles LIST\|all` | | Use configured profiles instead of SSO discovery |
| Scope | `--accounts LIST` | all | Account IDs or name globs |
| | `--exclude LIST` | | Accounts to skip |
| | `--regions LIST` | every enabled region | Regions to scan |
| | `--probe public\|all\|none` | `public` | Which endpoints get a live handshake |
| | `--skip-route53` | | Don't enumerate or probe Route 53 records |
| | `--openssl PATH` | auto-detect | OpenSSL ≥ 3.5 binary |
| GitHub | `--github-org LIST` | | Orgs whose repositories are scanned |
| | `--repos GLOBS` | all | Only matching repositories |
| | `--include-archived`, `--include-forks` | off | Also scan archived repositories / forks |
| | `--repo-cache DIR` | `~/.cache/aws-pq-assessment/repos` | Where shallow clones are kept between runs |
| | `--repo-workers N` | 6 | Repositories processed in parallel |
| | `--skip-aws` | | Scan GitHub only |
| Output | `--csv PATH` | | Every finding as CSV |
| | `--html PATH` | | Interactive report |
| | `--json PATH` | | Findings, accounts and scan errors as JSON |
| | `--from-json LIST` | | Rebuild outputs from earlier JSON files, without scanning |
| | `--min-risk LEVEL` | | Hide lower risks in the terminal table (files keep everything) |
| | `--sensitive-accounts REGEX` | | Raise risk one level for matching account names |
| Performance | `--workers N` | 6 | Accounts in parallel |
| | `--region-workers N` | 6 | Parallel API calls and probes per account |

## Outputs

- **Terminal**: a summary per account and a findings table.
- **HTML** (`--html`): one offline file, with no external requests. You can filter by source, risk, account, service, exposure, PQ, minimum TLS version and region, and search and sort. Quick-view buttons cover the common questions: PQ enabled, PQ only (TLS 1.3), PQ with TLS 1.2 fallback, no PQ, public without PQ, and repo blockers. You can export the filtered rows to CSV or JSON. `report_template.html` must stay next to the script.
- **CSV** (`--csv`): `source, risk, account_id, account_name, region, service, resource, endpoint, exposure, pq, pq_evidence, negotiated, min_tls, policy, notes, url`.
- **JSON** (`--json`): everything above plus the account list and scan errors. Use it with `--from-json` to rebuild or merge reports later.

Reports hold account IDs, hostnames and findings. Treat them as sensitive. The `.gitignore` keeps them out of the repository.

## How the live probe works

For each public hostname, the tool runs:

```
openssl s_client -connect host:443 -servername host -groups X25519MLKEM768:X25519:secp256r1:secp384r1 -verify_hostname host
```

For PostgreSQL and MySQL/MariaDB endpoints, `-starttls postgres|mysql` is added, because those databases start TLS inside their own protocol. If the server picks `X25519MLKEM768`, the endpoint is PQ-capable. The tool records the negotiated group and protocol for each endpoint, and caches results per host/port/SNI.

## Limitations

- **Edge vs. origin**: only the TLS that AWS terminates is assessed. Traffic from CloudFront or a load balancer to your origin or targets, and TLS inside your application, depends on your runtime and libraries. The GitHub scan covers part of that.
- **Internal endpoints** can't be probed from outside their network, so they show UNKNOWN unless their policy is explicit or you run `--probe all` from inside.
- **Static analysis is heuristic**: it reads declared versions and patterns, not built artifacts, so floating tags and build arguments show as UNKNOWN.
- **Clients matter too**: an endpoint offering ML-KEM only helps clients that also offer it, such as current browsers, Go ≥ 1.24, Node ≥ 24 and OpenSSL ≥ 3.5.
- **Databases, caches and brokers** mostly come out UNKNOWN on a default run. AWS doesn't publish which OpenSSL (or JVM, for MSK and ActiveMQ) each engine version is built with, so only a handshake from inside the VPC (`--probe all`) gives the answer. SQL Server, Oracle and Db2 wrap TLS inside their own protocol and aren't probed.
- **Not covered**: CloudFront/ALB-to-origin TLS, Lambda and container runtimes as deployed, CloudTrail `tlsDetails` (which clients actually connect with PQ).

## License

[MIT](LICENSE)
