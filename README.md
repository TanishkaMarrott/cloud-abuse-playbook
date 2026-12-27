# cloud-abuse-playbook

A defensive playbook for platforms that hand out temporary cloud accounts and
servers to many users: training labs, sandboxes, hackathons, free trials.
These platforms attract a predictable set of abuse. This repo collects
detections, preventive guardrails and response runbooks for five common
patterns, written from the operator's side.

What is here:

- **Detections**: Athena SQL over CloudTrail and VPC Flow Logs, plus a small
  stdlib-only Python package that runs the same logic over JSON-lines files.
- **Guardrails**: example AWS Service Control Policies (SCPs), each with a note
  on what it costs you.
- **Runbooks**: triage, contain, eradicate, recover, lessons, for each pattern,
  including how to regain an account whose admin role was tampered with.
- **Synthetic samples and tests**: every detection is tested against true
  positives and benign look-alikes.

All sample data is synthetic. Account IDs are documentation-style IDs and
public IPs come from the RFC 5737 documentation ranges.

## Threat model

The platform owns an AWS Organization. Each user gets a member account (or a
server) for a limited session, with broad permissions inside it. When the
session ends, the platform cleans the account and hands it to the next user.
The abuser is a user with legitimate, time-limited access who wants to turn it
into money, free resources or longer access.

| # | Pattern | What the abuser wants | Main signal | Detection | Guardrail | Runbook |
|---|---|---|---|---|---|---|
| 1 | Data egress abuse | Free bandwidth: proxy/VPN exit, restreaming, file seeding | Hundreds of GB from internal to internet per account per day | [`egress`](detections/python/detect/egress.py), [SQL](detections/athena/egress_by_account_day.sql) | Region guard, egress caps (see runbook) | [egress-abuse](runbooks/egress-abuse.md) |
| 2 | IAM backdoors after handover | Keep access after the session | Changes to the admin role, new IAM users/keys, roles trusting outside accounts, calls with no active session | [`iam`](detections/python/detect/iam.py), [SQL](detections/athena/iam_protected_role_tampering.sql), [SQL](detections/athena/iam_persistence_after_handover.sql) | [deny-admin-role-tampering](guardrails/scp/deny-admin-role-tampering.md), [deny-iam-user-and-key-creation](guardrails/scp/deny-iam-user-and-key-creation.md) | [iam-backdoor](runbooks/iam-backdoor.md), [regain-control](runbooks/regain-control-of-member-account.md) |
| 3 | Crypto-mining / GPU abuse | Free compute | Hours-long outbound connections to pool ports; GPU launches the lab does not need | [`mining`](detections/python/detect/mining.py), [SQL](detections/athena/mining_pool_connections.sql), [SQL](detections/athena/mining_gpu_launches.sql) | [deny-gpu-instances](guardrails/scp/deny-gpu-instances.md), [region-guard](guardrails/scp/region-guard.md) | [crypto-mining](runbooks/crypto-mining.md) |
| 4 | Outbound mail spam | A clean IP to send spam from | One host contacting many mail servers on SMTP ports | [`smtp`](detections/python/detect/smtp.py), [SQL](detections/athena/smtp_outbound_fanout.sql) | [smtp-egress-guard](guardrails/scp/smtp-egress-guard.md) | [smtp-spam](runbooks/smtp-spam.md) |
| 5 | Bulk fake sign-ups | Many accounts, to multiply free resources | A burst of sign-ups from an email domain first seen days ago | [`signups`](detections/python/detect/signups.py), [SQL](detections/athena/signup_new_domain_burst.sql) | Sign-up friction, hand-out limits (see runbook) | [fake-signups](runbooks/fake-signups.md) |

Cross-cutting guardrails: [protect-security-telemetry](guardrails/scp/protect-security-telemetry.md)
keeps the logs every detection depends on, and
[quarantine-deny-all](guardrails/scp/quarantine-deny-all.md) is the
containment switch used by the runbooks.

Out of scope: attacks on the platform itself (its web app, its control plane),
abuse by insiders, and abuse of non-AWS clouds (the ideas carry over, the
queries and policies do not).

## Run the detections on the samples

Python 3.12+, no third-party packages needed to run the detections.

```bash
git clone <this repo> && cd cloud-abuse-playbook
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"          # or: export PYTHONPATH=detections/python

python -m detect egress  --flows samples/flows.jsonl --threshold-gb 50
python -m detect iam     --cloudtrail samples/cloudtrail.jsonl --sessions samples/sessions.jsonl
python -m detect mining  --flows samples/flows.jsonl --cloudtrail samples/cloudtrail.jsonl
python -m detect smtp    --flows samples/flows.jsonl --min-destinations 20
python -m detect signups --signups samples/signups.jsonl
```

Example output:

```text
$ python -m detect iam --cloudtrail samples/cloudtrail.jsonl --sessions samples/sessions.jsonl
SEVERITY  RULE                          ENTITY                                            SUMMARY
HIGH      persistence_credential        777788889999:role/SandboxUser                     role/SandboxUser called CreateUser for user backup-admin, within 30 min of session end
HIGH      persistence_credential        777788889999:role/SandboxUser                     role/SandboxUser called CreateAccessKey for user backup-admin, within 30 min of session end
HIGH      protected_role_modified       777788889999:role/SandboxUser                     role/SandboxUser called UpdateAssumeRolePolicy on protected role OrganizationAccountAccessRole
HIGH      foreign_trust                 777788889999:role/SandboxUser                     role/SandboxUser made role OrganizationAccountAccessRole assumable by ['999988887777']
HIGH      activity_after_session        777788889999:user/backup-admin                    user/backup-admin made 5 API calls while no session was active
MEDIUM    protected_role_attempt        777788889999:role/SandboxUser                     role/SandboxUser called DeleteRole on protected role PlatformAutomation (failed: AccessDenied)

6 finding(s). Use --format json for evidence.
```

Useful flags (put them after the subcommand): `--format json` prints one finding per line with its evidence;
`--fail-on-findings` exits with status 1 when anything is found, for use in a
scheduled job or as a gate before an account is handed out again. Each
subcommand has `--help`.

To use your own data, export CloudTrail records and flow-log records as JSON
lines with the field names shown in [samples/README.md](samples/README.md).
For anything larger than a few GB, use the Athena queries instead.

## Run the tests

```bash
ruff check . && ruff format --check .
python guardrails/validate_scps.py
pytest
```

The tests check that each detection flags the true positives in the samples
and none of the benign look-alikes, that the samples are reproducible from
`samples/generate.py`, that they only use documentation addresses and IDs, and
that every SCP is valid JSON with the expected structure.

## Repo layout

```text
detections/
  athena/              Athena (Trino) SQL; the table schema is documented at the top of each file
  python/detect/       stdlib-only detections: python -m detect <egress|iam|mining|smtp|signups>
guardrails/
  scp/                 example SCPs (*.json), each with a note on trade-offs (*.md)
  validate_scps.py     JSON and structure checks, size limit
runbooks/              one response runbook per pattern, plus account recovery
samples/
  generate.py          writes the synthetic samples (fixed seed)
  *.jsonl              flow logs, CloudTrail, sessions, sign-ups
  README.md            what each scenario is and what should be flagged
tests/                 pytest suite
```

## Design notes

- **Detections are heuristics.** Thresholds (50 GB, 30 minutes, 20 mail
  servers, 10 sign-ups) are starting points. Tune them on your own baseline
  before you page anyone. Each detection documents its known false positives.
- **Containment beats perfect detection.** The quarantine OU stops every
  backdoor in an account at once, including ones you have not found yet.
  Most runbooks start there.
- **Guardrails need an exemption, and the exemption is the weak point.** Every
  SCP here exempts one platform role. Protect that role as carefully as the
  management account.
- **SCPs cannot do everything.** For example they cannot see port numbers in
  security group rules; see [smtp-egress-guard.md](guardrails/scp/smtp-egress-guard.md)
  for what to do instead. The notes next to each SCP say where the gaps are.
- **The Athena queries are written for Athena engine v3** and the table
  layouts from the AWS documentation. They have been syntax-checked but should
  be tested on your own tables, partitions and date ranges.

## License

MIT, see [LICENSE](LICENSE).
