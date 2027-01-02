# GuardDuty and Security Hub

How the five patterns in this playbook line up with AWS's own detector
(GuardDuty), and how to send this repo's findings to Security Hub so both end
up in one queue. "Security Hub" here means the service behind the
`BatchImportFindings` API, which AWS now calls Security Hub CSPM.

## Who sees what

| Pattern | Rules here | GuardDuty types, direct | GuardDuty types, supporting | What GuardDuty does not tell you |
|---|---|---|---|---|
| Egress abuse | `egress_volume_over_threshold` | `Behavior:EC2/TrafficVolumeUnusual`<br>`UnauthorizedAccess:EC2/TorRelay` | `UnauthorizedAccess:EC2/TorClient` | The account's total for the day. The volume type looks at one instance and one remote host against that instance's history. A proxy spreads traffic over many hosts, and a new sandbox server has little history. |
| IAM backdoors | `protected_role_modified`<br>`protected_role_attempt`<br>`foreign_trust`<br>`persistence_credential`<br>`activity_after_session` | `Persistence:IAMUser/AnomalousBehavior`<br>`AttackSequence:IAM/CompromisedCredentials` | `PrivilegeEscalation:IAMUser/AnomalousBehavior`<br>`DefenseEvasion:IAMUser/AnomalousBehavior`<br>`Stealth:IAMUser/CloudTrailLoggingDisabled`<br>`UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B`<br>`UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.InsideAWS`<br>`UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS` | Your session calendar and which roles belong to the platform. "This call came after the session ended" needs data only you have. |
| Mining / GPU abuse | `pool_port_connection`<br>`gpu_instance_launch` | `CryptoCurrency:EC2/BitcoinTool.B`<br>`CryptoCurrency:EC2/BitcoinTool.B!DNS`<br>`CryptoCurrency:Runtime/BitcoinTool.B`<br>`CryptoCurrency:Runtime/BitcoinTool.B!DNS`<br>`CryptoCurrency:Lambda/BitcoinTool.B`<br>`Impact:EC2/BitcoinDomainRequest.Reputation`<br>`Impact:Runtime/BitcoinDomainRequest.Reputation`<br>`Impact:Runtime/CryptoMinerExecuted` | `Behavior:EC2/NetworkPortUnusual` | Whether the lab needed that GPU. The mapped types fire on mining activity, not on the launch. |
| Mail spam | `smtp_fanout` | `Backdoor:EC2/Spambot` | none | Ports other than 25. The type is about port 25; `smtp_fanout` also covers 465, 587 and 2525. |
| Fake sign-ups | `new_domain_burst` | none | none | Everything. Sign-ups happen in your application, not in AWS. |

**Direct** means the type describes this abuse. **Supporting** means it fits
but has other common causes, so look for a second signal before acting.

GuardDuty is the stronger source for mining: it uses threat intelligence on
pool addresses and domains, where the rule here only knows port numbers. The
rules here are stronger wherever the answer depends on how your platform works.

The `Runtime` types need GuardDuty Runtime Monitoring and the `Lambda` type
needs Lambda Protection. Both are paid add-ons to the base detector.

The table is kept in code in
[`mapping.py`](../detections/python/detect/mapping.py), and a test checks that
this page lists the same types. Names were checked against the
[active finding types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-active.html)
on 2027-01-02.

## Triage GuardDuty findings

```console
$ python -m detect guardduty --findings docs/examples/guardduty.jsonl
not covered by this playbook: Recon:EC2/PortProbeUnprotectedPort (x1)
SEVERITY  RULE                          ENTITY                                            SUMMARY
HIGH      guardduty_mining              i-0example1                                       CryptoCurrency:EC2/BitcoinTool.B!DNS (direct) -> runbooks/crypto-mining.md
MEDIUM    guardduty_smtp                i-0example2                                       Backdoor:EC2/Spambot (direct) -> runbooks/smtp-spam.md
MEDIUM    guardduty_iam                 sandbox-a:role/SandboxUser                        Persistence:IAMUser/AnomalousBehavior (direct) -> runbooks/iam-backdoor.md

3 finding(s). Use --format json for evidence.
```

Archived findings are skipped. Types without a mapping go to stderr, so they
are not lost without notice. The example file is made up, with names in place
of account IDs.

Input is one finding per line, in either shape AWS produces: `get-findings`
output or EventBridge events.

```bash
DETECTOR=$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)
aws guardduty list-findings --detector-id "$DETECTOR" --max-items 50 \
  --finding-criteria '{"Criterion":{"service.archived":{"Eq":["false"]}}}' \
  --query 'FindingIds' --output json > ids.json
aws guardduty get-findings --detector-id "$DETECTOR" --finding-ids file://ids.json \
  | jq -c '.Findings[]' > guardduty.jsonl
python -m detect guardduty --findings guardduty.jsonl
```

`get-findings` takes at most 50 IDs per call.

## Send this repo's findings to Security Hub

`--format asff` prints findings in the AWS Security Finding Format. Each
output line is a JSON array of at most 100 findings, the limit for one
`BatchImportFindings` call.

```bash
python -m detect smtp --flows samples/flows.jsonl --format asff \
  --asff-account "$SECURITY_ACCOUNT_ID" --asff-region us-east-1 > findings.ndjson

split -l 1 findings.ndjson batch.
for f in batch.*; do aws securityhub batch-import-findings --findings "file://$f"; done
```

Run the import with credentials for `$SECURITY_ACCOUNT_ID`, and check
`FailedCount` in each reply: the call can succeed while single findings fail.

Things to know:

- **`AwsAccountId` is the importing account, not the abused one.** With the
  default product ARN, Security Hub rejects findings for any account other than
  the caller. The sandbox account is listed under `Resources` instead. Filter on
  the resource, not on the account column.
- **IDs are stable.** Running a detector twice over the same data updates the
  finding instead of adding another. Pool-connection and SMTP findings have one
  ID per host, so a repeat on the same host updates the same finding.
  `activity_after_session` and `gpu_instance_launch` IDs include the time of the
  first event in the input, so a sliding input window can produce a new ID.
- **`CreatedAt` and `UpdatedAt` are the time of the run.** The time of the abuse
  is in `FirstObservedAt` / `LastObservedAt` when the detector knows it.
- **IAM ARNs omit the path.** CloudTrail gives only the role or user name here.
- **GuardDuty findings are not exported.** GuardDuty already sends its findings
  to Security Hub when both are enabled; exporting them again would double them.
- **Evidence leaves your log store.** Evidence such as source IPs and user names
  goes into `ProductFields`. Check who can read Security Hub first.

The output is tested against the documented field rules and size limits. It has
not been imported into a live Security Hub from this repo.
