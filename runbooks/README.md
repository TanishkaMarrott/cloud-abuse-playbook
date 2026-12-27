# Runbooks

Each runbook follows the same five steps:

1. **Triage**: is it real, how bad, who is affected? Decide in minutes.
2. **Contain**: stop the damage. Prefer reversible actions.
3. **Eradicate**: remove what the abuser left behind.
4. **Recover**: return the account or server to the pool, or retire it.
5. **Lessons**: what guardrail or detection would have stopped this earlier?

| Runbook | Use when |
|---|---|
| [egress-abuse.md](egress-abuse.md) | `egress` detection fires, or a data transfer bill spikes |
| [iam-backdoor.md](iam-backdoor.md) | `iam` detection fires: role tampering, planted users/keys, activity after a session |
| [regain-control-of-member-account.md](regain-control-of-member-account.md) | The platform can no longer get into an account (admin role edited or deleted) |
| [crypto-mining.md](crypto-mining.md) | `mining` detection fires, GPU launches, sustained 100% CPU/GPU |
| [smtp-spam.md](smtp-spam.md) | `smtp` detection fires, or an abuse report about spam from your IPs |
| [fake-signups.md](fake-signups.md) | `signups` detection fires, or sign-ups jump with no marketing reason |

## Conventions used in the runbooks

- `PlatformAutomation` is the role the platform uses to manage accounts. It is
  exempt from the guardrail SCPs.
- `OrganizationAccountAccessRole` is the cross-account admin role in each
  member account.
- `quarantine` is an OU that has only [`quarantine-deny-all.json`](../guardrails/scp/quarantine-deny-all.json)
  (plus organization-wide SCPs). It sits outside the sandbox OU tree.
- Commands use the AWS CLI v2. Account IDs and IPs are examples.

## General rules

- **Write a timeline as you go**: time, what you saw, what you did. It costs a
  minute and saves an hour at the review.
- **Preserve before you delete.** Snapshot volumes, export the CloudTrail and
  flow-log window to a separate bucket, save the detection output. Do this
  before eradication, not after.
- **Contain the account, then the person.** Account-level containment
  (quarantine OU, stop instances) is fast and reliable. Banning a user is
  slower and they may have other accounts; do both, in that order.
- **Do not tip off before containing.** Do not email or ban the user first;
  they may use the remaining time to cause damage or erase evidence.
