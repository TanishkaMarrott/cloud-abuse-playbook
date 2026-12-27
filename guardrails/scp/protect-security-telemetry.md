# protect-security-telemetry.json

**What it does.** Users cannot stop or delete the trails, flow logs, AWS
Config recorders and GuardDuty detectors that the platform relies on, and the
account cannot leave the organization.

**Why.** Every detection in this repo depends on CloudTrail and flow logs. An
abuser who can turn them off becomes invisible, and an account that leaves the
organization escapes every SCP at once.

**Attach to:** all OUs except the management account (which SCPs never
affect).

**Trade-offs and gotchas**

- With an organization trail, member accounts cannot stop it anyway. This SCP
  still matters for per-account trails and for flow logs, which are created
  per VPC.
- `ec2:DeleteFlowLogs` is denied for all flow logs, including ones learners
  create in a lab. If that is a problem, add a condition on a platform tag.
- Labs that teach CloudTrail or GuardDuty setup need a narrower version that
  only protects platform-tagged resources.
