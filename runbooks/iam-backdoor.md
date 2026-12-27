# Runbook: IAM backdoors after account handover

A user tries to keep access to an account after their session. Typical moves:

- edit the trust policy of the cross-account admin role so that it also
  trusts an account they control, or attach extra policies to it;
- create an IAM user with an access key or console password;
- create a new role that trusts an outside account;
- add resource-based backdoors (an S3 bucket policy, KMS key policy or
  Lambda permission that grants an outside account access);
- try to delete or break the platform's own roles.

Detections: `python -m detect iam`, `iam_protected_role_tampering.sql`,
`iam_persistence_after_handover.sql`.

## 1. Triage (target: 5 minutes; treat as high severity by default)

1. Read the finding's evidence: account, principal, event names, times,
   source IPs.
2. Answer three questions:
   - **Did any change succeed?** Look for the same event without `errorCode`.
   - **Is the platform still in control?** Try to assume the admin role:
     `aws sts assume-role --role-arn arn:aws:iam::777788889999:role/OrganizationAccountAccessRole --role-session-name triage`.
     If that fails, go to [regain-control-of-member-account.md](regain-control-of-member-account.md)
     after you contain.
   - **Has the backdoor been used?** `activity_after_session` findings, or
     calls from a planted user, mean yes.
3. Find out whether the account has been handed to someone new since. If yes,
   the new user may be exposed to the old user's access; contain now.

## 2. Contain

1. **Move the account to the `quarantine` OU.** This blocks every backdoor at
   once, including ones you have not found yet:

   ```bash
   aws organizations move-account --account-id 777788889999 \
       --source-parent-id ou-exam-sandbox1 --destination-parent-id ou-exam-quarant
   ```

   Verify: a call from the planted principal should now return an explicit
   deny from a service control policy (look in CloudTrail for `AccessDenied`
   on its calls).
2. End any active session on the account in the platform, and take the
   account out of the hand-out pool.
3. Stop or isolate instances started by the backdoor principal. The SCP stops
   API calls, not running workloads.
4. Disable the user in the platform. Check for other accounts they hold now
   or held recently, and run the IAM detections over those too.

## 3. Eradicate

Work as `PlatformAutomation` or `PlatformBreakGlass` (both exempt from the
quarantine SCP). Preserve first: export the account's CloudTrail for the
whole session plus the time since.

1. **Platform roles.** Restore the admin role's trust policy and permissions
   from source control (Terraform/CloudFormation), not by hand. Diff against
   the known-good version.
2. **IAM users.** For each user created during or after the session: delete
   access keys, login profile, MFA devices, SSH keys, service-specific
   credentials, signing certificates, inline and attached policies, group
   memberships, then the user.
3. **Roles.** Find roles that trust outside accounts or `*`. IAM Access
   Analyzer (external access analyzer, zone of trust = organization) lists
   them, as well as resource policies that grant outside access.
4. **Resource-based policies.** S3 bucket policies, KMS key policies, Lambda
   function policies, SNS/SQS policies, ECR repository policies, Secrets
   Manager resource policies, RAM shares. Access Analyzer covers most.
5. **Identity providers.** Delete SAML/OIDC providers you did not create.
6. **Scheduled persistence.** EventBridge rules and schedules, Lambda
   functions, SSM associations, Auto Scaling groups and launch templates that
   could recreate any of the above.
7. Re-run the IAM detections over the account. Expect no findings.

If you cannot be sure the account is clean, retire it instead of recovering
it: keep it in quarantine, and close it.

## 4. Recover

1. Run the platform's full account reset.
2. Check the admin role, the automation role and the guardrail SCPs are in
   place. Check that CloudTrail and flow logs are still on.
3. Move the account back to its sandbox OU and return it to the pool.

## 5. Lessons

- Which guardrail was missing? `deny-admin-role-tampering.json` stops the role
  edit; `deny-iam-user-and-key-creation.json` stops planted users and keys.
  If they were in place, how did the change get through?
- Does account cleanup check identities (users, keys, roles, trust policies,
  resource policies), or only resources that cost money? It must check both.
- Was the gap between session end and next hand-out long enough for the
  detections to run? Running the IAM detections as a gate before re-issuing an
  account is cheap and catches this pattern reliably.
