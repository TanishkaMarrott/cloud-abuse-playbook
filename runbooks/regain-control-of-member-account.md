# Runbook: regain control of a member account

Use this when the platform can no longer manage an account: the
cross-account admin role (`OrganizationAccountAccessRole` here) was edited so
it no longer trusts the management account, or it was deleted, or its
permissions were stripped.

The good news: in an AWS Organization, the management account keeps two
levers that the member account cannot remove. **SCPs** still apply to every
principal in the account, and **centralized root access** lets the
management account run privileged tasks as the member account's root user
without knowing a password.

## 0. Prerequisites (set these up before you need them)

1. **Centralized root access for member accounts**, enabled from the
   management account (or a delegated administrator for IAM):

   ```bash
   aws organizations enable-aws-service-access --service-principal iam.amazonaws.com
   aws iam enable-organizations-root-credentials-management
   aws iam enable-organizations-root-sessions
   ```

   Then delete the root credentials of member accounts, so that no user can
   ever sign in as root.
2. **Root email addresses you control.** Every member account's root email
   must be a mailbox (or alias) owned by the platform team. Password recovery
   goes to that address.
3. **A quarantine OU** with only [`quarantine-deny-all.json`](../guardrails/scp/quarantine-deny-all.json),
   outside the sandbox OU tree, so the sandbox SCPs (in particular
   `deny-admin-role-tampering.json`) do not apply in it.
4. **A second admin path**: a `PlatformBreakGlass` role in every account,
   protected by the same SCP as the main admin role, with a trust policy
   pointing at a different principal in the management or security account.

## 1. Triage

1. Confirm the failure and capture the error:

   ```bash
   aws sts assume-role \
       --role-arn arn:aws:iam::777788889999:role/OrganizationAccountAccessRole \
       --role-session-name triage
   ```

2. Find out what happened from the organization trail (CloudTrail Lake or
   the Athena query `iam_protected_role_tampering.sql`): which calls hit
   the role, by whom, from where, and whether `DeleteRole` succeeded.
3. Try the other admin paths before anything heavier: `PlatformBreakGlass`,
   then `PlatformAutomation`. If either works, skip to step 4 below
   (Eradicate) and repair the admin role from source control.

## 2. Contain (do this before recovering access)

Move the account into the quarantine OU. This works without any access to
the account and stops the attacker immediately, including through the
tampered role (the admin role is *not* exempt in the quarantine SCP):

```bash
aws organizations move-account --account-id 777788889999 \
    --source-parent-id ou-exam-sandbox1 --destination-parent-id ou-exam-quarant
```

Check CloudTrail for explicit-deny `AccessDenied` errors on the attacker's
calls to confirm.

Running instances keep running. If they are causing harm (mining, egress,
spam) and you cannot get in yet, notify your cloud provider's abuse or
support team in parallel; you can stop them once you have access again.

## 3. Regain access through centralized root access

All from the management account (or the IAM delegated administrator).

1. **Check the root user's state** with the audit task policy:

   ```bash
   aws sts assume-root \
       --target-principal 777788889999 \
       --task-policy-arn arn=arn:aws:iam::aws:policy/root-task/IAMAuditRootUserCredentials \
       --region us-east-1 --endpoint-url https://sts.us-east-1.amazonaws.com
   ```

   Use the returned short-lived credentials to list root credentials
   (`aws iam get-login-profile`, `aws iam list-access-keys`,
   `aws iam list-mfa-devices`, run without `--user-name` so they apply to
   root). Anything there that you did not create is part of the incident.

   `AssumeRoot` must be called on a regional STS endpoint: the global endpoint
   answers "Unknown Operation". Pass both `--region us-east-1` and
   `--endpoint-url https://sts.us-east-1.amazonaws.com`, because depending on
   your CLI configuration `--region` alone can still reach the global endpoint.

2. **Allow root password recovery** with the `IAMCreateRootUserPassword`
   task policy:

   ```bash
   aws sts assume-root \
       --target-principal 777788889999 \
       --task-policy-arn arn=arn:aws:iam::aws:policy/root-task/IAMCreateRootUserPassword \
       --region us-east-1 --endpoint-url https://sts.us-east-1.amazonaws.com
   # then, with the returned credentials:
   aws iam create-login-profile
   ```

   Run it **without** `--password`: the API refuses to set a root password
   ("Do not specify a password for the root account"). This only re-enables
   password recovery; the password itself is set by email in the next step.

3. **Sign in as root.** On the AWS sign-in page choose root user, enter the
   account's root email, and use **Forgot password**. The reset link goes to
   the root email address, which is why prerequisite 2 matters. Add an MFA
   device for the duration of the recovery.

   The task policy sessions themselves are narrow on purpose: they cannot
   edit IAM roles. The root console sign-in is what lets you repair the role.

4. **Repair the admin role** as root. The account is in the quarantine OU, so
   only the quarantine SCP applies, and it exempts the root user:
   - If the role still exists: restore its trust policy to trust only the
     management account (`arn:aws:iam::<management-account-id>:root`, ideally with a
     condition on the expected principal), and restore its permissions.
   - If it was deleted: recreate it with the same name, trust policy and
     `AdministratorAccess` (or your standard policy).
   - Repair `PlatformAutomation` and `PlatformBreakGlass` the same way.

5. **Test** from the management account: `aws sts assume-role` into the
   admin role must work again.

6. **Remove root access again**:

   ```bash
   aws sts assume-root \
       --target-principal 777788889999 \
       --task-policy-arn arn=arn:aws:iam::aws:policy/root-task/IAMDeleteRootUserCredentials \
       --region us-east-1 --endpoint-url https://sts.us-east-1.amazonaws.com
   # with the returned credentials, delete the root login profile, MFA
   # devices, access keys and signing certificates
   aws iam delete-login-profile
   ```

   Then re-run the audit task (step 1) and confirm root has no credentials.

Other root task policies exist for specific lock-outs:
`S3UnlockBucketPolicy` (a bucket policy that denies everyone) and
`SQSUnlockQueuePolicy` (the same for a queue). Use them if the attacker locked
the platform out of a bucket or queue rather than the account.

## 4. Eradicate

Continue with step 3 (Eradicate) of [iam-backdoor.md](iam-backdoor.md): planted
users and keys, roles and resource policies trusting outside accounts,
identity providers, scheduled persistence. Work as `PlatformAutomation`,
which the quarantine SCP exempts.

## 5. Recover or retire

- If the account is verified clean, run the full reset, move it back to its
  sandbox OU and return it to the pool.
- If you cannot be confident it is clean, or recovery fails, retire it:
  leave it in quarantine and close it with `aws organizations close-account`.
  Closed accounts stay in a suspended state for a period before deletion,
  and there is a limit on how many accounts you can close in a time window;
  check current AWS limits.

## 6. Lessons

- Why was the role editable? `deny-admin-role-tampering.json` should have
  blocked the change. Check it was attached to the account's OU and that
  the role name matched exactly.
- How long did it take to notice? Alert on any `UpdateAssumeRolePolicy` or
  `DeleteRole` against protected roles in near real time (EventBridge rule on
  the organization trail), not only in a daily query.
- Did the prerequisites hold? If any step above needed something you did
  not have (root email access, centralized root access, a quarantine OU),
  fix that first.
