# quarantine-deny-all.json

**What it does.** Denies every action for every principal in the account,
except the platform automation role, the break-glass role and the account's
root user.

**Why.** This is the containment switch. Move an account into a `quarantine`
OU that has this SCP, and within a short time (normally seconds to a few
minutes) every backdoor stops working: planted IAM users, access keys,
attacker-controlled roles and sessions still in flight. You do not need to
find each backdoor first. SCPs are evaluated on every request, so existing
sessions are covered too.

**Attach to:** a dedicated `quarantine` OU only. Never attach it to an OU
with active accounts.

**Trade-offs and gotchas**

- Running instances keep running. A deny-all SCP stops API calls, not
  network traffic: a miner or proxy keeps working until you stop or isolate
  the instance (as the platform role, which is exempt).
- The root user is exempt so that you can recover an account whose admin role
  was tampered with (see `runbooks/regain-control-of-member-account.md`).
  This is only safe if root credentials of member accounts are centrally
  managed (deleted), and the root email addresses are mailboxes the platform
  controls. If users could ever know a member account's root password, remove
  the root exemption.
- Exempt principals are matched by ARN. Anyone who can assume
  `PlatformAutomation` or `PlatformBreakGlass` is not stopped, so those roles
  must be protected by `deny-admin-role-tampering.json` as well.
- AWS services acting through service-linked roles are not affected by SCPs.
