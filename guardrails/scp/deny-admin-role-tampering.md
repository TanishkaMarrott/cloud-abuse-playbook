# deny-admin-role-tampering.json

**What it does.** Nobody in the account can change, retag or delete the
platform's own roles (the cross-account admin role
`OrganizationAccountAccessRole`, the `PlatformAutomation` role and a
`PlatformBreakGlass` role), except the `PlatformAutomation` role itself.

**Why.** A user with admin rights inside a sandbox can otherwise edit the
admin role's trust policy so that it trusts an account they control, or
delete it, and keep access after the session ends. It also lets them lock the
platform out of the account.

**Attach to:** the OUs that hold hand-out accounts. SCPs never apply to the
management account, so it does not need an exemption.

**Trade-offs and gotchas**

- Learners can still create and edit their *own* roles. Only the named roles
  are protected, so keep the platform's role names fixed and documented.
- If `PlatformAutomation` is ever compromised, this SCP does not help: that
  role is the exemption. Keep its trust policy narrow (one role in the
  platform account, with an `sts:ExternalId` or `aws:PrincipalOrgID`
  condition) and alert on every `AssumeRole` into it from anywhere else.
- The protected role names must not collide with names a lab tells learners
  to create.
- SCPs do not restrict service-linked roles, so they cannot be used to break
  AWS services here, and they also cannot protect them.
- Keep a second admin path (`PlatformBreakGlass`) that is protected the same
  way. If the main admin role is somehow broken, you still have a way in. See
  `runbooks/regain-control-of-member-account.md`.
