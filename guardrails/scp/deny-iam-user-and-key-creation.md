# deny-iam-user-and-key-creation.json

**What it does.** Blocks the creation of long-lived credentials in sandbox
accounts: IAM users, access keys, console passwords, service-specific
credentials (CodeCommit, Keyspaces), SSH keys and signing certificates. It
also blocks re-activating an existing key (`UpdateAccessKey`) and adding new
SAML or OIDC identity providers, which are another way to keep access.

**Why.** Session credentials expire when the session ends. An IAM user with
an access key does not. Planting one is the simplest way to keep access after
handover, and the hardest to notice if cleanup only looks at running resources.

**Attach to:** sandbox OUs only. Production or shared-services OUs usually need
these actions.

**Trade-offs and gotchas**

- Labs that *teach* IAM users and access keys will break. Options: put those
  labs in a separate OU without this SCP and with a stricter cleanup, or
  allow `iam:CreateUser` only for a path like `/lab/` (condition on the
  resource ARN `arn:aws:iam::*:user/lab/*`) and have cleanup delete that path.
- Denying `iam:CreateOpenIDConnectProvider` breaks labs that set up GitHub
  Actions OIDC or EKS IRSA. Allow them per OU if you run those labs.
- Roles created by learners can still trust outside accounts. That is caught
  by the `foreign_trust` detection, or can be prevented with an IAM policy
  condition on `iam:CreateRole` in the learner's own permission set.
