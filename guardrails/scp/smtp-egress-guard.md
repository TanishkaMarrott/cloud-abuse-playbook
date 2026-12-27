# smtp-egress-guard.json

**What it does.** Protects the platform's own network controls against outbound
mail, and blocks requests to lift email limits:

1. Platform-managed network ACLs (tagged `platform:managed=true`) cannot be
   edited or deleted. The platform puts a rule in them that denies outbound
   TCP 25 (and 465/587 if no lab needs them).
2. Subnets cannot be switched to a different network ACL.
3. The `platform:managed` tag cannot be added or removed, so users cannot
   untag a NACL to get around statement 1, or tag their own resources to look
   like the platform's.
4. `ses:PutAccountDetails` is denied. That is the API used to request SES
   production access (leaving the SES sandbox).

**Why it does not simply deny "open port 25 in a security group".** As far
as we know, EC2 has no IAM condition keys for port numbers on
`AuthorizeSecurityGroupEgress` / `AuthorizeSecurityGroupIngress`, so an SCP
cannot tell a port 25 rule from a port 443 rule. New security groups also
allow all outbound traffic by default, so blocking security group changes
would not stop SMTP anyway. Check the EC2 section of the AWS Service
Authorization Reference for your own setup; if a port key is ever added, a
direct deny becomes possible.

What actually stops outbound mail, in order of strength:

- **The provider default.** AWS restricts outbound port 25 on EC2 by default.
  Never request removal of that limit for sandbox accounts.
- **A NACL deny rule** on platform-managed subnets, protected by this SCP.
- **Detection**: `python -m detect smtp` / `smtp_outbound_fanout.sql` catches
  fan-out on 465/587/2525, which the default restriction does not cover.

**Trade-offs and gotchas**

- Learners who create a new VPC get a default NACL that allows everything.
  If labs allow VPC creation, the NACL rule only protects the platform VPC;
  the provider default and detection cover the rest.
- Statement 2 breaks labs that teach NACL associations. Scope it with a
  resource tag condition, or move those labs to another OU.
- Statement 4 breaks labs that teach SES production setup; such labs are
  rare and risky in a shared sandbox anyway.
