# Runbook: outbound mail spam

A server sends mail directly to many recipient mail servers, usually spam or
phishing. Consequences go beyond cost: your IP ranges end up on blocklists,
the cloud provider may restrict your account, and other customers who share
the IP space suffer.

Detections: `python -m detect smtp` (`smtp_fanout`), `smtp_outbound_fanout.sql`.
An abuse report forwarded by the cloud provider is often the first signal;
treat it as a confirmed detection.

## 1. Triage (target: 10 minutes)

1. Check the fan-out: number of distinct mail servers, ports, accepted vs
   rejected flows. A legitimate app talks to one or two relays.
2. Rejected flows on port 25 mean the provider's default restriction or your
   NACL stopped them. That is still an incident (intent is clear), but less
   urgent than accepted flows on 465/587/2525, which usually go to an
   authenticated relay the abuser controls or compromised.
3. Check whether the lab teaches mail. If it does, the lab should use a relay
   on the allow list; anything else is still suspicious.
4. Check for SES use in the account: `SendEmail` / `SendRawEmail` volume in
   CloudTrail, and whether a production access request was made.

## 2. Contain

1. Swap the server's security groups for the isolation group (no outbound
   rules), or stop the server. Keep the disk.
2. End the session and suspend the user.
3. If SES was used: disable sending for the account
   (`aws sesv2 put-account-sending-attributes --no-sending-enabled`).
4. If an abuse report came in, answer it with what you did and when. Providers
   look for a fast, specific response.

## 3. Eradicate

1. Snapshot, then terminate the server. Re-image platform-owned servers.
2. Remove any SES identities, SMTP credentials (IAM users created for SES SMTP
   count as planted credentials too), and relay configuration.
3. Check whether the server's public IP is on public blocklists. If it is
   an Elastic IP, release it instead of returning it to the pool.

## 4. Recover

1. Return the account or server to the pool after cleanup.
2. If your IP ranges were listed, follow each blocklist's delisting process
   after the source is gone.

## 5. Lessons

- Never request removal of the provider's port 25 restriction for sandbox
  accounts.
- Is the NACL rule denying outbound 25 in place, and protected by
  `smtp-egress-guard.json`?
- Do any labs actually need 465/587? If not, deny those in the NACL too.
