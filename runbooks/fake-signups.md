# Runbook: bulk fake sign-ups

Someone registers many accounts in a short time, usually from a newly
registered or disposable email domain, to farm free tiers, trial credits or
sandbox accounts, or to stage the other abuse patterns in this playbook at
scale.

Detections: `python -m detect signups` (`new_domain_burst`),
`signup_new_domain_burst.sql`.

## 1. Triage (target: 15 minutes)

1. Look at the burst: domain, first-seen date, count, time span, number of
   source networks, user agents.
2. Signs of automation (any two make it very likely):
   - random-looking local parts (`k3j9x2ab@...`);
   - one user agent, especially a script library;
   - most sign-ups from a few networks;
   - sign-ups at regular intervals;
   - every new account requests the same lab or resource within minutes.
3. Look up the domain: when was it registered, does it have MX records,
   does it appear on public disposable-domain lists? A domain registered
   last week with no website is a strong signal.
4. Rule out the obvious benign cases: a company or class onboarding a group
   (established domain, one office network, normal names), or a marketing
   campaign that just launched.
5. Check what the new accounts did: how many got cloud accounts or servers,
   and are any of those accounts already showing other detections?

## 2. Contain

1. **Block the domain at sign-up** (and at the step that hands out resources,
   in case accounts already exist). Blocking at the resource-assignment step
   matters more than blocking sign-up: it stops existing fake accounts too.
2. **Quarantine live resources** held by accounts in the burst: end sessions,
   stop servers. Do this in bulk; checking each account by hand takes too long.
3. If the burst came from a few networks, rate-limit or challenge (CAPTCHA,
   email/phone verification) sign-ups from those networks for a while.
   Avoid permanent IP blocks: they age badly and hit shared networks.

## 3. Eradicate

1. Disable the fake user accounts. Keep the records for the investigation.
2. Run the other detections over every cloud account the burst touched,
   because fake accounts are often the start of mining, egress or spam abuse.
3. Clean up those cloud accounts and return them to the pool.

## 4. Recover

1. Review the domain block after a while. Disposable domains are rarely
   reused for long, so a permanent block list keeps growing; prefer blocking
   the "new domain + burst" pattern over individual domains.
2. If any real users were caught (false positives), restore them and say
   sorry.

## 5. Lessons

- Should resource hand-out wait until an account has some history (email
  verified, a short delay, a credit card, a phone number)?
- Is there a per-network or per-device limit on how many accounts can request
  resources in a time window?
- Would a public disposable-domain list have caught this domain? Use one as a
  signal, not as the only control.
