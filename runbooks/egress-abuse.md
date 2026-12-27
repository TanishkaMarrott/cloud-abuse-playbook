# Runbook: data egress abuse

A sandbox account pushes hundreds of GB to the internet: a proxy or VPN exit,
restreaming video, seeding files, or bulk data transfer. Data transfer out is
billed per GB, so a few accounts can add up to a large bill within a day.

Detections: `python -m detect egress`, `detections/athena/egress_by_account_day.sql`,
drill-down with `egress_top_destinations.sql`.

## 1. Triage (target: 10 minutes)

1. Confirm the volume. Run the drill-down query for the flagged account and
   day. Note the source host, top destinations, ports and the time range.
2. Classify the pattern:

   | Pattern | Likely cause |
   |---|---|
   | One host, many client IPs, server-side port such as 1080, 3128, 8080, 51820 (UDP) | proxy / VPN exit |
   | One host, a few destinations, steady rate for hours, RTMP (1935) or 443 | restreaming / bulk upload |
   | Traffic to a package mirror, artifact store or the lab's own endpoint | probably legitimate; check the lab |

3. Check whether the lab needs large outbound transfers. Most do not.
4. Check the session: is it still active, who has it, and does the same user
   have other active sessions? Search the other accounts for the same
   destinations.
5. Decide: abuse, lab bug, or false positive. If unsure and volume is still
   growing, contain anyway; containment is reversible.

## 2. Contain

In this order. Each step is reversible.

1. **Cut the traffic.** As `PlatformAutomation`, replace the instance's
   security groups with an isolation group that has no outbound rules:

   ```bash
   aws ec2 modify-instance-attribute --instance-id i-0aaa00000000000a1 \
       --groups sg-0isolation000000000
   ```

   Existing connections tracked by the old security group can survive this
   change for a while. If traffic does not stop within a few minutes, stop the
   instance (stopping keeps the disk for evidence).
2. **End the session** in the platform and prevent new sessions for the user.
3. If the account has more than one offending host, or you see IAM changes,
   move the account to the `quarantine` OU (see `iam-backdoor.md`).
4. Block the destinations at the platform level only if they are clearly
   malicious infrastructure. Proxy clients are usually ordinary users and
   blocking them achieves nothing.

## 3. Eradicate

1. Snapshot the instance root volume for evidence, then terminate the instance.
2. Look for other things that send traffic: other instances, Lightsail,
   containers on ECS/EKS, NAT gateways, Global Accelerator, CloudFront
   distributions pointing at the host.
3. Run normal account cleanup. Check it actually completed.

## 4. Recover

1. Return the account to the pool only after cleanup is verified.
2. Ban or restrict the user according to your terms of service. Record the
   reason with a link to the evidence.
3. Estimate the cost (GB x data transfer rate) for the incident record.

## 5. Lessons

- Was the detection fast enough? Daily totals catch a full day's abuse after
  the fact. Consider an hourly version of the query with a lower threshold,
  or a cost anomaly alert on data transfer.
- Could egress be capped per lab? Options: outbound only through a proxy or
  NAT you control with bandwidth limits; an egress allow list for labs that
  only need package mirrors; a per-account budget action.
- Did the same user or the same destinations show up before?
