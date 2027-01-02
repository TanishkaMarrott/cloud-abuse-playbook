# Runbook: crypto-mining and GPU abuse

Someone uses a handed-out server or account to mine: CPU mining on ordinary
instances, or GPU mining on GPU instances they launch or are given. Signs:
sustained 100% CPU or GPU, long-lived outbound connections to mining pools,
GPU launches the lab does not need, launches in unusual regions.

Detections: `python -m detect mining` (`pool_port_connection`,
`gpu_instance_launch`), `mining_pool_connections.sql`, `mining_gpu_launches.sql`.
GuardDuty's crypto-currency finding types are a good second source; check
whether they agree. The types are listed in
[GuardDuty and Security Hub](../docs/guardduty-and-security-hub.md).

## 1. Triage (target: 10 minutes)

1. Corroborate the network signal. A pool-port connection alone is weak
   evidence. Look for at least one more:
   - DNS queries to pool hostnames (Route 53 Resolver query logs);
   - CPU or GPU pinned near 100% for hours (CloudWatch, or `nvidia-smi` on
     the platform's own servers);
   - known miner process names or a miner config file in the user's
     workload (only on servers you are allowed to inspect);
   - a matching cloud provider threat finding.
2. For GPU launches: is the instance type in the lab's allow list? Who launched
   it, from where, in which region, and during an active session?
3. Estimate the burn rate: instance count x hourly price. GPU abuse is
   usually the most expensive incident type per hour, so decide quickly.

## 2. Contain

1. **Stop the workload.**
   - On handed-out servers the platform owns: stop the container or VM and
     keep the disk. If your platform restarts stopped servers automatically,
     suspend the user's session first so it does not come back.
   - In sandbox accounts: as `PlatformAutomation`, stop the instances
     (`aws ec2 stop-instances`), or terminate them after a snapshot if you
     already have enough evidence.
2. **Stop new launches.** End the session. If launches came from a planted
   identity, quarantine the account (see [iam-backdoor.md](iam-backdoor.md)).
3. Check all allowed regions, not only the one in the finding. Miners often
   launch in several regions at once.
4. Look for the same user, pool addresses or wallet-like strings in other
   accounts and servers.

## 3. Eradicate

1. Terminate the instances. Delete launch templates, Auto Scaling groups,
   Spot requests, EC2 Fleet requests, Batch compute environments and EKS node
   groups that could start them again.
2. Delete AMIs and snapshots the user created (they may contain the miner
   for a quick relaunch).
3. On platform-owned servers, re-image rather than clean. Do not reuse a disk
   that ran someone else's miner.
4. Run account cleanup and confirm nothing GPU-related is left.

## 4. Recover

1. Return the account or server to the pool after cleanup.
2. Ban or restrict the user. Mining is a clear terms-of-service violation
   and rarely accidental.
3. Record the cost (instance-hours x price) for the incident record.

## 5. Lessons

- Should this lab be able to launch GPUs at all? If not, attach
  `deny-gpu-instances.json`; if yes, allow one exact type and set the P/G
  vCPU quota to just what one instance needs.
- Would the region guard have helped? Launches outside the watched regions
  are a strong signal on their own.
- Was the detection quick enough? A GPU-launch alert in near real time
  (EventBridge on `RunInstances`) is cheaper than a daily report.
