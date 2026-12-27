# region-guard.json

**What it does.** Denies every regional action outside `us-east-1` and
`us-west-2`. Global services (IAM, Organizations, STS, Route 53, CloudFront,
billing, support and a few others) are listed under `NotAction` so they keep
working, because their requests are sent to a fixed region.

**Why.** Abuse likes regions nobody watches. A miner in a region where the
platform has no flow logs or detectors is invisible. It also keeps cleanup
honest: cleanup only has to sweep the regions you allow.

**Attach to:** sandbox OUs.

**Trade-offs and gotchas**

- The `NotAction` list is based on the example in the AWS Organizations
  documentation. AWS adds global services over time: compare it with the
  current example before you use it, and test in a non-production OU.
- `kms:*` is exempt because some global services call KMS in their home
  region. If you do not use those features, you can remove it.
- Labs that teach multi-region features (S3 replication, global tables,
  cross-region failover) need a second allowed region; this example already
  allows two.
- `aws:RequestedRegion` is the region of the API endpoint, not where data
  ends up. It is a strong control for compute, weaker for data replication.
