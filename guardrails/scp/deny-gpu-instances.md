# deny-gpu-instances.json

**What it does.** Blocks `ec2:RunInstances` for GPU and accelerator families
(`p*`, `g*`, `inf*`, `trn*`, `dl*`, `vt*`) and bare-metal sizes, and blocks
SageMaker jobs, notebooks and endpoints on GPU instance types.

**Why.** GPU instances are the main target of mining in cloud sandboxes, and
the most expensive thing a sandbox can run. A single launch request for a few
large GPU instances can cost more per hour than the rest of a sandbox
fleet.

**Attach to:** sandbox OUs. Labs that need a GPU should live in their own OU
with a narrow allow list (for example only `g4dn.xlarge`, count 1) enforced
by the lab's IAM policy, plus a service quota of a few vCPUs for the G family.

**Trade-offs and gotchas**

- `g*` is broad on purpose. If a future non-GPU family starts with `g`, it
  will be blocked too; review the patterns when AWS announces new families.
- `*.metal*` blocks every bare-metal size, GPU or not. Bare metal is rarely
  needed in labs and gives the user the whole host.
- EC2 Fleet, Spot Fleet and Auto Scaling launch through `RunInstances` with
  the caller's or a service role's permissions. Test those paths in your
  organization; service-linked roles are not restricted by SCPs.
- Other GPU paths exist (Batch compute environments, EKS node groups, Bedrock
  custom model training, Lightsail GPU bundles where offered). Cover the ones
  your labs allow, and rely on the GPU-launch detection plus service quotas
  for the rest.
- Lowering the account's EC2 vCPU quota for the P and G families to 0 is a
  good second layer that does not depend on instance type names.
