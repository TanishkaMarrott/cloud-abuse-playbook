"""How this playbook's patterns line up with Security Hub and GuardDuty.

RULES      every rule the detectors emit -> pattern, ASFF finding types, runbook
GUARDDUTY  GuardDuty finding types -> the pattern they support, and how strongly

The finding type names were checked against the "active finding types" table in
the GuardDuty user guide. AWS adds and retires types, so re-check now and then.
"""

from __future__ import annotations

from dataclasses import dataclass

RUNBOOKS = {
    "egress": "runbooks/egress-abuse.md",
    "iam": "runbooks/iam-backdoor.md",
    "mining": "runbooks/crypto-mining.md",
    "smtp": "runbooks/smtp-spam.md",
    "signups": "runbooks/fake-signups.md",
}


@dataclass(frozen=True)
class RuleMapping:
    pattern: str
    title: str
    asff_types: tuple[str, ...]  # namespace/category, from the ASFF types taxonomy

    @property
    def runbook(self) -> str:
        return RUNBOOKS[self.pattern]


RULES: dict[str, RuleMapping] = {
    "egress_volume_over_threshold": RuleMapping(
        "egress",
        "Large outbound data volume from an account",
        ("Unusual Behaviors/Network Flow", "Effects/Resource Consumption"),
    ),
    "protected_role_modified": RuleMapping(
        "iam", "Protected role changed by a sandbox principal", ("TTPs/Persistence",)
    ),
    "protected_role_attempt": RuleMapping(
        "iam", "Failed attempt to change a protected role", ("TTPs/Persistence",)
    ),
    "foreign_trust": RuleMapping(
        "iam", "Role made assumable from another account", ("TTPs/Persistence",)
    ),
    "persistence_credential": RuleMapping(
        "iam", "Long-lived credential created by a sandbox principal", ("TTPs/Persistence",)
    ),
    "activity_after_session": RuleMapping(
        "iam",
        "API activity while no session was active",
        ("TTPs/Persistence", "Unusual Behaviors/User"),
    ),
    "pool_port_connection": RuleMapping(
        "mining",
        "Long-lived connections to likely mining-pool ports",
        ("Effects/Resource Consumption", "Unusual Behaviors/Network Flow"),
    ),
    "gpu_instance_launch": RuleMapping(
        "mining", "Unexpected GPU instance launch", ("Effects/Resource Consumption",)
    ),
    "smtp_fanout": RuleMapping(
        "smtp", "Server contacted many mail servers", ("Unusual Behaviors/Network Flow",)
    ),
    "new_domain_burst": RuleMapping(
        "signups", "Burst of sign-ups from a new email domain", ("Unusual Behaviors/Application",)
    ),
}


@dataclass(frozen=True)
class GuardDutyMapping:
    pattern: str
    # "direct": the type describes this abuse. "supporting": it fits, but has
    # other common causes, so look for a second signal before acting.
    strength: str

    @property
    def runbook(self) -> str:
        return RUNBOOKS[self.pattern]


GUARDDUTY: dict[str, GuardDutyMapping] = {
    # Mining
    "CryptoCurrency:EC2/BitcoinTool.B": GuardDutyMapping("mining", "direct"),
    "CryptoCurrency:EC2/BitcoinTool.B!DNS": GuardDutyMapping("mining", "direct"),
    "CryptoCurrency:Runtime/BitcoinTool.B": GuardDutyMapping("mining", "direct"),
    "CryptoCurrency:Runtime/BitcoinTool.B!DNS": GuardDutyMapping("mining", "direct"),
    "CryptoCurrency:Lambda/BitcoinTool.B": GuardDutyMapping("mining", "direct"),
    "Impact:EC2/BitcoinDomainRequest.Reputation": GuardDutyMapping("mining", "direct"),
    "Impact:Runtime/BitcoinDomainRequest.Reputation": GuardDutyMapping("mining", "direct"),
    "Impact:Runtime/CryptoMinerExecuted": GuardDutyMapping("mining", "direct"),
    "Behavior:EC2/NetworkPortUnusual": GuardDutyMapping("mining", "supporting"),
    # Egress
    "Behavior:EC2/TrafficVolumeUnusual": GuardDutyMapping("egress", "direct"),
    "UnauthorizedAccess:EC2/TorRelay": GuardDutyMapping("egress", "direct"),
    "UnauthorizedAccess:EC2/TorClient": GuardDutyMapping("egress", "supporting"),
    # Mail spam
    "Backdoor:EC2/Spambot": GuardDutyMapping("smtp", "direct"),
    # IAM backdoors
    "Persistence:IAMUser/AnomalousBehavior": GuardDutyMapping("iam", "direct"),
    "AttackSequence:IAM/CompromisedCredentials": GuardDutyMapping("iam", "direct"),
    "PrivilegeEscalation:IAMUser/AnomalousBehavior": GuardDutyMapping("iam", "supporting"),
    "DefenseEvasion:IAMUser/AnomalousBehavior": GuardDutyMapping("iam", "supporting"),
    "Stealth:IAMUser/CloudTrailLoggingDisabled": GuardDutyMapping("iam", "supporting"),
    "UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B": GuardDutyMapping("iam", "supporting"),
    "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.InsideAWS": GuardDutyMapping(
        "iam", "supporting"
    ),
    "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS": GuardDutyMapping(
        "iam", "supporting"
    ),
}
