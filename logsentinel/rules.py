"""Deterministic detection rules, each mapped to a MITRE ATT&CK technique."""
from dataclasses import dataclass


@dataclass
class Rule:
    rule_id: str
    name: str
    mitre: str
    severity: str

    def matches(self, w) -> bool:  # w = one feature-window row
        raise NotImplementedError


class BruteForce(Rule):
    def matches(self, w):
        return w.failures >= 10 and w.unique_users <= 2


class PasswordSpraying(Rule):
    def matches(self, w):
        return w.unique_users >= 5 and w.fail_ratio >= 0.8


class SuccessAfterFailures(Rule):
    def matches(self, w):
        return bool(w.success_after_fail)


class InvalidUserEnumeration(Rule):
    def matches(self, w):
        return w.invalid_users >= 5


RULES = [
    BruteForce("R-001", "SSH brute force", "T1110.001 Password Guessing", "HIGH"),
    PasswordSpraying("R-002", "Password spraying", "T1110.003 Password Spraying", "HIGH"),
    SuccessAfterFailures("R-003", "Successful login after repeated failures", "T1078 Valid Accounts", "CRITICAL"),
    InvalidUserEnumeration("R-004", "Username enumeration", "T1087 Account Discovery", "MEDIUM"),
]


def apply_rules(w):
    return [r for r in RULES if r.matches(w)]
