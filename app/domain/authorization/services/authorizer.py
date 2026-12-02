"""Access control rule evaluation (Authelia semantics, first matching rule wins).

A rule matches when every configured criterion matches:

* ``domain``: exact name, ``*.example.com`` (any subdomain), or placeholders
  ``{user}`` / ``{group}`` (e.g. ``{user}.home.example.com``)
* ``domain_regex``: full match; named groups ``User`` / ``Group`` bind to the subject
* ``resources``: regex searched in ``path?query``
* ``methods``: HTTP method list
* ``networks``: CIDRs or named networks (``access_control.networks``)
* ``subject``: list of AND-groups (``user:``, ``group:``, ``oauth2:client:``), OR-ed

When the subject is anonymous and a rule matches on everything *except* the subject,
evaluation stops with ``one_factor``: the user must sign in before subject-based
rules can be decided.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from app.domain.authorization.schemas.authorization import (
    AccessTargetSchema,
    SubjectSchema,
)
from app.infrastructure.config import (
    AccessControlConfig,
    AccessControlRuleConfig,
    Policy,
)

type _Network = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True)
class _CompiledRule:
    index: int
    policy: Policy
    domains: tuple[str, ...]
    domain_regexes: tuple[re.Pattern[str], ...]
    resources: tuple[re.Pattern[str], ...]
    methods: frozenset[str]
    networks: tuple[_Network, ...]
    subjects: tuple[tuple[str, ...], ...]
    uses_subject_placeholder: bool = field(default=False)


class Authorizer:
    def __init__(self, config: AccessControlConfig) -> None:
        self._default = config.default_policy
        named = {
            n.name: [ipaddress.ip_network(c, strict=False) for c in n.networks]
            for n in config.networks
        }
        self._rules = [self._compile(i, r, named) for i, r in enumerate(config.rules)]

    @staticmethod
    def _compile(
        index: int, rule: AccessControlRuleConfig, named: dict[str, list[_Network]]
    ) -> _CompiledRule:
        networks: list[_Network] = []
        for item in rule.networks:
            networks.extend(
                named.get(item) or [ipaddress.ip_network(item, strict=False)]
            )
        domains = tuple(d.lower() for d in rule.domain)
        regexes = tuple(re.compile(p, re.IGNORECASE) for p in rule.domain_regex)
        placeholder = any("{user}" in d or "{group}" in d for d in domains) or any(
            "User" in r.groupindex or "Group" in r.groupindex for r in regexes
        )
        return _CompiledRule(
            index=index,
            policy=rule.policy,
            domains=domains,
            domain_regexes=regexes,
            resources=tuple(re.compile(p) for p in rule.resources),
            methods=frozenset(rule.methods),
            networks=tuple(networks),
            subjects=tuple(tuple(group) for group in rule.subject),
            uses_subject_placeholder=placeholder,
        )

    @property
    def default_policy(self) -> Policy:
        return self._default

    def policy_for(self, target: AccessTargetSchema, subject: SubjectSchema) -> Policy:
        for rule in self._rules:
            if not self._matches_object(rule, target):
                continue
            if not self._matches_domain(rule, target.domain, subject):
                continue
            if rule.uses_subject_placeholder and subject.is_anonymous:
                return Policy.ONE_FACTOR
            if rule.subjects:
                if subject.is_anonymous:
                    return Policy.ONE_FACTOR
                if not any(self._matches_subject(g, subject) for g in rule.subjects):
                    continue
            return rule.policy
        return self._default

    def has_one_factor_rules(self) -> bool:
        return self._default is Policy.ONE_FACTOR or any(
            r.policy is Policy.ONE_FACTOR for r in self._rules
        )

    # ---- matchers ------------------------------------------------------------------

    @staticmethod
    def _matches_object(rule: _CompiledRule, target: AccessTargetSchema) -> bool:
        if rule.methods and target.method.upper() not in rule.methods:
            return False
        if rule.resources and not any(r.search(target.path) for r in rule.resources):
            return False
        if rule.networks:
            if not target.remote_ip:
                return False
            try:
                address = ipaddress.ip_address(target.remote_ip)
            except ValueError:
                return False
            if not any(address in network for network in rule.networks):
                return False
        return True

    def _matches_domain(
        self, rule: _CompiledRule, domain: str, subject: SubjectSchema
    ) -> bool:
        domain = domain.lower()
        for pattern in rule.domains:
            if self._match_domain_pattern(pattern, domain, subject):
                return True
        for regex in rule.domain_regexes:
            match = regex.fullmatch(domain)
            if match is None:
                continue
            groups = match.groupdict()
            if "User" in groups or "Group" in groups:
                if subject.is_anonymous:
                    return True  # decided after login (subject required)
                if (
                    "User" in groups
                    and groups["User"].lower() != subject.username.lower()
                ):
                    continue
                if "Group" in groups and groups["Group"].lower() not in {
                    g.lower() for g in subject.groups
                }:
                    continue
            return True
        return False

    @staticmethod
    def _match_domain_pattern(
        pattern: str, domain: str, subject: SubjectSchema
    ) -> bool:
        if "{user}" in pattern or "{group}" in pattern:
            if subject.is_anonymous:
                # Shape check only; the subject itself is decided after login.
                regex = re.escape(pattern)
                regex = regex.replace(r"\{user\}", "[^.]+").replace(
                    r"\{group\}", "[^.]+"
                )
                return re.fullmatch(regex, domain) is not None
            candidates = [pattern.replace("{user}", subject.username.lower())]
            if "{group}" in pattern:
                candidates = [
                    c.replace("{group}", g.lower())
                    for c in candidates
                    for g in subject.groups
                ]
            return domain in candidates
        if pattern.startswith("*."):
            return domain.endswith(pattern[1:])
        return domain == pattern

    @staticmethod
    def _matches_subject(group: tuple[str, ...], subject: SubjectSchema) -> bool:
        for item in group:
            kind, _, value = item.partition(":")
            if kind == "user":
                if subject.username != value:
                    return False
            elif kind == "group":
                if value not in subject.groups:
                    return False
            elif kind == "oauth2" and value.startswith("client:"):
                if subject.client_id != value.removeprefix("client:"):
                    return False
            else:
                return False
        return True
