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
    PolicyExplanationSchema,
    RuleEvaluationSchema,
    RuleMatch,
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

    def explain(
        self, target: AccessTargetSchema, subject: SubjectSchema
    ) -> PolicyExplanationSchema:
        """Evaluate every rule (not only up to the first match), for diagnostics.

        Same decision as ``policy_for`` — the hot path stays the short-circuit loop.
        """
        evaluations = [self._evaluate(rule, target, subject) for rule in self._rules]
        decisive = next((e for e in evaluations if e.result != "no_match"), None)
        if decisive is None:
            policy = self._default
        elif decisive.result == "requires_login":
            policy = Policy.ONE_FACTOR
        else:
            policy = decisive.policy
        return PolicyExplanationSchema(
            rules=evaluations,
            decisive_rule=decisive.index if decisive is not None else None,
            policy=policy,
        )

    def _evaluate(
        self, rule: _CompiledRule, target: AccessTargetSchema, subject: SubjectSchema
    ) -> RuleEvaluationSchema:
        methods = self._matches_methods(rule, target) if rule.methods else None
        resources = self._matches_resources(rule, target) if rule.resources else None
        networks = self._matches_networks(rule, target) if rule.networks else None
        domain = self._matches_domain(rule, target.domain, subject)
        subject_match: RuleMatch | None = None
        if rule.uses_subject_placeholder and subject.is_anonymous:
            subject_match = "requires_login"
        elif rule.subjects:
            if subject.is_anonymous:
                subject_match = "requires_login"
            elif any(self._matches_subject(g, subject) for g in rule.subjects):
                subject_match = "match"
            else:
                subject_match = "no_match"
        result: RuleMatch
        if not domain or False in (methods, resources, networks):
            result = "no_match"
        else:
            result = subject_match if subject_match is not None else "match"
        return RuleEvaluationSchema(
            index=rule.index,
            policy=rule.policy,
            domain=domain,
            resources=resources,
            methods=methods,
            networks=networks,
            subject=subject_match,
            result=result,
        )

    def has_one_factor_rules(self) -> bool:
        return self._default is Policy.ONE_FACTOR or any(
            r.policy is Policy.ONE_FACTOR for r in self._rules
        )

    # ---- matchers ------------------------------------------------------------------

    @classmethod
    def _matches_object(cls, rule: _CompiledRule, target: AccessTargetSchema) -> bool:
        return (
            (not rule.methods or cls._matches_methods(rule, target))
            and (not rule.resources or cls._matches_resources(rule, target))
            and (not rule.networks or cls._matches_networks(rule, target))
        )

    @staticmethod
    def _matches_methods(rule: _CompiledRule, target: AccessTargetSchema) -> bool:
        return target.method.upper() in rule.methods

    @staticmethod
    def _matches_resources(rule: _CompiledRule, target: AccessTargetSchema) -> bool:
        return any(r.search(target.path) for r in rule.resources)

    @staticmethod
    def _matches_networks(rule: _CompiledRule, target: AccessTargetSchema) -> bool:
        if not target.remote_ip:
            return False
        try:
            address = ipaddress.ip_address(target.remote_ip)
        except ValueError:
            return False
        return any(address in network for network in rule.networks)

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
