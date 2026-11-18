"""Declarative server-owned approval rules. No expressions or client assertions."""
import fnmatch
import math


_OPERATORS = {"eq", "in", "lte", "gte", "glob"}


def validate_rules(rules):
    if not isinstance(rules, list):
        raise ValueError("approval.auto_approve must be a list")
    seen = set()
    for rule in rules:
        if not isinstance(rule, dict) or set(rule) - {"id", "service", "action", "when", "reason"}:
            raise ValueError("Invalid auto-approval rule fields")
        for key in ("id", "service", "action"):
            value = rule.get(key)
            if not isinstance(value, str) or not value or not value.isascii() or not all(c.isalnum() or c in '._-' for c in value):
                raise ValueError(f"Rule {key} must be an explicit nonempty identifier (no wildcards)")
        if rule['id'] in seen:
            raise ValueError("Duplicate auto-approval rule id")
        seen.add(rule['id'])
        if 'reason' in rule and (not isinstance(rule['reason'], str) or len(rule['reason']) > 500):
            raise ValueError("Rule reason must be text up to 500 characters")
        when = rule.get('when')
        if not isinstance(when, dict) or set(when) - {'params', 'facts'}:
            raise ValueError("Rule when must contain only params and/or facts ({} explicitly matches all)")
        for scope in when.values():
            if not isinstance(scope, dict):
                raise ValueError("Rule condition scope must be a mapping")
            for key, expected in scope.items():
                if not isinstance(key, str) or not key or key.startswith('_'):
                    raise ValueError("Invalid condition field")
                if isinstance(expected, dict):
                    if len(expected) != 1 or not set(expected) <= _OPERATORS:
                        raise ValueError("Condition requires one of eq/in/lte/gte/glob")
                    op, operand = next(iter(expected.items()))
                    if op == 'in' and (not isinstance(operand, list) or not operand or not all(_scalar(v) for v in operand)):
                        raise ValueError("in requires a nonempty scalar list")
                    if op == 'glob' and not isinstance(operand, str):
                        raise ValueError("glob requires a string")
                    if op in {'lte', 'gte'} and not _number(operand):
                        raise ValueError("Numeric comparison requires a finite number (not bool)")
                    if op == 'eq' and not _scalar(operand):
                        raise ValueError("eq requires a scalar")
                elif not _scalar(expected):
                    raise ValueError("Conditions require a scalar or operator mapping")
    return rules


def _number(value):
    return type(value) is int or (type(value) is float and math.isfinite(value))


def _scalar(value):
    return value is None or type(value) in {str, bool} or _number(value)


def _equal(actual, expected):
    # bool is a subclass of int in Python, but true must never match 1.
    return type(actual) is type(expected) and actual == expected


def _matches(actual, expected):
    if not isinstance(expected, dict):
        return _equal(actual, expected)
    op, value = next(iter(expected.items()))
    if op == 'eq':
        return _equal(actual, value)
    if op == 'in':
        return any(_equal(actual, v) for v in value)
    if op == 'glob':
        return isinstance(actual, str) and fnmatch.fnmatchcase(actual, value)
    if not _number(actual):
        return False
    return actual <= value if op == 'lte' else actual >= value


def matching_rule(rules, service, action, params, facts):
    """First fully matching rule wins; absent/unverifiable fields never match."""
    for rule in rules:
        if rule['service'] != service or rule['action'] != action:
            continue
        scopes = {'params': params, 'facts': facts}
        if all(key in scopes[scope] and _matches(scopes[scope][key], expected)
               for scope, fields in rule['when'].items() for key, expected in fields.items()):
            return {
                'rule': rule['id'],
                'reason': rule.get('reason') or f"Matched gateway rule {rule['id']}",
                'facts': {key: facts[key] for key in rule['when'].get('facts', {})},
            }
    return None
