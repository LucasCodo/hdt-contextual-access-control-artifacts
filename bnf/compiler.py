"""Parser, static well-formedness validator, and Rego v1 transpiler for the English BNF policy DSL."""

from dataclasses import dataclass
from datetime import datetime
import json
import re


class PolicyCompileError(ValueError):
    def __init__(self, code: str, message: str, position: int | None = None):
        self.code = code
        self.position = position
        super().__init__(f"{code}: {message}" if position is None else f"{code}@{position}: {message}")


HTTP_ACTIONS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})
MQTT_ACTIONS = frozenset({"PUBLISH", "SUBSCRIBE"})
ACTIONS = HTTP_ACTIONS | MQTT_ACTIONS
OPERATORS = frozenset({"==", "!=", "<", "<=", ">", ">=", "IN", "NOT_IN"})
ALLOWED_SUBJECT_FIELDS = frozenset({"id", "monitored", "profession", "admin", "unit", "organization"})
ALLOWED_CONTEXT_FIELDS = frozenset({"timestamp", "location"})
ALLOWED_PARAM_GROUPS = frozenset({"path", "query", "body", "topic"})

TOKEN_SPEC = (
    ("COMMENT", r"#[^\n]*"),
    ("WS", r"[ \t\r\n]+"),
    ("STRING", r'"([^"\\]|\\.)*"'),
    ("OP2", r"==|!=|<=|>="),
    ("OP1", r"[<>]"),
    ("PUNCT", r"[(),;{}]"),
    ("NUMBER", r"-?\d+(?:\.\d+)?"),
    ("FIELD", r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+"),
    ("IDENT", r"[A-Za-z_][A-Za-z0-9_]*"),
)
TOKEN_RE = re.compile("|".join(f"(?P<{name}>{pattern})" for name, pattern in TOKEN_SPEC))


@dataclass(frozen=True)
class Token:
    kind: str
    value: str
    pos: int


@dataclass(frozen=True)
class FieldRef:
    path: str


@dataclass(frozen=True)
class Literal:
    value: object


@dataclass(frozen=True)
class Comparison:
    left: object
    op: str
    right: object


@dataclass(frozen=True)
class ScopePred:
    unit_id: str


@dataclass(frozen=True)
class WindowPred:
    start: str
    end: str


@dataclass(frozen=True)
class AndExpr:
    left: object
    right: object


@dataclass(frozen=True)
class OrExpr:
    left: object
    right: object


@dataclass(frozen=True)
class LifecycleEpisode:
    event_id: str


@dataclass(frozen=True)
class LifecycleUntil:
    activate_event: str
    deactivate_event: str


@dataclass(frozen=True)
class LifecycleWindow:
    event_id: str
    duration_seconds: int


@dataclass(frozen=True)
class AccessTarget:
    action: str
    target: str
    is_set: bool


@dataclass(frozen=True)
class Rule:
    id: str
    accesses: tuple[AccessTarget, ...]
    condition: object
    lifecycle: object | None = None


def tokenize(source: str) -> list[Token]:
    tokens: list[Token] = []
    pos = 0
    while pos < len(source):
        match = TOKEN_RE.match(source, pos)
        if not match:
            raise PolicyCompileError("E_SYNTAX", f"Unexpected character {source[pos]!r}", pos)
        kind = match.lastgroup
        raw = match.group(kind)
        if kind not in {"WS", "COMMENT"}:
            if kind == "STRING":
                tokens.append(Token("STRING", json.loads(raw), match.start()))
            else:
                tokens.append(Token(kind, raw, match.start()))
        pos = match.end()
    return tokens


class Parser:
    def __init__(self, tokens: list[Token]):
        self.tokens = tokens
        self.idx = 0

    def peek(self) -> Token | None:
        return self.tokens[self.idx] if self.idx < len(self.tokens) else None

    def advance(self) -> Token:
        tok = self.peek()
        if tok is None:
            raise PolicyCompileError("E_SYNTAX", "Unexpected end of policy input")
        self.idx += 1
        return tok

    def match_keyword(self, word: str) -> bool:
        tok = self.peek()
        if tok is not None and tok.kind == "IDENT" and tok.value == word:
            self.idx += 1
            return True
        return False

    def expect_keyword(self, word: str) -> Token:
        tok = self.peek()
        if tok is None or tok.kind != "IDENT" or tok.value != word:
            got = tok.value if tok else "EOF"
            raise PolicyCompileError("E_SYNTAX", f"Expected keyword {word}, got {got}", tok.pos if tok else None)
        self.idx += 1
        return tok

    def expect_punct(self, char: str) -> Token:
        tok = self.peek()
        if tok is None or tok.kind != "PUNCT" or tok.value != char:
            got = tok.value if tok else "EOF"
            raise PolicyCompileError("E_SYNTAX", f"Expected '{char}', got {got}", tok.pos if tok else None)
        self.idx += 1
        return tok

    def parse_policy(self) -> list[Rule]:
        if self.peek() is None:
            raise PolicyCompileError("E_SYNTAX", "Policy must contain at least one rule")
        rules: list[Rule] = []
        while self.peek() is not None:
            rules.append(self.parse_rule())
        return rules

    def parse_rule(self) -> Rule:
        self.expect_keyword("RULE")
        id_tok = self.peek()
        if id_tok is None or id_tok.kind != "IDENT":
            raise PolicyCompileError("E_SYNTAX", "Expected rule identifier after RULE", id_tok.pos if id_tok else None)
        self.idx += 1
        self.expect_keyword("ALLOW")
        self.expect_keyword("ON")
        accesses = self.parse_access_list()
        self.expect_keyword("IF")
        cond = self.parse_cond()
        lifecycle = self.parse_lifecycle() if self.match_keyword("WHEN") else None
        self.expect_punct(";")
        return Rule(id_tok.value, tuple(accesses), cond, lifecycle)

    def parse_access_list(self) -> list[AccessTarget]:
        items = [self.parse_access_pair()]
        while self.match_keyword("OR"):
            items.append(self.parse_access_pair())
        return items

    def parse_access_pair(self) -> AccessTarget:
        act_tok = self.peek()
        if act_tok is None or act_tok.kind != "IDENT" or act_tok.value not in ACTIONS:
            raise PolicyCompileError(
                "E_SYNTAX",
                f"Expected valid action in {sorted(ACTIONS)}, got {act_tok.value if act_tok else 'EOF'}",
                act_tok.pos if act_tok else None,
            )
        self.idx += 1
        tgt_tok = self.peek()
        if tgt_tok is None or tgt_tok.kind not in {"STRING", "IDENT"}:
            raise PolicyCompileError("E_SYNTAX", "Expected object string or object set identifier", tgt_tok.pos if tgt_tok else None)
        self.idx += 1
        return AccessTarget(act_tok.value, tgt_tok.value, tgt_tok.kind == "IDENT")

    def parse_cond(self) -> object:
        expr = self.parse_conj()
        while self.match_keyword("OR"):
            expr = OrExpr(expr, self.parse_conj())
        return expr

    def parse_conj(self) -> object:
        expr = self.parse_atom()
        while self.match_keyword("AND"):
            expr = AndExpr(expr, self.parse_atom())
        return expr

    def parse_atom(self) -> object:
        tok = self.peek()
        if tok is None:
            raise PolicyCompileError("E_SYNTAX", "Unexpected end of condition")
        if tok.kind == "IDENT" and tok.value == "NOT":
            raise PolicyCompileError("E_FORBIDDEN_NEGATION", "Logical negation 'NOT' is forbidden to preserve monotonicity", tok.pos)
        if tok.kind == "PUNCT" and tok.value == "(":
            self.idx += 1
            inner = self.parse_cond()
            self.expect_punct(")")
            return inner
        return self.parse_pred()

    def parse_pred(self) -> object:
        tok = self.peek()
        if tok is None:
            raise PolicyCompileError("E_SYNTAX", "Expected predicate", None)
        if tok.kind == "IDENT" and tok.value == "SCOPE":
            self.idx += 1
            self.expect_punct("(")
            unit_tok = self.expect_string("SCOPE expects unit identifier string")
            self.expect_punct(")")
            return ScopePred(unit_tok.value)
        if tok.kind == "IDENT" and tok.value == "WINDOW":
            self.idx += 1
            self.expect_punct("(")
            start_tok = self.expect_string("WINDOW expects RFC-3339 start string")
            self.expect_punct(",")
            end_tok = self.expect_string("WINDOW expects RFC-3339 end string")
            self.expect_punct(")")
            return WindowPred(start_tok.value, end_tok.value)
        left = self.parse_term()
        op_tok = self.peek()
        if op_tok is None or op_tok.value not in OPERATORS or op_tok.kind not in {"OP1", "OP2", "IDENT"}:
            raise PolicyCompileError(
                "E_SYNTAX",
                f"Expected comparison operator, got {op_tok.value if op_tok else 'EOF'}",
                op_tok.pos if op_tok else None,
            )
        self.idx += 1
        right = self.parse_term()
        return Comparison(left, op_tok.value, right)

    def expect_string(self, msg: str) -> Token:
        tok = self.peek()
        if tok is None or tok.kind != "STRING":
            raise PolicyCompileError("E_SYNTAX", msg, tok.pos if tok else None)
        self.idx += 1
        return tok

    def parse_term(self) -> object:
        tok = self.peek()
        if tok is None:
            raise PolicyCompileError("E_SYNTAX", "Expected term", None)
        if tok.kind == "PUNCT" and tok.value == "{":
            self.idx += 1
            items = [self.parse_literal_only()]
            while self.peek() and self.peek().kind == "PUNCT" and self.peek().value == ",":
                self.idx += 1
                items.append(self.parse_literal_only())
            self.expect_punct("}")
            return Literal(tuple(items))
        if tok.kind == "FIELD":
            self.idx += 1
            return FieldRef(tok.value)
        return Literal(self.parse_literal_only())

    def parse_literal_only(self) -> object:
        tok = self.peek()
        if tok is None:
            raise PolicyCompileError("E_SYNTAX", "Expected literal", None)
        if tok.kind == "STRING":
            self.idx += 1
            return tok.value
        if tok.kind == "NUMBER":
            self.idx += 1
            return float(tok.value) if "." in tok.value else int(tok.value)
        if tok.kind == "IDENT" and tok.value.lower() in {"true", "false"}:
            self.idx += 1
            return tok.value.lower() == "true"
        raise PolicyCompileError("E_SYNTAX", f"Invalid literal {tok.value!r}", tok.pos)

    def parse_lifecycle(self) -> object:
        if self.match_keyword("EPISODE"):
            ev = self.expect_string("EPISODE expects event type string")
            return LifecycleEpisode(ev.value)
        if self.match_keyword("EVENT"):
            ev = self.expect_string("EVENT expects activation event string")
            if self.match_keyword("UNTIL"):
                deact = self.expect_string("UNTIL expects deactivation event string")
                return LifecycleUntil(ev.value, deact.value)
            if self.match_keyword("FOR"):
                num_tok = self.peek()
                if num_tok is None or num_tok.kind != "NUMBER" or "." in num_tok.value:
                    raise PolicyCompileError("E_INVALID_LIFECYCLE", "FOR expects integer seconds", num_tok.pos if num_tok else None)
                self.idx += 1
                return LifecycleWindow(ev.value, int(num_tok.value))
            raise PolicyCompileError("E_SYNTAX", "Expected UNTIL or FOR after EVENT")
        tok = self.peek()
        raise PolicyCompileError("E_SYNTAX", f"Expected EPISODE or EVENT after WHEN, got {tok.value if tok else 'EOF'}", tok.pos if tok else None)


def parse_policy(source: str) -> list[Rule]:
    return Parser(tokenize(source)).parse_policy()


def _iter_predicates(node: object):
    if isinstance(node, (AndExpr, OrExpr)):
        yield from _iter_predicates(node.left)
        yield from _iter_predicates(node.right)
    else:
        yield node


def _parse_rfc3339(text: str) -> datetime:
    if not isinstance(text, str) or ("T" not in text):
        raise PolicyCompileError("E_INVALID_WINDOW", f"Invalid RFC-3339 timestamp: {text!r}")
    normalized = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise PolicyCompileError("E_INVALID_WINDOW", f"Invalid RFC-3339 timestamp: {text!r}") from exc
    if dt.tzinfo is None:
        raise PolicyCompileError("E_INVALID_WINDOW", f"Timestamp missing timezone offset: {text!r}")
    return dt


def validate_policy(
    rules: list[Rule],
    catalog: dict[str, str],
    object_sets: dict[str, tuple[str, list[str]]],
    unit_graph: dict[str, list[str]],
) -> None:
    seen_ids: set[str] = set()
    for rule in rules:
        if rule.id in seen_ids:
            raise PolicyCompileError("E_DUPLICATE_RULE_ID", f"Duplicate rule ID {rule.id}")
        seen_ids.add(rule.id)

        for access in rule.accesses:
            if access.is_set:
                if access.target not in object_sets:
                    raise PolicyCompileError("E_UNKNOWN_OBJECT", f"Unknown object set {access.target}")
                kind, _ = object_sets[access.target]
            else:
                if access.target not in catalog:
                    raise PolicyCompileError("E_UNKNOWN_OBJECT", f"Uncataloged object {access.target!r}")
                kind = catalog[access.target]
            allowed_actions = HTTP_ACTIONS if kind == "http" else MQTT_ACTIONS
            if access.action not in allowed_actions:
                raise PolicyCompileError(
                    "E_ACTION_INCOMPATIBLE",
                    f"Action {access.action} incompatible with {kind} object {access.target!r}",
                )

        for pred in _iter_predicates(rule.condition):
            if isinstance(pred, ScopePred):
                if pred.unit_id not in unit_graph:
                    raise PolicyCompileError("E_UNKNOWN_UNIT", f"Unknown unit {pred.unit_id!r} in SCOPE")
            elif isinstance(pred, WindowPred):
                start_dt = _parse_rfc3339(pred.start)
                end_dt = _parse_rfc3339(pred.end)
                if start_dt >= end_dt:
                    raise PolicyCompileError("E_INVALID_WINDOW", f"Empty or inverted WINDOW({pred.start}, {pred.end})")
            elif isinstance(pred, Comparison):
                for term in (pred.left, pred.right):
                    if isinstance(term, FieldRef):
                        parts = term.path.split(".")
                        root = parts[0]
                        if root == "subject":
                            if len(parts) != 2 or parts[1] not in ALLOWED_SUBJECT_FIELDS:
                                raise PolicyCompileError("E_UNKNOWN_FIELD", f"Unknown subject field {term.path}")
                        elif root == "context":
                            if len(parts) != 2 or parts[1] not in ALLOWED_CONTEXT_FIELDS:
                                raise PolicyCompileError("E_UNKNOWN_FIELD", f"Unknown context field {term.path}")
                        elif root == "param":
                            if len(parts) != 3 or parts[1] not in ALLOWED_PARAM_GROUPS:
                                raise PolicyCompileError("E_UNKNOWN_FIELD", f"Invalid parameter reference {term.path}")
                        else:
                            raise PolicyCompileError("E_UNKNOWN_FIELD", f"Unknown attribute root {term.path}")

        if isinstance(rule.lifecycle, LifecycleWindow):
            if rule.lifecycle.duration_seconds <= 0 or not rule.lifecycle.event_id.strip():
                raise PolicyCompileError("E_INVALID_LIFECYCLE", "FOR duration must be positive and event non-empty")
        elif isinstance(rule.lifecycle, LifecycleUntil):
            if not rule.lifecycle.activate_event.strip() or not rule.lifecycle.deactivate_event.strip():
                raise PolicyCompileError("E_INVALID_LIFECYCLE", "UNTIL events must be non-empty")
            if rule.lifecycle.activate_event == rule.lifecycle.deactivate_event:
                raise PolicyCompileError("E_INVALID_LIFECYCLE", "Activation and deactivation events must differ")
        elif isinstance(rule.lifecycle, LifecycleEpisode):
            if not rule.lifecycle.event_id.strip():
                raise PolicyCompileError("E_INVALID_LIFECYCLE", "EPISODE event name must be non-empty")


def _to_dnf(node: object) -> list[list[object]]:
    if isinstance(node, OrExpr):
        return _to_dnf(node.left) + _to_dnf(node.right)
    if isinstance(node, AndExpr):
        return [left + right for left in _to_dnf(node.left) for right in _to_dnf(node.right)]
    return [[node]]


def _rego_expr(term: object) -> str:
    if isinstance(term, FieldRef):
        parts = term.path.split(".")
        if parts[0] == "param":
            return f"input.parameters.{parts[1]}.{parts[2]}"
        return f"input.{term.path}"
    assert isinstance(term, Literal)
    val = term.value
    if isinstance(val, tuple):
        return "{" + ", ".join(json.dumps(item, ensure_ascii=False) for item in val) + "}"
    return json.dumps(val, ensure_ascii=False)


def _rego_pred(pred: object, ablate_scope: bool, ablate_time: bool) -> list[str]:
    if isinstance(pred, ScopePred):
        return [] if ablate_scope else [f"within_scope(input.subject.unit, {json.dumps(pred.unit_id)})"]
    if isinstance(pred, WindowPred):
        return [] if ablate_time else [f"within_window({json.dumps(pred.start)}, {json.dumps(pred.end)})"]
    assert isinstance(pred, Comparison)
    lhs = _rego_expr(pred.left)
    rhs = _rego_expr(pred.right)
    if pred.op == "IN":
        return [f"{lhs} in {rhs}"]
    if pred.op == "NOT_IN":
        return [f"not {lhs} in {rhs}"]
    return [f"{lhs} {pred.op} {rhs}"]


def _rego_lifecycle(lifecycle: object | None, ablate_clinical: str | None) -> tuple[bool, list[str]]:
    if lifecycle is None:
        return True, []
    if ablate_clinical == "restrictive":
        return False, []
    if ablate_clinical == "permissive":
        return True, []
    if isinstance(lifecycle, LifecycleEpisode):
        return True, [f"episode_active({json.dumps(lifecycle.event_id)})"]
    if isinstance(lifecycle, LifecycleUntil):
        return True, [f"event_until_active({json.dumps(lifecycle.activate_event)}, {json.dumps(lifecycle.deactivate_event)})"]
    if isinstance(lifecycle, LifecycleWindow):
        return True, [f"event_window_active({json.dumps(lifecycle.event_id)}, {lifecycle.duration_seconds})"]
    raise AssertionError(f"Unsupported lifecycle node {lifecycle!r}")


def transpile_to_rego(
    rules: list[Rule],
    package: str = "hdt.bnf",
    object_sets: dict[str, tuple[str, list[str]]] | None = None,
    *,
    ablate_scope: bool = False,
    ablate_time: bool = False,
    ablate_clinical: str | None = None,
    include_rules: set[str] | None = None,
) -> str:
    sets_map = object_sets or {}
    used_helpers: set[str] = set()
    used_sets: set[str] = set()
    blocks: list[str] = []

    for rule in rules:
        if include_rules is not None and rule.id not in include_rules:
            continue
        include_rule, lc_lines = _rego_lifecycle(rule.lifecycle, ablate_clinical)
        if not include_rule:
            continue
        for line in lc_lines:
            used_helpers.add(line.split("(", 1)[0])

        for access in rule.accesses:
            obj_expr = f"input.object in {access.target.lower()}" if access.is_set else f"input.object == {json.dumps(access.target)}"
            if access.is_set:
                used_sets.add(access.target)
            for conj in _to_dnf(rule.condition):
                cond_lines = [
                    f"input.action == {json.dumps(access.action)}",
                    obj_expr,
                ]
                for pred in conj:
                    plines = _rego_pred(pred, ablate_scope, ablate_time)
                    for pl in plines:
                        if pl.startswith(("within_scope(", "within_window(")):
                            used_helpers.add(pl.split("(", 1)[0])
                    cond_lines.extend(plines)
                cond_lines.extend(lc_lines)
                body = "\n".join(f"\t{line}" for line in cond_lines)
                blocks.append(f'matched_rules contains {json.dumps(rule.id)} if {{\n{body}\n}}')

    out = [
        f"package {package}",
        "",
        "import rego.v1",
        "",
        "default allow := false",
        "",
        "allow if count(matched_rules) > 0",
        "",
        'decision := {"allow": allow, "rules": sort(matched_rules)}',
        "",
    ]
    for set_name in sorted(used_sets):
        _, members = sets_map[set_name]
        lines = ",\n".join(f"\t{json.dumps(m)}" for m in members)
        out.append(f"{set_name.lower()} := {{\n{lines},\n}}")
        out.append("")

    if "within_scope" in used_helpers:
        out.extend([
            "within_scope(unit, ref_unit) if {",
            "\treachable := graph.reachable(data.organization.unit_graph, {ref_unit})",
            "\tunit in reachable",
            "}",
            "",
        ])
    if "within_window" in used_helpers:
        out.extend([
            "within_window(start_ts, end_ts) if {",
            "\tt := time.parse_rfc3339_ns(input.context.timestamp)",
            "\tt >= time.parse_rfc3339_ns(start_ts)",
            "\tt < time.parse_rfc3339_ns(end_ts)",
            "}",
            "",
        ])
    if "episode_active" in used_helpers:
        out.extend([
            "episode_active(event_type) if {",
            "\tevent_type in data.active_episodes",
            "}",
            "",
        ])
    if "event_until_active" in used_helpers:
        out.extend([
            "event_until_active(activate_ev, deactivate_ev) if {",
            '\tkey := sprintf("%s->%s", [activate_ev, deactivate_ev])',
            "\tdata.active_event_latches[key] == true",
            "}",
            "",
        ])
    if "event_window_active" in used_helpers:
        out.extend([
            "event_window_active(event_type, dur_seconds) if {",
            "\tstarted_at := data.active_event_windows[event_type]",
            "\tt := time.parse_rfc3339_ns(input.context.timestamp)",
            "\tt0 := time.parse_rfc3339_ns(started_at)",
            "\tt >= t0",
            "\tt < t0 + (dur_seconds * 1000000000)",
            "}",
            "",
        ])
    out.extend(blocks)
    return "\n".join(out) + "\n"
