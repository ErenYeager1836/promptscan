"""
Intraprocedural taint analysis for LLM-integrated Python code.

Design notes
------------
The analyser is a forward, flow-sensitive walk over the statements of a scope
(module body, function body, lambda) that maintains an environment mapping
variable *keys* to sets of `TaintLabel`. A key is either a plain identifier
(`user_text`) or a short attribute chain (`self.last_reply`), which is enough
to follow the `self.x = ...` idiom without a full points-to analysis.

Three taint kinds are tracked:

* `UNTRUSTED`  - attacker-influenced data (HTTP request, stdin, argv, fetched
                 page bodies, DB/retriever rows, file contents).
* `LLM_OUTPUT` - anything derived from a model response.
* `SECRET`     - credentials from `os.environ`, secret managers, or literals
                 assigned to credential-shaped identifiers.

Each label carries `via_interpolation`, set when the taint was acquired
through an f-string, `%`, `+`, or `.format()`. That single bit is what lets
PS-101 separate "untrusted text spliced into the prompt body" (an injection)
from "untrusted text passed as a discrete user-role message" (the intended
design of every chat API), which is the main source of noise in naive
LLM-prompt rules.

Three deliberate imprecisions, documented rather than hidden:

* Branches are analysed independently and their environments unioned, so the
  result is a may-analysis (over-approximation) across `if`/`try` arms.
* Loop bodies are analysed once silently to approximate loop-carried taint,
  then once for reporting, so findings are not duplicated per iteration.
* Cross-function flow is resolved for one round within a single file
  (argument taint into parameters, and return-value taint back out). Flow
  across module boundaries is not modelled at all.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from promptscan import registry as sig
from promptscan.registry import SignatureRegistry


class TaintKind(str, Enum):
    """Categories of tainted data tracked by the analyser."""
    UNTRUSTED = "UNTRUSTED"
    LLM_OUTPUT = "LLM_OUTPUT"
    SECRET = "SECRET"


@dataclass(frozen=True)
class TaintLabel:
    """
    A single taint fact: what kind of data, where it entered, and whether it
    reached its current position through string interpolation.
    """
    kind: TaintKind
    origin_line: int
    origin_desc: str
    via_interpolation: bool = False

    def interpolated(self) -> "TaintLabel":
        if self.via_interpolation:
            return self
        return replace(self, via_interpolation=True)


TaintSet = Set[TaintLabel]


def _of_kind(labels: Iterable[TaintLabel], kind: TaintKind) -> List[TaintLabel]:
    return [lbl for lbl in labels if lbl.kind == kind]


# ---------------------------------------------------------------------------
# Name resolution helpers
# ---------------------------------------------------------------------------

def dotted_name(node: ast.AST) -> Optional[str]:
    """
    Resolves an expression to a dotted path when it is a pure name/attribute
    chain: `os.path.join` -> "os.path.join", `self._client.messages` ->
    "self._client.messages". Returns None for anything else.
    """
    parts: List[str] = []
    current: ast.AST = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
    elif isinstance(current, ast.Call):
        # `ChatOpenAI().invoke` -> treat the constructor name as the root so
        # that `ChatOpenAI().invoke` resolves rather than failing outright.
        inner = dotted_name(current.func)
        if inner is None:
            return None
        parts.append(inner)
    else:
        return None
    parts.reverse()
    return ".".join(parts)


def call_name(node: ast.Call) -> Optional[str]:
    """Resolves the dotted name of the function being called."""
    return dotted_name(node.func)


def method_name(node: ast.Call) -> Optional[str]:
    """
    Final name segment of a call, even when the receiver is not a resolvable
    dotted path. `"x {}".format(v)` has no dotted name at all, yet its method
    name is `format` - and `.format()`/`.join()` on literal receivers is the
    single most common way untrusted text is spliced into a prompt.
    """
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    if isinstance(node.func, ast.Name):
        return node.func.id
    return last_segment(dotted_name(node.func))


def expr_key(node: ast.AST) -> Optional[str]:
    """
    Environment key for an assignable expression. Only plain names and short
    attribute chains are keyed; subscripts and calls are not.
    """
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return dotted_name(node)
    return None


def last_segment(dotted: Optional[str]) -> Optional[str]:
    if not dotted:
        return None
    return dotted.rsplit(".", 1)[-1]


#: String methods that return a value derived from the receiver (and, for a
#: couple of them, from the arguments too).
PASSTHROUGH_METHODS = frozenset({
    "strip", "lstrip", "rstrip", "lower", "upper", "title", "capitalize",
    "split", "rsplit", "splitlines", "partition", "encode", "decode",
    "replace", "removeprefix", "removesuffix", "casefold", "expandtabs",
    "get", "pop", "setdefault", "copy", "items", "keys", "values",
    "read", "readline", "readlines", "getvalue", "to_dict", "dict",
    "model_dump", "model_dump_json", "json", "text", "content",
})

#: Methods whose *arguments* also flow into the result.
ARG_PROPAGATING_METHODS = frozenset({"join", "format", "format_map", "append", "extend", "add"})

#: Keyed lookups. The *key* does not flow into the result - `ALLOWED[user_key]`
#: returns application-owned data however untrusted the key is - but the
#: default does. Propagating the key here is a false-positive generator,
#: because selecting among trusted values by untrusted key is the standard way
#: to make untrusted input safe.
KEYED_LOOKUP_METHODS = frozenset({"get", "pop", "setdefault", "getdefault"})

#: Argument-position overrides for prompt extraction on Tier 2 methods.
POSITIONAL_PROMPT_CALLS = frozenset({
    "invoke", "ainvoke", "run", "arun", "predict", "apredict", "stream",
    "astream", "batch", "abatch", "call", "acall", "complete", "acomplete",
    "chat", "achat", "query", "generate", "agenerate", "predict_messages",
    "generate_content", "generate_content_async", "send_message",
    "text_completion", "apply",
})

#: Message role literals recognised in `[("system", "...")]` style message lists.
ROLE_LITERALS = {
    "system": "system",
    "developer": "system",
    "user": "user",
    "human": "user",
    "assistant": "assistant",
    "ai": "assistant",
    "tool": "tool",
    "function": "tool",
}

#: Dict keys that hold message text.
CONTENT_KEYS = frozenset({"content", "text", "parts", "prompt", "value", "message"})

#: Annotations that identify a parameter as an inbound request payload.
REQUEST_ANNOTATIONS = frozenset({
    "Request", "WebSocket", "UploadFile", "HttpRequest", "ASGIRequest",
})

#: FastAPI parameter markers whose defaults denote request-supplied values.
REQUEST_PARAM_MARKERS = frozenset({
    "Body", "Query", "Form", "Header", "Cookie", "Path", "File", "Field",
})

#: Decorator suffixes that mark a function as an HTTP route handler.
ROUTE_DECORATOR_SUFFIXES = (
    "route", "get", "post", "put", "patch", "delete", "head", "options",
    "websocket", "api_route", "add_api_route", "on_event", "middleware",
)

#: Decorator roots that make the above verbs credible as routes.
ROUTE_DECORATOR_ROOTS = (
    "app", "router", "api", "blueprint", "bp", "server", "mcp", "fastapi",
    "web", "site", "v1", "routes",
)

#: Annotations identifying a parameter that holds a model/chain object.
LLM_ANNOTATIONS = frozenset({
    "BaseChatModel", "BaseLanguageModel", "BaseLLM", "LLM", "ChatModel",
    "Runnable", "RunnableSerializable", "Chain", "AgentExecutor",
})


# ---------------------------------------------------------------------------
# Call-site descriptions
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PromptArg:
    """One prompt-bearing expression at a model call site."""
    expr: ast.expr
    role: str          # "system" | "user" | "assistant" | "tool" | "unknown"
    slot: str          # keyword name, or "arg0" for a positional prompt

    @property
    def is_system(self) -> bool:
        return self.role == "system"


@dataclass(frozen=True)
class LLMCallSite:
    """A resolved model call site."""
    node: ast.Call
    name: str
    provider_signature: str
    tier: int                     # 1 = unambiguous signature, 2 = receiver-gated
    prompt_args: Tuple[PromptArg, ...]


@dataclass
class FileFacts:
    """
    File-wide, name-based facts gathered before the flow-sensitive passes.
    These do not depend on statement order, so collecting them up front lets
    a method use an `self.llm` binding created in `__init__`.
    """
    llm_objects: Set[str] = field(default_factory=set)
    prompt_objects: Set[str] = field(default_factory=set)
    secret_names: Set[str] = field(default_factory=set)
    #: function qualname -> {param name or index -> TaintKind}
    param_taint: Dict[str, Dict[str, TaintKind]] = field(default_factory=dict)
    #: function qualname -> taint kinds present in its return expressions
    return_taint: Dict[str, Set[TaintKind]] = field(default_factory=dict)
    #: short function name -> qualname, for resolving same-file calls
    func_index: Dict[str, str] = field(default_factory=dict)


class LLMObjectCollector(ast.NodeVisitor):
    """
    Collects the file-wide set of variable keys bound to model/chain objects
    and to prompt templates. This gates the Tier 2 generic method names
    (`invoke`, `run`, `predict`, ...) so they are only treated as model calls
    on receivers that really are models.
    """

    def __init__(self, signatures: SignatureRegistry):
        self.signatures = signatures
        self.facts = FileFacts()
        # Iterate to a fixpoint for chains built from other chains.
        self._changed = True

    def collect(self, tree: ast.AST) -> FileFacts:
        for _ in range(3):
            self._changed = False
            self.visit(tree)
            if not self._changed:
                break
        return self.facts

    # -- binding classification ------------------------------------------

    def _classify(self, value: ast.expr) -> Optional[str]:
        """Returns "llm", "prompt", or None for the given bound expression."""
        if isinstance(value, ast.Call):
            name = call_name(value)
            short = last_segment(name)
            if name in sig.PROMPT_TEMPLATE_CALLS or short in sig.PROMPT_TEMPLATE_CALLS:
                return "prompt"
            if short and short in self.signatures.llm_constructors:
                return "llm"
            if name and name.split(".")[0] in self.signatures.llm_constructors:
                return "llm"
            # Builder chain: `llm.with_structured_output(X)`, `index.as_query_engine()`
            if short in sig.LLM_BUILDER_METHODS and isinstance(value.func, ast.Attribute):
                recv = expr_key(value.func.value)
                if recv and recv in self.facts.llm_objects:
                    return "llm"
                recv_cls = last_segment(dotted_name(value.func.value))
                if recv_cls and recv_cls in self.signatures.llm_constructors:
                    return "llm"
            return None

        if isinstance(value, ast.BinOp) and isinstance(value.op, ast.BitOr):
            # LCEL pipeline: `prompt | llm | parser`
            left = self._classify_operand(value.left)
            right = self._classify_operand(value.right)
            if "llm" in (left, right):
                return "llm"
            return None

        if isinstance(value, ast.Name):
            if value.id in self.facts.llm_objects:
                return "llm"
            if value.id in self.facts.prompt_objects:
                return "prompt"

        if isinstance(value, ast.Attribute):
            key = dotted_name(value)
            if key and key in self.facts.llm_objects:
                return "llm"

        return None

    def _classify_operand(self, node: ast.expr) -> Optional[str]:
        key = expr_key(node)
        if key and key in self.facts.llm_objects:
            return "llm"
        if key and key in self.facts.prompt_objects:
            return "prompt"
        return self._classify(node)

    def _bind(self, targets: Sequence[ast.expr], value: ast.expr) -> None:
        kind = self._classify(value)
        if kind is None:
            return
        bucket = self.facts.llm_objects if kind == "llm" else self.facts.prompt_objects
        for target in targets:
            key = expr_key(target)
            if key and key not in bucket:
                bucket.add(key)
                self._changed = True

    # -- visitor ----------------------------------------------------------

    def visit_Assign(self, node: ast.Assign) -> None:
        self._bind(node.targets, node.value)
        for target in node.targets:
            key = expr_key(target)
            if key and sig.looks_like_secret_name(key):
                self.facts.secret_names.add(key)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self._bind([node.target], node.value)
        annotation = last_segment(dotted_name(node.annotation)) if node.annotation else None
        if annotation in LLM_ANNOTATIONS:
            key = expr_key(node.target)
            if key:
                self.facts.llm_objects.add(key)
        self.generic_visit(node)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self._bind([node.target], node.value)
        self.generic_visit(node)

    def _visit_function(self, node: ast.AST) -> None:
        args = getattr(node, "args", None)
        if args is not None:
            for arg in list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs):
                annotation = last_segment(dotted_name(arg.annotation)) if arg.annotation else None
                if annotation in LLM_ANNOTATIONS:
                    self.facts.llm_objects.add(arg.arg)
        self.generic_visit(node)

    visit_FunctionDef = _visit_function
    visit_AsyncFunctionDef = _visit_function


# ---------------------------------------------------------------------------
# Scope analysis
# ---------------------------------------------------------------------------

class ScopeState:
    """
    Taint environment for one scope, plus the queries rules need. Instances
    are handed to rule callbacks at the exact point of the walk where the
    construct under inspection occurs, so `taint_of()` reflects the
    environment as of that statement.
    """

    def __init__(
        self,
        analyzer: "FileAnalyzer",
        scope_name: str,
        env: Optional[Dict[str, TaintSet]] = None,
    ):
        self.analyzer = analyzer
        self.signatures = analyzer.signatures
        self.facts = analyzer.facts
        self.scope_name = scope_name
        self.env: Dict[str, TaintSet] = env if env is not None else {}
        self.emit = True

    @property
    def prompt_vars(self) -> Dict[str, int]:
        """
        Variable keys handed to a model as a prompt anywhere in this file.
        File-wide and name-based rather than per-scope, so `logger.debug(prompt)`
        is recognised even though it precedes the model call that consumes
        `prompt`.
        """
        return self.analyzer.prompt_vars

    # -- environment -------------------------------------------------------

    def copy_env(self) -> Dict[str, TaintSet]:
        return {k: set(v) for k, v in self.env.items()}

    def merge_env(self, other: Dict[str, TaintSet]) -> None:
        for key, labels in other.items():
            self.env.setdefault(key, set()).update(labels)

    def assign(self, key: str, labels: TaintSet) -> None:
        if labels:
            self.env[key] = set(labels)
        else:
            self.env.pop(key, None)
        if labels and key.startswith("self."):
            # Instance attributes are shared across methods, so record them
            # file-wide. `self.plan = <model output>` in one method and
            # `os.system(self.plan)` in another is a single real flow, and no
            # per-scope environment can see both ends of it.
            self.analyzer.record_self_attr(key, labels)

    def add(self, key: str, labels: TaintSet) -> None:
        if labels:
            self.env.setdefault(key, set()).update(labels)

    # -- queries -----------------------------------------------------------

    def is_llm_object(self, node: ast.AST) -> bool:
        key = expr_key(node)
        if key and key in self.facts.llm_objects:
            return True
        if isinstance(node, ast.Call):
            short = last_segment(call_name(node))
            if short and short in self.signatures.llm_constructors:
                return True
            if short in sig.LLM_BUILDER_METHODS and isinstance(node.func, ast.Attribute):
                return self.is_llm_object(node.func.value)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            return self.is_llm_object(node.left) or self.is_llm_object(node.right)
        if isinstance(node, ast.Attribute):
            # `self.chain.invoke(...)` where only `self.chain` is known.
            key = dotted_name(node)
            if key and key in self.facts.llm_objects:
                return True
        return False

    def resolve_llm_call(self, node: ast.Call) -> Optional[LLMCallSite]:
        """Classifies a Call node as a model call site, or returns None."""
        name = call_name(node)
        if not name:
            return None

        matched = sig.matches_suffix(name, tuple(self.signatures.tier1_call_suffixes))
        if matched:
            return LLMCallSite(
                node=node,
                name=name,
                provider_signature=matched,
                tier=1,
                prompt_args=tuple(extract_prompt_args(node, self.signatures)),
            )

        short = last_segment(name)
        if short and short in self.signatures.tier2_method_names:
            if isinstance(node.func, ast.Attribute) and self.is_llm_object(node.func.value):
                return LLMCallSite(
                    node=node,
                    name=name,
                    provider_signature=short,
                    tier=2,
                    prompt_args=tuple(extract_prompt_args(node, self.signatures)),
                )
            # Bare `llm(...)` / `chain(...)` style invocation.
            if isinstance(node.func, ast.Name) and node.func.id in self.facts.llm_objects:
                return LLMCallSite(
                    node=node,
                    name=name,
                    provider_signature=short,
                    tier=2,
                    prompt_args=tuple(extract_prompt_args(node, self.signatures)),
                )
        return None

    def taint_of(self, node: Optional[ast.AST]) -> TaintSet:
        """Evaluates the taint set of an expression under the current env."""
        if node is None:
            return set()
        return self._eval(node, depth=0)

    def kinds_of(self, node: Optional[ast.AST]) -> Set[TaintKind]:
        return {lbl.kind for lbl in self.taint_of(node)}

    # -- expression evaluation --------------------------------------------

    def _eval(self, node: ast.AST, depth: int) -> TaintSet:
        if depth > 24:
            return set()

        if isinstance(node, ast.Constant):
            return set()

        if isinstance(node, ast.Name):
            if node.id in self.env:
                return set(self.env[node.id])
            if node.id in self.facts.secret_names:
                # A module or class constant whose name says it holds a
                # credential, e.g. `OPENAI_API_KEY = "sk-..."`.
                return {TaintLabel(
                    TaintKind.SECRET,
                    getattr(node, "lineno", 0),
                    f"credential-shaped constant `{node.id}`",
                )}
            return set()

        if isinstance(node, ast.Attribute):
            return self._eval_attribute(node, depth)

        if isinstance(node, ast.Subscript):
            env_secret = self._env_subscript_label(node)
            if env_secret is not None:
                return env_secret
            labels = self._eval(node.value, depth + 1)
            key = expr_key(node.value)
            if key:
                labels |= set(self.env.get(key, ()))
            return labels

        if isinstance(node, (ast.JoinedStr, ast.FormattedValue)):
            return {lbl.interpolated() for lbl in self._eval_children(node, depth)}

        if isinstance(node, ast.BinOp):
            labels = self._eval(node.left, depth + 1) | self._eval(node.right, depth + 1)
            if isinstance(node.op, (ast.Add, ast.Mod)):
                return {lbl.interpolated() for lbl in labels}
            return labels

        if isinstance(node, ast.Call):
            return self._eval_call(node, depth)

        if isinstance(node, ast.IfExp):
            return self._eval(node.body, depth + 1) | self._eval(node.orelse, depth + 1)

        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            labels: TaintSet = set()
            for elt in node.elts:
                labels |= self._eval(elt, depth + 1)
            return labels

        if isinstance(node, ast.Dict):
            labels = set()
            for value in node.values:
                if value is not None:
                    labels |= self._eval(value, depth + 1)
            return labels

        if isinstance(node, (ast.Starred, ast.Await, ast.Yield, ast.YieldFrom)):
            return self._eval(node.value, depth + 1) if node.value is not None else set()

        if isinstance(node, ast.NamedExpr):
            return self._eval(node.value, depth + 1)

        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            labels = self._eval(node.elt, depth + 1)
            for gen in node.generators:
                labels |= self._eval(gen.iter, depth + 1)
            return labels

        if isinstance(node, ast.DictComp):
            labels = self._eval(node.value, depth + 1)
            for gen in node.generators:
                labels |= self._eval(gen.iter, depth + 1)
            return labels

        if isinstance(node, (ast.BoolOp, ast.Compare, ast.UnaryOp)):
            return self._eval_children(node, depth)

        return set()

    def _eval_children(self, node: ast.AST, depth: int) -> TaintSet:
        labels: TaintSet = set()
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                labels |= self._eval(child, depth + 1)
        return labels

    def _env_subscript_label(self, node: ast.Subscript) -> Optional[TaintSet]:
        """
        Resolves `os.environ["NAME"]` using the variable's own name. Returns a
        SECRET set for credential-shaped names, an empty set for ordinary
        configuration, and None when this is not an environment lookup at all.

        `os.environ` is used far more for configuration than for credentials,
        so treating every lookup as a secret reported things like
        `os.getenv("EMBEDDING_MODEL")` as a credential leak.
        """
        base = dotted_name(node.value)
        if not base or not sig.matches_suffix(base, sig.SECRET_LOOKUP_ROOTS):
            return None

        slice_node = node.slice
        if isinstance(slice_node, ast.Constant) and isinstance(slice_node.value, str):
            if sig.env_name_is_secret(slice_node.value):
                return {TaintLabel(
                    TaintKind.SECRET,
                    getattr(node, "lineno", 0),
                    f"credential from `{base}['{slice_node.value}']`",
                )}
            return set()

        # A computed key could be anything; stay quiet rather than guess.
        return set()

    def _eval_attribute(self, node: ast.Attribute, depth: int) -> TaintSet:
        if node.attr in sig.VALIDATED_OUTPUT_ATTRS:
            # `response.choices[0].message.parsed` is validated against a
            # schema by the SDK. That is precisely the remediation PS-102 and
            # PS-105 ask for, so the rules must not then fire on the result.
            inner = self._eval(node.value, depth + 1)
            return {lbl for lbl in inner if lbl.kind is not TaintKind.LLM_OUTPUT}

        key = dotted_name(node)

        if key:
            if key in self.env:
                return set(self.env[key])
            root = key.split(".")[0]
            # `request.args`, `req.GET`, ...
            if root in sig.REQUEST_OBJECT_NAMES and node.attr in sig.REQUEST_TAINTED_ATTRS:
                return {TaintLabel(
                    TaintKind.UNTRUSTED,
                    getattr(node, "lineno", 0),
                    f"HTTP request data `{key}`",
                )}
            if key in sig.UNTRUSTED_ATTRIBUTE_ROOTS or any(
                key.startswith(r + ".") for r in sig.UNTRUSTED_ATTRIBUTE_ROOTS
            ):
                return {TaintLabel(
                    TaintKind.UNTRUSTED,
                    getattr(node, "lineno", 0),
                    f"process input `{key}`",
                )}
            if sig.matches_suffix(key, sig.SECRET_LOOKUP_ROOTS):
                return {TaintLabel(
                    TaintKind.SECRET,
                    getattr(node, "lineno", 0),
                    f"credential lookup `{key}`",
                )}
            if key in self.facts.secret_names or sig.looks_like_secret_name(node.attr):
                return {TaintLabel(
                    TaintKind.SECRET,
                    getattr(node, "lineno", 0),
                    f"credential-shaped attribute `{key}`",
                )}

        inner = self._eval(node.value, depth + 1)
        if node.attr.lower() in sig.CREDENTIAL_METADATA_ATTRS:
            # Reading an identifier or metadata field off a credential object
            # yields metadata, not the secret. Without this, logging
            # `pat.token.id` rather than the token - the careful thing to do -
            # was reported as a credential written to logs.
            inner = {lbl for lbl in inner if lbl.kind is not TaintKind.SECRET}
        return inner

    def _eval_call(self, node: ast.Call, depth: int) -> TaintSet:
        name = call_name(node) or ""
        short = method_name(node) or ""
        line = getattr(node, "lineno", 0)

        # A model call produces LLM_OUTPUT regardless of its arguments.
        site = self.resolve_llm_call(node)
        if site is not None:
            return {TaintLabel(
                TaintKind.LLM_OUTPUT,
                line,
                f"model response from `{site.name}()`",
            )}

        # Secret accessors. `os.getenv("X")` is judged by the name of X, for
        # the same reason as the `os.environ[...]` case above.
        if sig.matches_suffix(name, sig.SECRET_LOOKUP_ROOTS):
            if node.args and isinstance(node.args[0], ast.Constant) \
                    and isinstance(node.args[0].value, str):
                variable = node.args[0].value
                if not sig.env_name_is_secret(variable):
                    return set()
                return {TaintLabel(
                    TaintKind.SECRET, line, f"credential from `{name}('{variable}')`",
                )}
            # A computed variable name could be anything; staying quiet beats
            # guessing. Measured, the guessing branch produced only noise.
            return set()

        # `request.get_json()`, `request.form.get(...)`, ...
        if isinstance(node.func, ast.Attribute):
            recv = dotted_name(node.func.value)
            recv_root = recv.split(".")[0] if recv else None
            if (
                recv_root in sig.REQUEST_OBJECT_NAMES
                and node.func.attr in sig.REQUEST_TAINTED_METHODS
            ):
                return {TaintLabel(
                    TaintKind.UNTRUSTED,
                    line,
                    f"HTTP request data `{name}()`",
                )}

        inner = self._eval_call_dataflow(node, depth)

        # External/untrusted producers.
        if sig.matches_suffix(name, tuple(self.signatures.untrusted_call_suffixes)):
            inner = inner | {TaintLabel(
                TaintKind.UNTRUSTED,
                line,
                f"untrusted data from `{name}()`",
            )}

        # File reads: only untrusted when the path is not a literal. Reading a
        # hard-coded prompt template is trusted application content; reading a
        # path the program computed is not.
        if sig.matches_suffix(name, sig.FILE_READ_SUFFIXES) or short in sig.FILE_READ_METHODS:
            if self._has_dynamic_path(node):
                inner = inner | {TaintLabel(
                    TaintKind.UNTRUSTED,
                    line,
                    f"file contents read via `{name or short}()` from a computed path",
                )}

        # Same-file function whose body returns tainted data.
        target = self.facts.func_index.get(short)
        if target:
            for kind in self.facts.return_taint.get(target, ()):  # pragma: no branch
                inner = inner | {TaintLabel(
                    kind,
                    line,
                    f"return value of `{short}()`",
                )}

        # Sanitisers and validators strip the taint they exist to remove. This
        # runs last, after every producer above, so that a helper whose own
        # name says it sanitizes is trusted even when its inferred return
        # taint says otherwise - the name is the author's explicit claim about
        # the function's contract, and the inferred taint is a guess.
        sanitizes = (
            sig.matches_suffix(name, sig.SANITIZER_SUFFIXES)
            or sig.looks_like_sanitizer(short)
        )
        if sanitizes:
            inner = {lbl for lbl in inner if lbl.kind is not TaintKind.UNTRUSTED}
        if sanitizes or sig.matches_suffix(name, sig.OUTPUT_VALIDATOR_SUFFIXES):
            inner = {lbl for lbl in inner if lbl.kind is not TaintKind.LLM_OUTPUT}

        return inner

    @staticmethod
    def _has_dynamic_path(node: ast.Call) -> bool:
        """
        Whether a file-read call targets a non-literal path. `Path.read_text()`
        takes no path argument, so the receiver is inspected instead.
        """
        if node.args:
            return not isinstance(node.args[0], ast.Constant)
        for kw in node.keywords:
            if kw.arg in {"file", "path", "filename", "fp"}:
                return not isinstance(kw.value, ast.Constant)
        if isinstance(node.func, ast.Attribute):
            receiver = node.func.value
            if isinstance(receiver, ast.Call):
                return any(
                    not isinstance(a, ast.Constant) for a in receiver.args
                ) or not receiver.args
            return not isinstance(receiver, ast.Constant)
        return False

    def _eval_call_dataflow(self, node: ast.Call, depth: int) -> TaintSet:
        """
        Propagates taint from a call's receiver (and, for a small set of
        methods, its arguments) to the call's result. Receiver propagation is
        what carries `response.choices[0].message.content.strip()` and
        `resp.json()["text"]` back to the originating model call.
        """
        labels: TaintSet = set()
        short = method_name(node) or ""

        if isinstance(node.func, ast.Attribute):
            labels |= self._eval(node.func.value, depth + 1)

        if short in KEYED_LOOKUP_METHODS:
            # Only the default value flows out; the lookup key does not.
            if len(node.args) > 1:
                labels |= self._eval(node.args[1], depth + 1)
            for kw in node.keywords:
                if kw.arg == "default":
                    labels |= self._eval(kw.value, depth + 1)
        elif short in ARG_PROPAGATING_METHODS:
            for arg in node.args:
                labels |= self._eval(arg, depth + 1)
            for kw in node.keywords:
                labels |= self._eval(kw.value, depth + 1)

        if short in {"format", "format_map"} or short == "join":
            labels = {lbl.interpolated() for lbl in labels}

        return labels


def extract_prompt_args(call: ast.Call, signatures: SignatureRegistry) -> List[PromptArg]:
    """
    Finds the prompt-bearing expressions of a model call, descending through
    message lists, role dicts, and `("system", "...")` tuples so that the role
    of each fragment is known.
    """
    found: List[PromptArg] = []

    def descend(node: ast.expr, role: str, slot: str, depth: int) -> None:
        if depth > 8:
            return

        if isinstance(node, ast.Dict):
            dict_role = role
            for key, value in zip(node.keys, node.values):
                if (
                    isinstance(key, ast.Constant)
                    and isinstance(key.value, str)
                    and key.value.lower() == "role"
                    and isinstance(value, ast.Constant)
                    and isinstance(value.value, str)
                ):
                    dict_role = ROLE_LITERALS.get(value.value.lower(), role)
            for key, value in zip(node.keys, node.values):
                if value is None:
                    continue
                if isinstance(key, ast.Constant) and isinstance(key.value, str):
                    key_name = key.value.lower()
                    if key_name == "role":
                        continue
                    if key_name in CONTENT_KEYS:
                        descend(value, dict_role, slot, depth + 1)
                        continue
                    if key_name in signatures.system_prompt_keywords:
                        descend(value, "system", slot, depth + 1)
                        continue
                    if key_name in signatures.prompt_keywords:
                        descend(value, dict_role, slot, depth + 1)
                        continue
                descend(value, dict_role, slot, depth + 1)
            return

        if isinstance(node, ast.Tuple) and len(node.elts) == 2:
            first = node.elts[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                mapped = ROLE_LITERALS.get(first.value.lower())
                if mapped:
                    descend(node.elts[1], mapped, slot, depth + 1)
                    return

        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            for elt in node.elts:
                descend(elt, role, slot, depth + 1)
            return

        if isinstance(node, ast.Call):
            inner_name = call_name(node) or ""
            short = last_segment(inner_name) or ""
            if short in sig.PROMPT_TEMPLATE_CALLS or inner_name in sig.PROMPT_TEMPLATE_CALLS:
                inner_role = "system" if short.startswith("System") else role
                for arg in node.args:
                    descend(arg, inner_role, slot, depth + 1)
                for kw in node.keywords:
                    is_system = kw.arg in signatures.system_prompt_keywords
                    kw_role = "system" if is_system else inner_role
                    descend(kw.value, kw_role, slot, depth + 1)
                return
            if short in {"dict", "Message", "ChatMessage"}:
                for kw in node.keywords:
                    descend(kw.value, role, slot, depth + 1)
                return

        if isinstance(node, ast.IfExp):
            descend(node.body, role, slot, depth + 1)
            descend(node.orelse, role, slot, depth + 1)
            return

        if isinstance(node, (ast.ListComp, ast.GeneratorExp, ast.SetComp)):
            descend(node.elt, role, slot, depth + 1)
            return

        found.append(PromptArg(expr=node, role=role, slot=slot))

    for kw in call.keywords:
        if kw.arg is None:
            continue
        if kw.arg in signatures.system_prompt_keywords:
            descend(kw.value, "system", kw.arg, 0)
        elif kw.arg in signatures.prompt_keywords:
            descend(kw.value, "unknown", kw.arg, 0)

    short = last_segment(call_name(call)) or ""
    if short in POSITIONAL_PROMPT_CALLS and call.args:
        descend(call.args[0], "unknown", "arg0", 0)

    return found


# ---------------------------------------------------------------------------
# Rule callback protocol
# ---------------------------------------------------------------------------

#: Rules register callbacks that the walker invokes at the matching construct.
CallHook = Callable[[ast.Call, ScopeState], None]
StmtHook = Callable[[ast.stmt, ScopeState], None]
ScopeHook = Callable[[ast.AST, ScopeState], None]


@dataclass
class Hooks:
    """Callback bundle supplied by the engine on behalf of the active rules."""
    on_call: List[CallHook] = field(default_factory=list)
    on_test: List[StmtHook] = field(default_factory=list)
    on_scope: List[ScopeHook] = field(default_factory=list)


class FileAnalyzer:
    """
    Runs the two-iteration analysis of a single file: an initial silent
    iteration that resolves cross-function argument/return taint inside the
    file, then a reporting iteration that invokes the rule hooks.
    """

    def __init__(
        self,
        tree: ast.Module,
        signatures: SignatureRegistry,
        hooks: Hooks,
        assume_params_untrusted: bool = False,
    ):
        self.tree = tree
        self.signatures = signatures
        self.hooks = hooks
        self.assume_params_untrusted = assume_params_untrusted
        self.facts = LLMObjectCollector(signatures).collect(tree)
        self.llm_call_count = 0
        self._emit = False
        self._pending_param_taint: Dict[str, Dict[str, TaintKind]] = {}
        self._pending_return_taint: Dict[str, Set[TaintKind]] = {}
        self._pending_self_taint: Dict[str, TaintSet] = {}
        #: Snapshot of instance-attribute taint from the discovery iteration.
        self.self_attr_taint: Dict[str, TaintSet] = {}
        #: Variable keys handed to a model as a prompt, file-wide.
        self.prompt_vars: Dict[str, int] = {}

    def record_self_attr(self, key: str, labels: TaintSet) -> None:
        """Accumulates instance-attribute taint for the next iteration."""
        self._pending_self_taint.setdefault(key, set()).update(labels)

    def record_prompt_var(self, key: str, line: int) -> None:
        """Records that `key` is handed to a model as a prompt."""
        self.prompt_vars.setdefault(key, line)

    def run(self) -> None:
        """Performs the silent discovery iteration, then the reporting one."""
        self._index_functions(self.tree, prefix="")

        self._emit = False
        self._walk_module()

        # Freeze the discovery results. The reporting iteration keeps writing
        # into the pending dicts, and reading a live view would make findings
        # depend on the order functions happen to appear in the file.
        self.facts.param_taint = {k: dict(v) for k, v in self._pending_param_taint.items()}
        self.facts.return_taint = {k: set(v) for k, v in self._pending_return_taint.items()}
        self.self_attr_taint = {k: set(v) for k, v in self._pending_self_taint.items()}

        self._emit = True
        self.llm_call_count = 0
        self._walk_module()

    # -- function indexing -------------------------------------------------

    def _index_functions(self, node: ast.AST, prefix: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qualname = f"{prefix}{child.name}"
                self.facts.func_index.setdefault(child.name, qualname)
                self._index_functions(child, prefix=f"{qualname}.")
            elif isinstance(child, ast.ClassDef):
                self._index_functions(child, prefix=f"{prefix}{child.name}.")

    # -- scope walking -----------------------------------------------------

    def _walk_module(self) -> None:
        state = ScopeState(self, "<module>")
        state.emit = self._emit
        self._run_scope_hooks(self.tree, state)
        self._exec_body(self.tree.body, state, qualname="")

    def _exec_body(self, body: Sequence[ast.stmt], state: ScopeState, qualname: str) -> None:
        for stmt in body:
            self._exec_stmt(stmt, state, qualname)

    def _enter_function(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef,
        qualname: str,
        outer: ScopeState,
    ) -> None:
        """Analyses a nested function body in its own environment."""
        state = ScopeState(self, qualname)
        state.emit = self._emit

        # Globals / enclosing module-level taint remain visible.
        for key, labels in outer.env.items():
            if "." in key or key.startswith("self"):
                state.env[key] = set(labels)

        # Instance attributes tainted anywhere in this file are visible to
        # every method that takes `self`.
        positional = list(node.args.posonlyargs) + list(node.args.args)
        if positional and positional[0].arg == "self":
            for key, labels in self.self_attr_taint.items():
                state.env.setdefault(key, set()).update(labels)

        is_route = self._is_route_handler(node)
        recorded = self.facts.param_taint.get(qualname, {})

        args = node.args
        for index, arg in enumerate(list(args.posonlyargs) + list(args.args)):
            self._seed_param(state, arg, index, is_route, recorded, node)
        for arg in args.kwonlyargs:
            self._seed_param(state, arg, None, is_route, recorded, node)
        if args.vararg is not None and is_route:
            state.assign(args.vararg.arg, {TaintLabel(
                TaintKind.UNTRUSTED, node.lineno, "HTTP route handler parameter",
            )})
        if args.kwarg is not None and is_route:
            state.assign(args.kwarg.arg, {TaintLabel(
                TaintKind.UNTRUSTED, node.lineno, "HTTP route handler parameter",
            )})

        self._run_scope_hooks(node, state)
        self._exec_body(node.body, state, qualname)

    def _seed_param(
        self,
        state: ScopeState,
        arg: ast.arg,
        index: Optional[int],
        is_route: bool,
        recorded: Dict[str, TaintKind],
        node: ast.AST,
    ) -> None:
        line = getattr(arg, "lineno", getattr(node, "lineno", 0))
        annotation = last_segment(dotted_name(arg.annotation)) if arg.annotation else None

        if arg.arg in {"self", "cls"}:
            return

        if annotation in LLM_ANNOTATIONS:
            self.facts.llm_objects.add(arg.arg)
            return

        if annotation in REQUEST_ANNOTATIONS or (is_route and annotation not in LLM_ANNOTATIONS):
            state.assign(arg.arg, {TaintLabel(
                TaintKind.UNTRUSTED, line, "HTTP route handler parameter",
            )})
            return

        if arg.arg in recorded:
            state.assign(arg.arg, {TaintLabel(
                recorded[arg.arg], line, f"caller-supplied argument `{arg.arg}`",
            )})
            return

        if sig.looks_like_secret_name(arg.arg):
            state.assign(arg.arg, {TaintLabel(
                TaintKind.SECRET, line, f"credential-shaped parameter `{arg.arg}`",
            )})
            return

        if self.assume_params_untrusted:
            state.assign(arg.arg, {TaintLabel(
                TaintKind.UNTRUSTED, line, f"parameter `{arg.arg}` (--assume-untrusted-params)",
            )})

    def _is_route_handler(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
        for decorator in node.decorator_list:
            target = decorator.func if isinstance(decorator, ast.Call) else decorator
            name = dotted_name(target)
            if not name or "." not in name:
                continue
            parts = name.split(".")
            verb = parts[-1]
            root = parts[0].lower()
            if verb not in ROUTE_DECORATOR_SUFFIXES:
                continue
            if any(hint in root for hint in ROUTE_DECORATOR_ROOTS):
                return True
            # `@blueprint_name.route("/x")` with an unusual root still has the
            # unambiguous `route` / `api_route` verb.
            if verb in {"route", "api_route", "add_api_route", "websocket"}:
                return True
        return False

    def _run_scope_hooks(self, node: ast.AST, state: ScopeState) -> None:
        if not state.emit:
            return
        for hook in self.hooks.on_scope:
            hook(node, state)

    # -- statement execution ----------------------------------------------

    def _exec_stmt(self, stmt: ast.stmt, state: ScopeState, qualname: str) -> None:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            child_qualname = f"{qualname}{stmt.name}" if qualname else stmt.name
            for decorator in stmt.decorator_list:
                self._visit_expr(decorator, state)
            self._enter_function(stmt, child_qualname, state)
            return

        if isinstance(stmt, ast.ClassDef):
            for decorator in stmt.decorator_list:
                self._visit_expr(decorator, state)
            class_prefix = f"{qualname}{stmt.name}." if qualname else f"{stmt.name}."
            self._run_scope_hooks(stmt, state)
            self._exec_body(stmt.body, state, class_prefix)
            return

        if isinstance(stmt, ast.Assign):
            self._visit_expr(stmt.value, state)
            labels = state.taint_of(stmt.value)
            for target in stmt.targets:
                self._assign_target(target, labels, state)
            return

        if isinstance(stmt, ast.AnnAssign):
            if stmt.value is not None:
                self._visit_expr(stmt.value, state)
                self._assign_target(stmt.target, state.taint_of(stmt.value), state)
            return

        if isinstance(stmt, ast.AugAssign):
            self._visit_expr(stmt.value, state)
            labels = {lbl.interpolated() for lbl in state.taint_of(stmt.value)}
            key = expr_key(stmt.target)
            if key:
                existing = set(state.env.get(key, ()))
                state.assign(key, existing | labels)
            return

        if isinstance(stmt, ast.Return):
            if stmt.value is not None:
                self._visit_expr(stmt.value, state)
                kind = self._propagated_kind(state.kinds_of(stmt.value))
                if kind is not None and qualname:
                    self._pending_return_taint.setdefault(qualname, set()).add(kind)
            return

        if isinstance(stmt, ast.Expr):
            self._visit_expr(stmt.value, state)
            return

        if isinstance(stmt, ast.If):
            self._visit_expr(stmt.test, state)
            self._fire_test_hooks(stmt, state)
            cleared = self._guard_cleared_keys(stmt, state)
            self._exec_branches([stmt.body, stmt.orelse], state, qualname)
            for key in cleared:
                state.env.pop(key, None)
            return

        if isinstance(stmt, ast.While):
            self._visit_expr(stmt.test, state)
            self._fire_test_hooks(stmt, state)
            self._exec_loop(stmt.body, stmt.orelse, state, qualname)
            return

        if isinstance(stmt, (ast.For, ast.AsyncFor)):
            self._visit_expr(stmt.iter, state)
            iter_labels = state.taint_of(stmt.iter)
            self._assign_target(stmt.target, iter_labels, state)
            self._exec_loop(stmt.body, stmt.orelse, state, qualname)
            return

        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                self._visit_expr(item.context_expr, state)
                if item.optional_vars is not None:
                    self._assign_target(
                        item.optional_vars, state.taint_of(item.context_expr), state
                    )
            self._exec_body(stmt.body, state, qualname)
            return

        if isinstance(stmt, ast.Try):
            self._exec_body(stmt.body, state, qualname)
            for handler in stmt.handlers:
                self._exec_body(handler.body, state, qualname)
            self._exec_body(stmt.orelse, state, qualname)
            self._exec_body(stmt.finalbody, state, qualname)
            return

        if isinstance(stmt, ast.Assert):
            self._visit_expr(stmt.test, state)
            self._fire_test_hooks(stmt, state)
            if stmt.msg is not None:
                self._visit_expr(stmt.msg, state)
            return

        if isinstance(stmt, ast.Raise):
            for child in (stmt.exc, stmt.cause):
                if child is not None:
                    self._visit_expr(child, state)
            return

        if isinstance(stmt, ast.Match):
            self._visit_expr(stmt.subject, state)
            for case in stmt.cases:
                self._exec_body(case.body, state, qualname)
            return

        if isinstance(stmt, ast.Delete):
            for target in stmt.targets:
                key = expr_key(target)
                if key:
                    state.env.pop(key, None)
            return

        # Import / Global / Nonlocal / Pass / Break / Continue carry no taint.
        for child in ast.iter_child_nodes(stmt):
            if isinstance(child, ast.expr):
                self._visit_expr(child, state)

    def _guard_cleared_keys(self, stmt: ast.If, state: ScopeState) -> Set[str]:
        """
        Recognises the guard-clause idiom and returns the variable keys whose
        taint it removes:

            if host not in ALLOWED_HOSTS:
                raise ValueError(...)
            requests.get(f"https://{host}/...")      # host is constrained here

        The body must terminate (raise / return / exit), and the test must
        constrain a variable against a trusted collection or literal, or call
        a validator on it. Early-return validation is how most real code
        sanitizes, so not modelling it is a large false-positive source.
        """
        if not self._body_terminates(stmt.body):
            return set()
        return self._constrained_keys(stmt.test, state)

    @staticmethod
    def _body_terminates(body: Sequence[ast.stmt]) -> bool:
        """Whether a branch body always leaves the surrounding flow."""
        if not body:
            return False
        last = body[-1]
        if isinstance(last, (ast.Raise, ast.Return, ast.Continue, ast.Break)):
            return True
        if isinstance(last, ast.Expr) and isinstance(last.value, ast.Call):
            name = call_name(last.value) or ""
            return last_segment(name) in {
                "exit", "_exit", "abort", "fail", "die", "bail", "halt",
            }
        return False

    def _constrained_keys(self, test: ast.expr, state: ScopeState) -> Set[str]:
        """Variable keys that `test` constrains to a trusted set of values."""
        cleared: Set[str] = set()

        if isinstance(test, ast.BoolOp):
            for value in test.values:
                cleared |= self._constrained_keys(value, state)
            return cleared

        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            inner = test.operand
            # `if not x in ALLOWED: raise` and `if not validate(x): raise`
            if isinstance(inner, ast.Compare):
                cleared |= self._compare_constrains(inner, state, negated=True)
            elif isinstance(inner, ast.Call):
                cleared |= self._call_constrains(inner, state)
            return cleared

        if isinstance(test, ast.Compare):
            return self._compare_constrains(test, state, negated=False)

        if isinstance(test, ast.Call):
            # `if is_unsafe(x): raise` cannot be distinguished from a
            # constraint without reading the callee, so only an explicitly
            # negated validator (handled above) clears taint here.
            return cleared

        return cleared

    def _compare_constrains(
        self, node: ast.Compare, state: ScopeState, negated: bool
    ) -> Set[str]:
        cleared: Set[str] = set()
        operands = [node.left] + list(node.comparators)

        for index, op in enumerate(node.ops):
            left, right = operands[index], operands[index + 1]

            # `x not in TRUSTED` (guard raises) or `not (x in TRUSTED)`
            constrains_membership = (
                isinstance(op, ast.NotIn) and not negated
            ) or (isinstance(op, ast.In) and negated)
            constrains_equality = (
                isinstance(op, ast.NotEq) and not negated
            ) or (isinstance(op, ast.Eq) and negated)

            if not (constrains_membership or constrains_equality):
                continue

            key = expr_key(left)
            if key and key in state.env and self._is_trusted_operand(right, state):
                cleared.add(key)

        return cleared

    def _call_constrains(self, node: ast.Call, state: ScopeState) -> Set[str]:
        """`if not validate(x): raise` constrains every argument of `validate`."""
        name = call_name(node) or method_name(node) or ""
        if not (
            sig.looks_like_sanitizer(last_segment(name) or name)
            or sig.matches_suffix(name, sig.OUTPUT_VALIDATOR_SUFFIXES)
        ):
            return set()
        cleared: Set[str] = set()
        for arg in node.args:
            key = expr_key(arg)
            if key and key in state.env:
                cleared.add(key)
        return cleared

    @staticmethod
    def _is_trusted_operand(node: ast.expr, state: ScopeState) -> bool:
        """
        Whether the comparison's other side is application-owned: a literal, a
        literal collection, or an untainted name.
        """
        if isinstance(node, ast.Constant):
            return True
        if isinstance(node, (ast.Set, ast.List, ast.Tuple, ast.Dict)):
            return True
        key = expr_key(node)
        if key is not None:
            return key not in state.env
        return False

    def _exec_branches(
        self,
        branches: Sequence[Sequence[ast.stmt]],
        state: ScopeState,
        qualname: str,
    ) -> None:
        """Analyses each branch from the same entry env, then unions results."""
        entry = state.copy_env()
        merged: Dict[str, TaintSet] = {}
        for branch in branches:
            if not branch:
                continue
            state.env = {k: set(v) for k, v in entry.items()}
            self._exec_body(branch, state, qualname)
            for key, labels in state.env.items():
                merged.setdefault(key, set()).update(labels)
        state.env = {k: set(v) for k, v in entry.items()}
        state.merge_env(merged)

    def _exec_loop(
        self,
        body: Sequence[ast.stmt],
        orelse: Sequence[ast.stmt],
        state: ScopeState,
        qualname: str,
    ) -> None:
        """
        Approximates loop-carried taint with one silent warm-up pass over the
        body followed by one reporting pass, so a value assigned at the bottom
        of the loop is visible at the top without duplicating findings.
        """
        was_emitting = state.emit
        state.emit = False
        self._exec_body(body, state, qualname)
        state.emit = was_emitting
        self._exec_body(body, state, qualname)
        if orelse:
            self._exec_body(orelse, state, qualname)

    def _assign_target(self, target: ast.expr, labels: TaintSet, state: ScopeState) -> None:
        if isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._assign_target(elt, labels, state)
            return
        if isinstance(target, ast.Starred):
            self._assign_target(target.value, labels, state)
            return
        key = expr_key(target)
        if key:
            state.assign(key, labels)
            return
        if isinstance(target, ast.Subscript):
            base = expr_key(target.value)
            if base:
                state.add(base, labels)

    # -- expression traversal ---------------------------------------------

    def _visit_expr(self, node: ast.AST, state: ScopeState) -> None:
        """
        Post-order traversal so nested calls are reported before their
        enclosing call, and so `walrus` bindings land before later uses.
        """
        if isinstance(node, ast.NamedExpr):
            self._visit_expr(node.value, state)
            self._assign_target(node.target, state.taint_of(node.value), state)
            return

        if isinstance(node, ast.Lambda):
            self._visit_expr(node.body, state)
            return

        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.expr, ast.keyword, ast.comprehension)):
                self._visit_expr(child, state)

        if isinstance(node, ast.Call):
            site = state.resolve_llm_call(node)
            if site is not None:
                self.llm_call_count += 1
                for prompt_arg in site.prompt_args:
                    key = expr_key(prompt_arg.expr)
                    if key:
                        self.record_prompt_var(key, getattr(node, "lineno", 0))
            self._record_call_arg_taint(node, state)
            if state.emit:
                for hook in self.hooks.on_call:
                    hook(node, state)

    def _record_call_arg_taint(self, node: ast.Call, state: ScopeState) -> None:
        """
        Records, for the silent iteration, which parameters of same-file
        functions receive tainted arguments, enabling one round of
        cross-function propagation inside the file.
        """
        if state.emit:
            return
        short = last_segment(call_name(node))
        if not short:
            return
        target = self.facts.func_index.get(short)
        if not target:
            return

        func_node = self._find_function(target)
        if func_node is None:
            return

        positional = list(func_node.args.posonlyargs) + list(func_node.args.args)
        offset = 1 if positional and positional[0].arg in {"self", "cls"} else 0

        for index, arg_expr in enumerate(node.args):
            slot = index + offset
            if slot >= len(positional):
                break
            kind = self._propagated_kind(state.kinds_of(arg_expr))
            if kind is not None:
                bucket = self._pending_param_taint.setdefault(target, {})
                bucket[positional[slot].arg] = kind

        known = {a.arg for a in positional + list(func_node.args.kwonlyargs)}
        for kw in node.keywords:
            if kw.arg and kw.arg in known:
                kind = self._propagated_kind(state.kinds_of(kw.value))
                if kind is not None:
                    bucket = self._pending_param_taint.setdefault(target, {})
                    bucket[kw.arg] = kind

    @staticmethod
    def _propagated_kind(kinds: Set[TaintKind]) -> Optional[TaintKind]:
        """
        Which taint kind, if any, crosses a function boundary.

        SECRET is deliberately excluded. Measured across the three evaluation
        repositories, inferring "this parameter holds a credential" from one
        caller produced eight findings and every one was wrong: parameters
        named `item`, `endpoint`, and `picture_url` were reported as
        credentials in logs. A credential is recognised from its own source -
        an environment lookup with a credential-shaped name, or a
        credential-shaped identifier - not from a single call site.

        UNTRUSTED outranks LLM_OUTPUT when both reach a parameter, because the
        untrusted path is the one that starts an attack.
        """
        if TaintKind.UNTRUSTED in kinds:
            return TaintKind.UNTRUSTED
        if TaintKind.LLM_OUTPUT in kinds:
            return TaintKind.LLM_OUTPUT
        return None

    def _find_function(
        self, qualname: str
    ) -> Optional[ast.FunctionDef | ast.AsyncFunctionDef]:
        parts = qualname.split(".")
        node: ast.AST = self.tree
        for part in parts:
            match = None
            for child in ast.iter_child_nodes(node):
                if (
                    isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                    and child.name == part
                ):
                    match = child
                    break
            if match is None:
                return None
            node = match
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return node
        return None

    def _fire_test_hooks(self, stmt: ast.stmt, state: ScopeState) -> None:
        if not state.emit:
            return
        for hook in self.hooks.on_test:
            hook(stmt, state)
