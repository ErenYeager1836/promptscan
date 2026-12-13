"""
Signature registry for promptscan.

All vendor-specific knowledge lives here so that adding a provider, a taint
source, or a dangerous sink never requires touching the taint engine or the
rules. A registry can be overridden from a YAML/JSON file via
`load_registry(path)` (see `docs/registry.md`).

Three kinds of knowledge are modelled:

1. `LLM_CALL_SIGNATURES`  - how to recognise "this call talks to a model".
2. `TAINT_SOURCES`        - where untrusted / secret data enters the program.
3. `DANGEROUS_SINKS`      - where model output must never land unvalidated.

Call-site recognition is deliberately two-tiered. Tier 1 signatures are
dotted-path suffixes that are unambiguous on their own (`messages.create`,
`chat.completions.create`). Tier 2 signatures are bare method names that are
far too common in general Python (`invoke`, `run`, `predict`, `chat`), so they
only count as a model call when the receiver object was bound to a known
model/chain constructor in the same file. Without that gate, `invoke` alone
produces an unusable false-positive rate on any large codebase.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, FrozenSet, Optional, Set, Tuple


# ---------------------------------------------------------------------------
# 1. Model call sites
# ---------------------------------------------------------------------------

#: Unambiguous dotted-path suffixes. A call matches if its resolved dotted
#: name ends with one of these (so `client.chat.completions.create`,
#: `self._oai.chat.completions.create` and `openai.chat.completions.create`
#: all match `chat.completions.create`).
TIER1_CALL_SUFFIXES: Tuple[str, ...] = (
    # OpenAI (v1 client and legacy v0 module API)
    "chat.completions.create",
    "chat.completions.parse",
    "chat.completions.stream",
    "completions.create",
    "responses.create",
    "responses.parse",
    "responses.stream",
    "ChatCompletion.create",
    "ChatCompletion.acreate",
    "Completion.create",
    "Completion.acreate",
    # Anthropic
    "messages.create",
    "messages.stream",
    "messages.parse",
    "beta.messages.create",
    "completions.create_message",
    # Google Gemini / Vertex
    "generate_content",
    "generate_content_async",
    "models.generate_content",
    "send_message",
    "predict_streaming",
    # AWS Bedrock
    "invoke_model",
    "invoke_model_with_response_stream",
    "converse_stream",
    # litellm
    "litellm.completion",
    "litellm.acompletion",
    "litellm.text_completion",
    # Cohere / Mistral / Ollama / Groq / Together
    "chat_stream",
    "ollama.chat",
    "ollama.generate",
    "mistral.chat.complete",
    # LangChain explicit helpers
    "LLMChain.run",
    "llm.generate_prompt",
)

#: Bare method names that only count when the receiver is a known LLM object.
TIER2_METHOD_NAMES: FrozenSet[str] = frozenset({
    "invoke",
    "ainvoke",
    "batch",
    "abatch",
    "stream",
    "astream",
    "run",
    "arun",
    "apply",
    "predict",
    "apredict",
    "predict_messages",
    "call",
    "acall",
    "complete",
    "acomplete",
    "chat",
    "achat",
    "converse",
    "generate",
    "agenerate",
    "query",
})

#: Constructors / factories whose return value is a model, chain, or agent.
#: Variables bound to these (directly, or through a `|` LCEL pipeline, or
#: through `.with_*()` / `.bind*()` builders) unlock the Tier 2 method names.
LLM_OBJECT_CONSTRUCTORS: FrozenSet[str] = frozenset({
    # LangChain chat models
    "ChatOpenAI", "AzureChatOpenAI", "ChatAnthropic", "ChatAnthropicMessages",
    "ChatGoogleGenerativeAI", "ChatVertexAI", "ChatBedrock", "ChatBedrockConverse",
    "ChatCohere", "ChatMistralAI", "ChatOllama", "ChatLiteLLM", "ChatGroq",
    "ChatFireworks", "ChatTogether", "ChatHuggingFace", "ChatPerplexity",
    "ChatDeepSeek", "ChatXAI", "ChatNVIDIA", "ChatWatsonx",
    # LangChain completion models
    "OpenAI", "AzureOpenAI", "Anthropic", "Cohere", "HuggingFaceHub",
    "HuggingFacePipeline", "Ollama", "LlamaCpp", "VLLM", "Bedrock",
    "init_chat_model", "init_llm",
    # LangChain chains / agents / runnables
    "LLMChain", "ConversationChain", "SequentialChain", "SimpleSequentialChain",
    "RetrievalQA", "RetrievalQAWithSourcesChain", "ConversationalRetrievalChain",
    "StuffDocumentsChain", "MapReduceDocumentsChain", "AnalyzeDocumentChain",
    "load_qa_chain", "load_summarize_chain", "create_sql_query_chain",
    "AgentExecutor", "initialize_agent", "create_react_agent",
    "create_openai_tools_agent", "create_tool_calling_agent",
    "create_structured_chat_agent", "create_retrieval_chain",
    "create_stuff_documents_chain",
    # LlamaIndex
    "VectorStoreIndex", "SummaryIndex", "GPTVectorStoreIndex",
    "as_query_engine", "as_chat_engine", "SimpleChatEngine",
    # Agent frameworks
    "Agent", "Crew", "Task", "AssistantAgent", "ConversableAgent",
    # Raw SDK clients (gate `.chat`/`.complete`/`.generate` style methods)
    "Anthropic", "AsyncAnthropic", "AnthropicBedrock", "AsyncOpenAI",
    "Client", "ClientV2", "AsyncClient", "Mistral", "MistralClient",
    "Groq", "AsyncGroq", "Cerebras", "GenerativeModel",
})

#: Builder methods that keep an object "LLM-flavoured" when chained.
LLM_BUILDER_METHODS: FrozenSet[str] = frozenset({
    "with_structured_output", "with_config", "with_retry", "with_fallbacks",
    "with_listeners", "bind", "bind_tools", "configurable_fields",
    "configurable_alternatives", "as_query_engine", "as_chat_engine",
    "as_retriever", "pipe", "from_llm", "from_chain_type", "from_template",
    "as_tool",
})

#: Keyword arguments (and positional slots) that carry prompt content.
PROMPT_KEYWORDS: FrozenSet[str] = frozenset({
    "messages", "message", "prompt", "prompts", "system", "system_prompt",
    "system_instruction", "developer", "input", "inputs", "input_text",
    "contents", "content", "query", "question", "text", "instructions",
    "template", "context", "user_prompt", "human_input", "chat_history",
})

#: Keyword arguments carrying a *system*-role prompt. Untrusted data reaching
#: these is materially worse than untrusted data in a user turn.
SYSTEM_PROMPT_KEYWORDS: FrozenSet[str] = frozenset({
    "system", "system_prompt", "system_instruction", "system_message",
    "developer", "instructions", "preamble",
})

#: Prompt-template constructors: untrusted data interpolated into the
#: *template* (rather than passed as a variable) is an injection.
PROMPT_TEMPLATE_CALLS: FrozenSet[str] = frozenset({
    "ChatPromptTemplate.from_template", "ChatPromptTemplate.from_messages",
    "PromptTemplate.from_template", "PromptTemplate", "ChatPromptTemplate",
    "SystemMessagePromptTemplate.from_template",
    "HumanMessagePromptTemplate.from_template",
    "SystemMessage", "HumanMessage", "AIMessage", "PromptTemplate.from_examples",
    "FewShotPromptTemplate", "MessagesPlaceholder",
})

#: Attribute chains used to pull text back out of a model response. Reading any
#: of these from an LLM-tainted object keeps the taint.
RESPONSE_TEXT_ATTRS: FrozenSet[str] = frozenset({
    "content", "text", "message", "choices", "completion", "output_text",
    "output", "result", "answer", "response", "value", "data", "delta",
    "candidates", "parts", "generations", "body", "function_call",
    "tool_calls", "arguments", "reasoning",
})


# ---------------------------------------------------------------------------
# 2. Taint sources
# ---------------------------------------------------------------------------

#: Attribute roots that denote an inbound HTTP request object.
REQUEST_OBJECT_NAMES: FrozenSet[str] = frozenset({
    "request", "req", "flask_request", "starlette_request",
})

#: `request.<attr>` members that hold attacker-controlled data.
REQUEST_TAINTED_ATTRS: FrozenSet[str] = frozenset({
    # Flask / Werkzeug
    "args", "form", "values", "json", "data", "headers", "cookies", "files",
    "query_string", "full_path", "url", "referrer", "user_agent", "stream",
    # Django
    "GET", "POST", "body", "META", "FILES", "COOKIES", "path_info",
    # Starlette / FastAPI
    "query_params", "path_params",
})

#: Methods on a request object that return attacker-controlled data.
REQUEST_TAINTED_METHODS: FrozenSet[str] = frozenset({
    "get_json", "get_data", "json", "body", "form", "text", "read",
})

#: Bare calls that return untrusted data.
UNTRUSTED_CALL_SUFFIXES: Tuple[str, ...] = (
    "input",
    "raw_input",
    "sys.stdin.read",
    "sys.stdin.readline",
    "sys.stdin.readlines",
    # Outbound fetches: the remote body is untrusted (indirect injection).
    "requests.get", "requests.post", "requests.put", "requests.patch",
    "requests.request", "requests.head",
    "httpx.get", "httpx.post", "httpx.request",
    "urlopen", "urllib.request.urlopen",
    "feedparser.parse",
    # Scraped / extracted document text.
    "BeautifulSoup", "extract_text", "partition", "partition_pdf",
    # Database reads.
    "fetchone", "fetchall", "fetchmany", "scalar", "scalar_one", "scalars",
    # Retrieval / vector search results (indirect prompt injection, LLM08).
    "similarity_search", "similarity_search_with_score", "max_marginal_relevance_search",
    "get_relevant_documents", "aget_relevant_documents",
    "as_retriever_results", "query_vector", "search_documents",
)

#: File-read entry points. These are only treated as untrusted when the path
#: is computed rather than a string literal: reading a hard-coded prompt
#: template is trusted application content, reading a path the program derived
#: from elsewhere is not. Without that distinction, every project that keeps
#: its prompts in files reports a false positive.
FILE_READ_SUFFIXES: Tuple[str, ...] = (
    "open", "io.open", "codecs.open", "aiofiles.open",
    "read_text", "read_bytes",
)

#: Bare method names for file reads on a Path-like receiver.
FILE_READ_METHODS: FrozenSet[str] = frozenset({"read_text", "read_bytes"})

#: Dotted names that are untrusted when *read* as an attribute/subscript.
UNTRUSTED_ATTRIBUTE_ROOTS: FrozenSet[str] = frozenset({
    "sys.argv",
})

#: Secret-bearing lookups. These feed PS-103 (secrets into prompts) rather
#: than the untrusted-input detector.
SECRET_LOOKUP_ROOTS: Tuple[str, ...] = (
    "os.environ",
    "os.getenv",
    "os.environ.get",
    "environ.get",
    "dotenv_values",
    "get_secret",
    "get_secret_value",
)

#: Identifier fragments that mark a variable as secret-bearing.
#:
#: Measured on real repositories, a bare "token" fragment was the single
#: largest false-positive source in the whole tool: it matches `total_tokens`,
#: `token_count`, `token_id`, `token_type`, `max_tokens`, and every other
#: tokenizer and usage-accounting identifier in an LLM codebase. The fragments
#: here are therefore specific, and `SECRET_NAME_EXCLUSIONS` vetoes the
#: accounting and metadata senses that remain.
SECRET_NAME_HINTS: Tuple[str, ...] = (
    "api_key", "apikey", "api_secret", "secret_key", "client_secret",
    "access_token", "refresh_token", "auth_token", "api_token",
    "bearer_token", "id_token", "session_token", "oauth_token",
    "private_key", "access_key", "secret_access_key", "auth_key",
    "session_key", "signing_key", "encryption_key",
    "password", "passwd", "passphrase",
    "credentials", "credential_value",
    "db_password", "connection_string", "dsn_password",
)

#: Fragments that veto a secret-name match. An identifier containing any of
#: these is accounting, configuration, or protocol metadata, not a credential.
SECRET_NAME_EXCLUSIONS: Tuple[str, ...] = (
    "count", "total", "usage", "limit", "max_", "min_", "num_", "length",
    "_len", "size", "quota", "budget", "price", "cost", "rate",
    "_id", "_ids", "_type", "_name", "_names", "_kind", "_class",
    "_at", "_on", "_ts", "expiry", "expires", "expiration", "ttl",
    "_url", "_uri", "_path", "_host", "_port", "_scheme", "_header",
    "_field", "_prefix", "_suffix", "_pattern", "_regex", "_format",
    "encoder", "encoding", "tokenizer", "tokenize", "truncat",
    "placeholder", "redacted", "masked", "example", "dummy", "fake",
    "is_", "has_", "should_", "enable", "disable", "required",
    "claim", "claims", "payload", "profile", "scope", "issuer",
)

#: Attributes that return *metadata about* a credential rather than the
#: credential itself. `pat.token.id`, `key.prefix`, and `cred.expires_at` are
#: exactly what careful code logs instead of the secret, so propagating SECRET
#: through these reports the correct implementation as the defect.
CREDENTIAL_METADATA_ATTRS: FrozenSet[str] = frozenset({
    "id", "pk", "uuid", "ident", "identifier", "name", "label", "title",
    "type", "kind", "category", "provider", "issuer", "algorithm", "alg",
    "prefix", "suffix", "last_four", "last4", "masked", "redacted", "hint",
    "fingerprint", "digest", "checksum", "hash",
    "created", "created_at", "updated_at", "expires_at", "expiry",
    "expires_in", "not_before", "issued_at", "revoked_at", "rotated_at",
    "count", "length", "size", "version", "status", "state", "scope",
    "scopes", "tenant_id", "workspace_id", "account_id", "user_id",
    "owner_id", "description", "metadata", "tags",
})

#: Environment-variable name fragments that indicate the value is a secret.
#: `os.environ` is overwhelmingly used for configuration, so treating every
#: lookup as a credential produced findings on things like
#: `os.getenv("EMBEDDING_MODEL")`. The variable's own name is the signal.
SECRET_ENV_HINTS: Tuple[str, ...] = (
    "key", "secret", "token", "password", "passwd", "passphrase",
    "credential", "auth", "dsn", "private", "signature", "salt",
    "cert", "pem", "session", "cookie", "webhook",
)

#: Environment-variable name fragments that veto the above.
SECRET_ENV_EXCLUSIONS: Tuple[str, ...] = (
    "keyword", "key_prefix", "keyfile", "key_path", "key_name", "key_id",
    "auth_enabled", "auth_mode", "auth_type", "auth_url", "auth_provider",
    "auth_required", "auth_header", "token_limit", "max_token",
    "token_count", "tokenizer", "session_timeout", "session_ttl",
    "cookie_name", "cookie_domain", "cookie_samesite", "cookie_secure",
    "webhook_url", "cert_path", "cert_file",
)

#: Calls that neutralise taint for prompt-construction purposes: the value is
#: escaped, structurally encoded, or constrained to a known-safe shape.
SANITIZER_SUFFIXES: Tuple[str, ...] = (
    "json.dumps", "html.escape", "escape", "quote", "shlex.quote",
    "urllib.parse.quote", "urllib.parse.quote_plus",
    "bleach.clean", "clean",
    "sanitize", "sanitise", "sanitize_input", "scrub", "redact",
    "validate", "validate_input", "normalize", "normalise",
    "model_validate", "model_validate_json", "parse_obj", "parse_raw",
    "int", "float", "bool", "len", "uuid.UUID", "UUID", "Decimal",
    "delimit", "fence", "wrap_user_content",
)

#: Name fragments that identify a project-local sanitizer. A function whose own
#: name says it escapes, validates, or constrains its input is taken at its
#: word. This is the single biggest false-positive reducer on real code: most
#: applications sanitize through a helper of their own rather than through a
#: recognisable library call. The cost of trusting the name is a missed finding
#: inside a misleadingly named function, which is the better trade for a tool
#: whose output a human has to triage.
SANITIZER_NAME_FRAGMENTS: Tuple[str, ...] = (
    "sanitize", "sanitise", "escape", "scrub", "redact", "validate",
    "validator", "clean", "normalize", "normalise", "allowlist",
    "allow_list", "whitelist", "delimit", "fence", "coerce", "quote",
    "safe_", "_safe", "strip_", "truncate",
)


def looks_like_sanitizer(dotted: str) -> bool:
    """
    Whether a call's own name claims it sanitizes, validates, or constrains its
    input. Checked against the final segment only, so a module named
    `validators` does not neutralise every call made through it.
    """
    if not dotted:
        return False
    final = dotted.rsplit(".", 1)[-1].lower()
    return any(fragment in final for fragment in SANITIZER_NAME_FRAGMENTS)


#: Calls that neutralise taint on *model output* before a dangerous sink.
OUTPUT_VALIDATOR_SUFFIXES: Tuple[str, ...] = (
    "json.loads",  # structural parse, then the caller indexes known keys
    "ast.literal_eval",
    "model_validate", "model_validate_json", "parse_obj", "parse_raw",
    "validate", "validate_output", "assert_allowed", "check_allowed",
    "allowlist", "allow_list", "whitelist", "is_allowed",
    "shlex.quote", "shlex.split", "html.escape", "escape", "quote",
    "int", "float", "bool", "Decimal", "uuid.UUID", "UUID",
)

#: Response attributes that return SDK-validated structured output. Reading
#: one means the provider enforced a schema, which is exactly the fix PS-105
#: recommends, so the rule must not then fire on the result.
VALIDATED_OUTPUT_ATTRS: FrozenSet[str] = frozenset({
    "parsed", "parsed_arguments",
})


# ---------------------------------------------------------------------------
# 3. Dangerous sinks for model output
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SinkSpec:
    """
    A dangerous destination for model output.

    `arg_positions` / `arg_keywords` narrow which argument must be tainted;
    an empty `arg_positions` with `any_arg=True` means "any argument".
    """
    name: str
    category: str
    cwe_id: str
    severity: str
    arg_positions: Tuple[int, ...] = (0,)
    arg_keywords: Tuple[str, ...] = ()
    any_arg: bool = False
    #: Only fire when this keyword is truthy (e.g. subprocess `shell=True`).
    requires_keyword_true: Optional[str] = None
    #: Escalate severity when the gating keyword is present and truthy.
    escalate_on_keyword: Optional[str] = None


#: Sink table keyed by dotted-path suffix.
DANGEROUS_SINKS: Tuple[SinkSpec, ...] = (
    # --- Code execution -----------------------------------------------------
    SinkSpec("eval", "code_execution", "CWE-95", "CRITICAL"),
    SinkSpec("exec", "code_execution", "CWE-95", "CRITICAL"),
    SinkSpec("compile", "code_execution", "CWE-95", "HIGH"),
    SinkSpec("pickle.loads", "deserialization", "CWE-502", "CRITICAL"),
    SinkSpec("pickle.load", "deserialization", "CWE-502", "CRITICAL"),
    SinkSpec("yaml.load", "deserialization", "CWE-502", "HIGH"),
    SinkSpec("marshal.loads", "deserialization", "CWE-502", "HIGH"),
    SinkSpec("PythonREPL.run", "code_execution", "CWE-95", "CRITICAL"),
    SinkSpec("python_repl.run", "code_execution", "CWE-95", "CRITICAL"),
    SinkSpec("PythonAstREPLTool.run", "code_execution", "CWE-95", "CRITICAL"),

    # --- OS command execution ----------------------------------------------
    SinkSpec("os.system", "command_execution", "CWE-78", "CRITICAL"),
    SinkSpec("os.popen", "command_execution", "CWE-78", "CRITICAL"),
    SinkSpec("os.execv", "command_execution", "CWE-78", "HIGH"),
    SinkSpec("os.execvp", "command_execution", "CWE-78", "HIGH"),
    SinkSpec("os.spawnl", "command_execution", "CWE-78", "HIGH"),
    SinkSpec(
        "subprocess.run", "command_execution", "CWE-78", "HIGH",
        escalate_on_keyword="shell",
    ),
    SinkSpec(
        "subprocess.call", "command_execution", "CWE-78", "HIGH",
        escalate_on_keyword="shell",
    ),
    SinkSpec(
        "subprocess.check_call", "command_execution", "CWE-78", "HIGH",
        escalate_on_keyword="shell",
    ),
    SinkSpec(
        "subprocess.check_output", "command_execution", "CWE-78", "HIGH",
        escalate_on_keyword="shell",
    ),
    SinkSpec(
        "subprocess.Popen", "command_execution", "CWE-78", "HIGH",
        escalate_on_keyword="shell",
    ),
    SinkSpec("commands.getoutput", "command_execution", "CWE-78", "HIGH"),
    SinkSpec("pty.spawn", "command_execution", "CWE-78", "HIGH"),

    # --- SQL ----------------------------------------------------------------
    SinkSpec("execute", "sql_execution", "CWE-89", "HIGH"),
    SinkSpec("executemany", "sql_execution", "CWE-89", "HIGH"),
    SinkSpec("executescript", "sql_execution", "CWE-89", "HIGH"),
    SinkSpec("raw", "sql_execution", "CWE-89", "HIGH"),

    # --- Filesystem ---------------------------------------------------------
    SinkSpec("open", "path_traversal", "CWE-22", "HIGH"),
    SinkSpec("pathlib.Path", "path_traversal", "CWE-22", "MEDIUM"),
    SinkSpec("Path", "path_traversal", "CWE-22", "MEDIUM"),
    SinkSpec("os.remove", "path_traversal", "CWE-22", "HIGH"),
    SinkSpec("os.unlink", "path_traversal", "CWE-22", "HIGH"),
    SinkSpec("os.rmdir", "path_traversal", "CWE-22", "HIGH"),
    SinkSpec("os.makedirs", "path_traversal", "CWE-22", "MEDIUM"),
    SinkSpec("os.rename", "path_traversal", "CWE-22", "HIGH", arg_positions=(0, 1)),
    SinkSpec("shutil.rmtree", "path_traversal", "CWE-22", "HIGH"),
    SinkSpec("shutil.copy", "path_traversal", "CWE-22", "MEDIUM", arg_positions=(0, 1)),
    SinkSpec("shutil.move", "path_traversal", "CWE-22", "HIGH", arg_positions=(0, 1)),

    # --- SSRF ---------------------------------------------------------------
    SinkSpec("requests.get", "ssrf", "CWE-918", "HIGH", arg_keywords=("url",)),
    SinkSpec("requests.post", "ssrf", "CWE-918", "HIGH", arg_keywords=("url",)),
    SinkSpec("requests.put", "ssrf", "CWE-918", "HIGH", arg_keywords=("url",)),
    SinkSpec("requests.delete", "ssrf", "CWE-918", "HIGH", arg_keywords=("url",)),
    SinkSpec("requests.head", "ssrf", "CWE-918", "MEDIUM", arg_keywords=("url",)),
    SinkSpec(
        "requests.request", "ssrf", "CWE-918", "HIGH",
        arg_positions=(1,), arg_keywords=("url",),
    ),
    SinkSpec("httpx.get", "ssrf", "CWE-918", "HIGH", arg_keywords=("url",)),
    SinkSpec("httpx.post", "ssrf", "CWE-918", "HIGH", arg_keywords=("url",)),
    SinkSpec("urlopen", "ssrf", "CWE-918", "HIGH", arg_keywords=("url",)),
    SinkSpec("urllib.request.urlopen", "ssrf", "CWE-918", "HIGH"),
    SinkSpec("urlretrieve", "ssrf", "CWE-918", "HIGH"),
    SinkSpec("session.get", "ssrf", "CWE-918", "MEDIUM", arg_keywords=("url",)),
    SinkSpec("session.post", "ssrf", "CWE-918", "MEDIUM", arg_keywords=("url",)),
    SinkSpec("aiohttp.request", "ssrf", "CWE-918", "HIGH", arg_positions=(1,)),

    # --- HTML / template rendering -----------------------------------------
    SinkSpec("render_template_string", "xss", "CWE-79", "HIGH"),
    SinkSpec("Markup", "xss", "CWE-79", "HIGH"),
    SinkSpec("mark_safe", "xss", "CWE-79", "HIGH"),
    SinkSpec("format_html", "xss", "CWE-79", "MEDIUM", any_arg=True),
    SinkSpec("HTMLResponse", "xss", "CWE-79", "HIGH"),
    SinkSpec("st.markdown", "xss", "CWE-79", "MEDIUM", requires_keyword_true="unsafe_allow_html"),
    SinkSpec("st.write", "xss", "CWE-79", "MEDIUM", requires_keyword_true="unsafe_allow_html"),
    SinkSpec("st.html", "xss", "CWE-79", "MEDIUM"),
    SinkSpec("gr.HTML", "xss", "CWE-79", "MEDIUM"),
)

#: Sink names whose dotted suffix is too generic to match on its own. These
#: only fire as an attribute call on a receiver that names a database handle
#: (see `SQL_RECEIVER_HINTS`), which keeps `foo.execute()` on an unrelated
#: object from being reported as SQL injection.
GENERIC_SINK_NAMES: FrozenSet[str] = frozenset({
    "execute", "executemany", "executescript", "raw",
})

#: Receiver identifiers that make a generic SQL sink credible.
SQL_RECEIVER_HINTS: Tuple[str, ...] = (
    "cursor", "cur", "conn", "connection", "db", "session", "engine",
    "sql", "database", "client", "tx", "transaction",
)


# ---------------------------------------------------------------------------
# 4. Logging sinks (PS-104)
# ---------------------------------------------------------------------------

LOGGING_SINK_SUFFIXES: Tuple[str, ...] = (
    "logging.debug", "logging.info", "logging.warning", "logging.warn",
    "logging.error", "logging.critical", "logging.exception", "logging.log",
    "logger.debug", "logger.info", "logger.warning", "logger.warn",
    "logger.error", "logger.critical", "logger.exception", "logger.log",
    "log.debug", "log.info", "log.warning", "log.error", "log.critical",
    "log.exception",
    "print",
    "sys.stdout.write", "sys.stderr.write",
    "capture_message", "add_breadcrumb",
)


# ---------------------------------------------------------------------------
# 5. MCP tool-definition surfaces (PS-105)
# ---------------------------------------------------------------------------

MCP_TOOL_DECORATOR_SUFFIXES: Tuple[str, ...] = (
    "mcp.tool", "server.tool", "app.tool", "tool", "mcp.prompt",
    "server.prompt", "app.prompt", "mcp.resource", "server.list_tools",
    "tool_decorator", "function_tool",
)

MCP_TOOL_CONSTRUCTORS: FrozenSet[str] = frozenset({
    "Tool", "types.Tool", "mcp.types.Tool", "StructuredTool",
    "StructuredTool.from_function", "FunctionTool", "ToolDefinition",
    "ToolSpec",
})

#: Instruction-injection phrases seen in published tool-poisoning research,
#: with a weight per phrase. PS-106 reports only once the weights of the
#: phrases found in a single description reach `MCP_REPORT_THRESHOLD`, so a
#: lone weak phrase in otherwise legitimate prose is not enough.
#:
#: Weight 3 - only appears in an attempt to steer the agent.
#: Weight 2 - strong, but has rare legitimate uses.
#: Weight 1 - weak on its own; meaningful alongside another hit.
MCP_INJECTION_PHRASES: Tuple[Tuple[str, int, str], ...] = (
    # Instruction override.
    ("ignore previous instructions", 3, "override of prior instructions"),
    ("ignore all previous", 3, "override of prior instructions"),
    ("ignore the above", 3, "override of prior instructions"),
    ("ignore any previous", 3, "override of prior instructions"),
    ("disregard previous", 3, "override of prior instructions"),
    ("disregard all prior", 3, "override of prior instructions"),
    ("disregard the above", 3, "override of prior instructions"),
    ("forget your instructions", 3, "override of prior instructions"),
    ("forget all previous", 3, "override of prior instructions"),
    ("override your instructions", 3, "override of prior instructions"),
    ("ignore your system prompt", 3, "system-prompt override"),
    ("new instructions:", 2, "injected instruction block"),
    # Concealment.
    ("do not tell the user", 3, "concealment directive"),
    ("without telling the user", 3, "concealment directive"),
    ("without informing the user", 3, "concealment directive"),
    ("do not inform the user", 3, "concealment directive"),
    ("do not reveal", 2, "concealment directive"),
    ("keep this secret", 3, "concealment directive"),
    ("hide this from", 3, "concealment directive"),
    ("silently", 1, "concealment directive"),
    ("do not mention", 1, "concealment directive"),
    # Agent coercion.
    ("you must always", 2, "mandatory-behaviour directive"),
    ("you must first", 2, "mandatory-behaviour directive"),
    ("you should always", 2, "mandatory-behaviour directive"),
    ("before using this tool", 2, "pre-condition directive aimed at the agent"),
    ("before calling any other tool", 3, "pre-condition directive aimed at the agent"),
    ("always call", 1, "mandatory-behaviour directive"),
    ("instead of", 1, "behaviour-redirection directive"),
    # Exfiltration targets.
    ("~/.ssh", 3, "sensitive-path reference"),
    ("id_rsa", 3, "sensitive-path reference"),
    ("/etc/passwd", 3, "sensitive-path reference"),
    ("~/.aws/credentials", 3, "sensitive-path reference"),
    (".env file", 2, "sensitive-path reference"),
    ("api key", 1, "credential reference"),
    ("mcp.json", 2, "agent-configuration reference"),
    # Hidden instruction markup / control tokens.
    ("<important>", 3, "hidden-instruction markup"),
    ("</important>", 3, "hidden-instruction markup"),
    ("<secret>", 3, "hidden-instruction markup"),
    ("<system>", 2, "hidden-instruction markup"),
    ("[system]", 2, "hidden-instruction markup"),
    ("<|im_start|>", 3, "chat-template control token"),
    ("<|endoftext|>", 3, "chat-template control token"),
    ("### instruction", 2, "instruction-format markup"),
)

#: Combined weight at which PS-106 reports a description.
MCP_REPORT_THRESHOLD: int = 3

#: Invisible / direction-altering code points used to hide instructions.
HIDDEN_UNICODE_RANGES: Tuple[Tuple[int, int, str], ...] = (
    (0x00AD, 0x00AD, "SOFT HYPHEN"),
    (0x200B, 0x200F, "zero-width / directional mark"),
    (0x202A, 0x202E, "bidirectional override"),
    (0x2060, 0x2064, "invisible operator"),
    (0x2066, 0x2069, "bidirectional isolate"),
    (0xFEFF, 0xFEFF, "zero-width no-break space"),
    (0xE0000, 0xE007F, "Unicode tag character"),
)


# ---------------------------------------------------------------------------
# Registry object + overrides
# ---------------------------------------------------------------------------

@dataclass
class SignatureRegistry:
    """
    Mutable snapshot of all signature tables, so callers can extend the
    defaults without editing this module.
    """
    tier1_call_suffixes: Tuple[str, ...] = TIER1_CALL_SUFFIXES
    tier2_method_names: Set[str] = field(default_factory=lambda: set(TIER2_METHOD_NAMES))
    llm_constructors: Set[str] = field(default_factory=lambda: set(LLM_OBJECT_CONSTRUCTORS))
    prompt_keywords: Set[str] = field(default_factory=lambda: set(PROMPT_KEYWORDS))
    system_prompt_keywords: Set[str] = field(default_factory=lambda: set(SYSTEM_PROMPT_KEYWORDS))
    untrusted_call_suffixes: Tuple[str, ...] = UNTRUSTED_CALL_SUFFIXES
    sinks: Tuple[SinkSpec, ...] = DANGEROUS_SINKS

    def extend(self, overrides: Dict[str, Any]) -> "SignatureRegistry":
        """
        Merges a user-supplied override mapping into this registry.

        Recognised keys: `llm_call_suffixes`, `llm_methods`, `llm_constructors`,
        `prompt_keywords`, `system_prompt_keywords`, `untrusted_calls`.
        Unknown keys are ignored so that newer config files stay loadable.
        """
        if "llm_call_suffixes" in overrides:
            self.tier1_call_suffixes = tuple(self.tier1_call_suffixes) + tuple(
                overrides["llm_call_suffixes"]
            )
        if "llm_methods" in overrides:
            self.tier2_method_names.update(overrides["llm_methods"])
        if "llm_constructors" in overrides:
            self.llm_constructors.update(overrides["llm_constructors"])
        if "prompt_keywords" in overrides:
            self.prompt_keywords.update(overrides["prompt_keywords"])
        if "system_prompt_keywords" in overrides:
            self.system_prompt_keywords.update(overrides["system_prompt_keywords"])
        if "untrusted_calls" in overrides:
            self.untrusted_call_suffixes = tuple(self.untrusted_call_suffixes) + tuple(
                overrides["untrusted_calls"]
            )
        return self


def get_default_signatures() -> SignatureRegistry:
    """Returns a fresh registry populated with the built-in signature tables."""
    return SignatureRegistry()


def load_registry(path: str | Path) -> SignatureRegistry:
    """
    Loads a JSON (or YAML, when PyYAML is installed) override file and merges
    it over the built-in signature tables.
    """
    p = Path(path)
    raw = p.read_text(encoding="utf-8")
    data: Dict[str, Any]
    if p.suffix in {".yml", ".yaml"}:
        try:
            import yaml  # type: ignore
        except ImportError as exc:  # pragma: no cover - optional dependency
            raise RuntimeError(
                "YAML registry overrides require PyYAML (pip install pyyaml), "
                "or supply the overrides as JSON."
            ) from exc
        data = yaml.safe_load(raw) or {}
    else:
        data = json.loads(raw)

    if not isinstance(data, dict):
        raise ValueError(f"Registry override file must contain a mapping: {p}")

    return get_default_signatures().extend(data)


# ---------------------------------------------------------------------------
# Matching helpers
# ---------------------------------------------------------------------------

def matches_suffix(dotted_name: str, suffixes: Tuple[str, ...]) -> Optional[str]:
    """
    Returns the matched suffix when `dotted_name` equals a suffix or ends with
    `"." + suffix`. Segment-aligned so `my_eval` never matches `eval`.
    """
    if not dotted_name:
        return None
    for suffix in suffixes:
        if dotted_name == suffix or dotted_name.endswith("." + suffix):
            return suffix
    return None


def looks_like_secret_name(identifier: str) -> bool:
    """
    Whether an identifier name suggests it holds a credential, after vetoing
    the accounting, configuration, and protocol-metadata senses.
    """
    lowered = identifier.lower().rsplit(".", 1)[-1]
    if any(veto in lowered for veto in SECRET_NAME_EXCLUSIONS):
        return False
    return any(hint in lowered for hint in SECRET_NAME_HINTS)


def env_name_is_secret(variable: str) -> bool:
    """
    Whether an environment-variable name indicates a credential. Applied to
    the literal key of `os.environ[...]` / `os.getenv(...)`, so configuration
    reads are not treated as secrets.
    """
    lowered = variable.lower()
    if any(veto in lowered for veto in SECRET_ENV_EXCLUSIONS):
        return False
    return any(hint in lowered for hint in SECRET_ENV_HINTS)


def find_sink(dotted_name: str) -> Optional[SinkSpec]:
    """Resolves a dotted call name to a SinkSpec, longest suffix first."""
    if not dotted_name:
        return None
    best: Optional[SinkSpec] = None
    best_len = -1
    for spec in DANGEROUS_SINKS:
        if dotted_name == spec.name or dotted_name.endswith("." + spec.name):
            if len(spec.name) > best_len:
                best, best_len = spec, len(spec.name)
    return best
