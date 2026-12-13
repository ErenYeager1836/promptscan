"""
PS-102 negative fixture: the same sinks as `ps102_output_sink_vulnerable.py`,
with model output validated, allowlisted, or kept out of the sink entirely.

This file must produce zero findings. Note that several of these are safe
because the value reaching the sink is no longer derived from the model at
all - that is the point. A SAST rule that cannot tell the difference between
"the model chose the command" and "the model chose which of three fixed
commands to run" is not usable.
"""

import html
import json
import os
import shlex
import subprocess
from pathlib import Path

import anthropic
import openai
import requests
from markupsafe import escape
from langchain_openai import ChatOpenAI

oai = openai.OpenAI()
claude = anthropic.Anthropic()

ALLOWED_COMMANDS = {
    "disk": ["df", "-h"],
    "uptime": ["uptime"],
    "memory": ["free", "-m"],
}

ALLOWED_HOSTS = {"api.internal.example.com", "docs.example.com"}

REPORT_DIR = Path("/var/lib/app/reports").resolve()


def _ask(question):
    response = oai.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": question}],
    )
    return response.choices[0].message.content


def dispatch_allowlisted_command(question):
    # Safe: the model picks a key; the command itself is application-owned.
    intent = _ask(question)
    argv = ALLOWED_COMMANDS.get(intent)
    if argv is None:
        raise ValueError("unsupported intent")
    return subprocess.run(argv, shell=False, check=False)


def arithmetic_without_eval(question):
    # Safe: structured output parsed into a number, never evaluated as code.
    payload = json.loads(_ask(question))
    return float(payload["result"])


def literal_eval_of_model_output(question):
    # Safe: a literal parser cannot execute code.
    import ast as ast_module
    return ast_module.literal_eval(_ask(question))


def quoted_shell_argument(question):
    # Safe: the program is fixed and the model's text is shell-quoted.
    note = shlex.quote(_ask(question))
    return subprocess.run(["logger", note], shell=False, check=False)


def parameterized_sql(cursor, question):
    # Safe: the model supplies a bound parameter, not SQL text.
    name = _ask(question)
    cursor.execute("SELECT * FROM users WHERE name = %s", (name,))
    return cursor.fetchall()


def contained_report_path(question):
    # Safe: the resolved path is confirmed to stay inside a fixed base dir.
    requested = _ask(question)
    candidate = (REPORT_DIR / requested).resolve()
    if REPORT_DIR not in candidate.parents:
        raise PermissionError("path escapes the report directory")
    return candidate.read_text(encoding="utf-8")


def validate_path(raw):
    """Maps a model-supplied name onto a fixed set of permitted reports."""
    permitted = {"daily", "weekly", "monthly"}
    if raw not in permitted:
        raise ValueError("unknown report")
    return f"/var/lib/app/reports/{raw}.txt"


def open_validated_path(question):
    # Safe: a project-local validator constrains the value before the sink.
    with open(validate_path(_ask(question))) as handle:
        return handle.read()


def fetch_allowlisted_host(question):
    # Safe: the host is checked against an allowlist before the request.
    host = _ask(question)
    if host not in ALLOWED_HOSTS:
        raise ValueError("host not permitted")
    return requests.get(f"https://{host}/status", timeout=10).text


def render_escaped_html(question):
    # Safe: escaped before it is placed in markup.
    return f"<p>{html.escape(_ask(question))}</p>"


def render_markupsafe_escaped(question):
    # Safe: markupsafe.escape neutralises the markup.
    return escape(_ask(question))


def anthropic_output_as_data(task):
    # Safe: the response is returned to the caller, never executed.
    message = claude.messages.create(
        model="claude-sonnet-4-5",
        max_tokens=512,
        messages=[{"role": "user", "content": task}],
    )
    return message.content[0].text


def langchain_structured_output(task):
    # Safe: structured output validated into a known schema.
    llm = ChatOpenAI(model="gpt-4o-mini").with_structured_output(Plan)
    plan = llm.invoke(task)
    return dispatch_allowlisted_command(plan.intent)


class Plan:
    intent: str


def constant_command_regardless_of_model(question):
    # Safe: the model result is logged as data; the command is a constant.
    _ask(question)
    return subprocess.run(["uptime"], shell=False, check=False)


def model_output_never_reaches_sink(question):
    # Safe: two unrelated values; the sink argument is application-owned.
    summary = _ask(question)
    os.system("sync")
    return len(summary)


class Agent:
    def __init__(self):
        self.client = openai.OpenAI()
        self.last_intent = "uptime"

    def remember(self, question):
        reply = self.client.chat.completions.create(
            model="gpt-4o-mini",
            messages=[{"role": "user", "content": question}],
        )
        # Safe: the stored value is constrained to an allowlist key.
        candidate = reply.choices[0].message.content
        self.last_intent = candidate if candidate in ALLOWED_COMMANDS else "uptime"

    def act(self):
        # Safe: the stored key only selects an application-owned argv.
        return subprocess.run(
            ALLOWED_COMMANDS[self.last_intent], shell=False, check=False
        )
