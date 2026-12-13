"""
Unit tests for the taint engine: call-site resolution, propagation rules, and
the precision gates that keep the detectors usable on real code.
"""

from __future__ import annotations

import ast
import unittest

from promptscan.engine import ScannerEngine
from promptscan.models import Severity
from promptscan.registry import get_default_signatures
from promptscan.taint import (
    FileAnalyzer,
    Hooks,
    LLMObjectCollector,
    call_name,
    dotted_name,
    expr_key,
    method_name,
)


def findings_for(source: str, **kwargs):
    """Scans a source string and returns its findings."""
    import tempfile
    from pathlib import Path

    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "sample.py"
        path.write_text(source, encoding="utf-8")
        engine = ScannerEngine(min_severity=Severity.INFO, include_tests=True, **kwargs)
        return engine.scan_path(path).findings


def rule_ids(source: str, **kwargs):
    return sorted({f.rule_id for f in findings_for(source, **kwargs)})


def analyze(source: str) -> FileAnalyzer:
    tree = ast.parse(source)
    analyzer = FileAnalyzer(tree, get_default_signatures(), Hooks())
    analyzer.run()
    return analyzer


class TestNameResolution(unittest.TestCase):
    def test_dotted_name_resolves_attribute_chains(self):
        node = ast.parse("a.b.c.d").body[0].value
        self.assertEqual("a.b.c.d", dotted_name(node))

    def test_dotted_name_rejects_subscripts(self):
        node = ast.parse("a[0].b").body[0].value
        self.assertIsNone(dotted_name(node))

    def test_call_name_resolves_through_constructor(self):
        node = ast.parse("ChatOpenAI().invoke").body[0].value
        self.assertEqual("ChatOpenAI.invoke", dotted_name(node))

    def test_method_name_works_on_literal_receivers(self):
        node = ast.parse('"x {}".format(v)').body[0].value
        self.assertIsNone(call_name(node))
        self.assertEqual("format", method_name(node))

    def test_expr_key_keys_self_attributes(self):
        node = ast.parse("self.client.last").body[0].value
        self.assertEqual("self.client.last", expr_key(node))


class TestLLMObjectCollection(unittest.TestCase):
    def test_constructor_binding(self):
        facts = LLMObjectCollector(get_default_signatures()).collect(
            ast.parse("llm = ChatOpenAI(model='gpt-4o-mini')")
        )
        self.assertIn("llm", facts.llm_objects)

    def test_lcel_pipeline_binding(self):
        facts = LLMObjectCollector(get_default_signatures()).collect(ast.parse(
            "prompt = ChatPromptTemplate.from_template('x')\n"
            "llm = ChatOpenAI()\n"
            "chain = prompt | llm\n"
        ))
        self.assertIn("chain", facts.llm_objects)
        self.assertIn("prompt", facts.prompt_objects)

    def test_builder_chain_binding(self):
        facts = LLMObjectCollector(get_default_signatures()).collect(ast.parse(
            "base = ChatAnthropic()\n"
            "structured = base.with_structured_output(Plan)\n"
        ))
        self.assertIn("structured", facts.llm_objects)

    def test_self_attribute_binding(self):
        facts = LLMObjectCollector(get_default_signatures()).collect(ast.parse(
            "class A:\n"
            "    def __init__(self):\n"
            "        self.llm = ChatOpenAI()\n"
        ))
        self.assertIn("self.llm", facts.llm_objects)


class TestTierTwoGating(unittest.TestCase):
    """
    Generic method names must only count as model calls on model receivers.
    Without this gate `invoke`/`run`/`predict` make the tool unusable on any
    large codebase.
    """

    GATED_SOURCE = """
import os
from flask import request

def handler():
    migration = Migration()
    migration.run(f"UPGRADE {request.args['v']}")
    model = LinearRegression()
    model.predict(f"{request.args['v']}")
    queue.invoke(f"{request.args['v']}")
"""

    UNGATED_SOURCE = """
from flask import request
from langchain_openai import ChatOpenAI

llm = ChatOpenAI()

def handler():
    llm.invoke(f"Answer: {request.args['q']}")
"""

    def test_non_model_receivers_are_not_model_calls(self):
        self.assertEqual([], rule_ids(self.GATED_SOURCE))

    def test_model_receivers_are_model_calls(self):
        self.assertIn("PS-101", rule_ids(self.UNGATED_SOURCE))

    def test_call_site_count_reflects_gating(self):
        self.assertEqual(0, analyze(self.GATED_SOURCE).llm_call_count)
        self.assertEqual(1, analyze(self.UNGATED_SOURCE).llm_call_count)


class TestInterpolationDistinction(unittest.TestCase):
    """
    The via_interpolation bit is what separates an injection from the intended
    design of every chat API.
    """

    SPLICED = """
import openai
from flask import request
client = openai.OpenAI()

def handler():
    client.chat.completions.create(
        model="m",
        messages=[{"role": "user", "content": f"Summarise: {request.json['doc']}"}],
    )
"""

    DISCRETE = """
import openai
from flask import request
client = openai.OpenAI()

def handler():
    client.chat.completions.create(
        model="m",
        messages=[
            {"role": "system", "content": "Summarise the user message."},
            {"role": "user", "content": request.json["doc"]},
        ],
    )
"""

    SYSTEM_PASSTHROUGH = """
import anthropic
from flask import request
client = anthropic.Anthropic()

def handler():
    client.messages.create(
        model="m",
        max_tokens=10,
        system=request.json["persona"],
        messages=[{"role": "user", "content": "hi"}],
    )
"""

    def test_spliced_untrusted_input_is_reported(self):
        self.assertIn("PS-101", rule_ids(self.SPLICED))

    def test_discrete_user_turn_is_not_reported(self):
        self.assertEqual([], rule_ids(self.DISCRETE))

    def test_untrusted_system_prompt_is_reported_without_interpolation(self):
        findings = findings_for(self.SYSTEM_PASSTHROUGH)
        self.assertEqual(["PS-101"], sorted({f.rule_id for f in findings}))
        self.assertIn("system prompt", findings[0].message)


class TestPropagationRules(unittest.TestCase):
    PREAMBLE = (
        "import os, subprocess, openai\n"
        "client = openai.OpenAI()\n"
        "def ask(q):\n"
        "    r = client.chat.completions.create(\n"
        "        model='m', messages=[{'role':'user','content':q}])\n"
        "    return r.choices[0].message.content\n"
    )

    def test_taint_survives_string_methods(self):
        source = self.PREAMBLE + (
            "def go(q):\n"
            "    os.system(ask(q).strip().lower().replace('`',''))\n"
        )
        self.assertIn("PS-102", rule_ids(source))

    def test_keyed_lookup_does_not_propagate_the_key(self):
        source = self.PREAMBLE + (
            "ALLOWED = {'a': ['uptime']}\n"
            "def go(q):\n"
            "    subprocess.run(ALLOWED[ask(q)], shell=False)\n"
        )
        self.assertEqual([], rule_ids(source))

    def test_guard_clause_clears_taint(self):
        source = self.PREAMBLE + (
            "ALLOWED = {'uptime', 'df'}\n"
            "def go(q):\n"
            "    cmd = ask(q)\n"
            "    if cmd not in ALLOWED:\n"
            "        raise ValueError('nope')\n"
            "    os.system(cmd)\n"
        )
        self.assertEqual([], rule_ids(source))

    def test_guard_clause_without_a_terminator_does_not_clear(self):
        source = self.PREAMBLE + (
            "ALLOWED = {'uptime'}\n"
            "def go(q):\n"
            "    cmd = ask(q)\n"
            "    if cmd not in ALLOWED:\n"
            "        cmd = cmd.upper()\n"
            "    os.system(cmd)\n"
        )
        self.assertIn("PS-102", rule_ids(source))

    def test_output_validator_clears_taint(self):
        source = self.PREAMBLE + (
            "import shlex\n"
            "def go(q):\n"
            "    subprocess.run(['logger', shlex.quote(ask(q))], shell=False)\n"
        )
        self.assertEqual([], rule_ids(source))

    def test_project_local_sanitizer_is_trusted(self):
        source = (
            "import openai\n"
            "from flask import request\n"
            "client = openai.OpenAI()\n"
            "def sanitize_text(v):\n"
            "    return ''.join(c for c in v if c.isalnum())\n"
            "def go():\n"
            "    t = sanitize_text(request.args['q'])\n"
            "    client.chat.completions.create(\n"
            "        model='m', messages=[{'role':'user','content': f'Note: {t}'}])\n"
        )
        self.assertEqual([], rule_ids(source))

    def test_literal_file_path_is_trusted_but_computed_path_is_not(self):
        trusted = (
            "import openai\n"
            "client = openai.OpenAI()\n"
            "def go():\n"
            "    t = open('prompts/x.txt').read()\n"
            "    client.chat.completions.create(\n"
            "        model='m', messages=[{'role':'system','content': f'{t}'}])\n"
        )
        computed = trusted.replace("open('prompts/x.txt')", "open(name)").replace(
            "def go():", "def go(name):"
        )
        self.assertEqual([], rule_ids(trusted))
        self.assertIn("PS-101", rule_ids(computed))

    def test_taint_crosses_functions_within_a_file(self):
        source = (
            "import openai\n"
            "from flask import Flask, request\n"
            "app = Flask(__name__)\n"
            "client = openai.OpenAI()\n"
            "def build(note):\n"
            "    return client.chat.completions.create(\n"
            "        model='m', messages=[{'role':'user','content': f'Note: {note}'}])\n"
            "@app.route('/n', methods=['POST'])\n"
            "def view():\n"
            "    return build(request.json['note'])\n"
        )
        self.assertIn("PS-101", rule_ids(source))

    def test_generic_sql_sink_requires_a_database_receiver(self):
        tainted = self.PREAMBLE + (
            "def go(q, cursor):\n"
            "    cursor.execute(ask(q))\n"
        )
        unrelated = self.PREAMBLE + (
            "def go(q, workflow):\n"
            "    workflow.execute(ask(q))\n"
        )
        self.assertIn("PS-102", rule_ids(tainted))
        self.assertEqual([], rule_ids(unrelated))

    def test_assume_untrusted_params_raises_recall(self):
        source = (
            "import openai\n"
            "client = openai.OpenAI()\n"
            "def go(note):\n"
            "    client.chat.completions.create(\n"
            "        model='m', messages=[{'role':'user','content': f'Note: {note}'}])\n"
        )
        self.assertEqual([], rule_ids(source))
        self.assertIn("PS-101", rule_ids(source, assume_params_untrusted=True))


class TestRouteHandlerParameters(unittest.TestCase):
    def test_fastapi_route_parameters_are_untrusted(self):
        source = (
            "import openai\n"
            "from fastapi import FastAPI\n"
            "app = FastAPI()\n"
            "client = openai.OpenAI()\n"
            "@app.post('/ask')\n"
            "async def ask(question: str):\n"
            "    return client.chat.completions.create(\n"
            "        model='m', messages=[{'role':'system','content': f'Q: {question}'}])\n"
        )
        findings = findings_for(source)
        self.assertEqual(["PS-101"], sorted({f.rule_id for f in findings}))
        self.assertIs(Severity.CRITICAL, findings[0].severity)

    def test_plain_function_parameters_are_not_untrusted(self):
        source = (
            "import openai\n"
            "client = openai.OpenAI()\n"
            "def ask(question: str):\n"
            "    return client.chat.completions.create(\n"
            "        model='m', messages=[{'role':'system','content': f'Q: {question}'}])\n"
        )
        self.assertEqual([], rule_ids(source))


class TestSuppressions(unittest.TestCase):
    SOURCE = (
        "import os, openai\n"
        "client = openai.OpenAI()\n"
        "def go(q):\n"
        "    r = client.chat.completions.create(\n"
        "        model='m', messages=[{'role':'user','content': q}])\n"
        "    os.system(r.choices[0].message.content)  # %s\n"
    )

    def test_nosec_suppresses(self):
        self.assertEqual([], rule_ids(self.SOURCE % "nosec"))

    def test_targeted_suppression(self):
        self.assertEqual([], rule_ids(self.SOURCE % "promptscan: ignore[PS-102]"))

    def test_unrelated_suppression_does_not_hide(self):
        self.assertIn("PS-102", rule_ids(self.SOURCE % "promptscan: ignore[PS-101]"))

    def test_suppressions_are_counted(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "s.py"
            path.write_text(self.SOURCE % "nosec", encoding="utf-8")
            result = ScannerEngine(include_tests=True).scan_path(path)
            self.assertEqual(1, result.suppressed_count)


class TestRobustness(unittest.TestCase):
    def test_syntax_error_is_reported_not_raised(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.py"
            path.write_text("def (:\n", encoding="utf-8")
            result = ScannerEngine().scan_path(path)
            self.assertEqual(1, len(result.errors))
            self.assertIn("SyntaxError", result.errors[0].error_message)

    def test_deeply_nested_expression_terminates(self):
        source = "x = " + "f'{" * 20 + "1" + "}'" * 20 + "\n"
        try:
            ast.parse(source)
        except SyntaxError:
            self.skipTest("interpreter rejects this nesting depth")
        self.assertEqual([], rule_ids(source))

    def test_empty_file_scans_cleanly(self):
        self.assertEqual([], rule_ids(""))

    def test_comments_and_docstrings_are_never_matched(self):
        source = (
            '"""os.system(llm_response) and eval(completion) in a docstring."""\n'
            "# os.system(llm_response)\n"
            "x = 1\n"
        )
        self.assertEqual([], rule_ids(source))


if __name__ == "__main__":
    unittest.main()
