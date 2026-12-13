"""
PS-102 positive fixture: model output reaching dangerous sinks.

Each function must produce at least one PS-102 finding. This is the detector
that turns prompt injection into RCE, SQLi, path traversal, SSRF, or XSS.
"""

import os
import pickle
import subprocess
from pathlib import Path

import anthropic
import openai
import requests
from flask import Markup, render_template_string
from langchain_openai import ChatOpenAI

oai = openai.OpenAI()
claude = anthropic.Anthropic()


def _ask(question):
    response = oai.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": question}],
    )
    return response.choices[0].message.content


def eval_model_expression(question):
    # CRITICAL: model output evaluated as Python.
    expression = _ask(question)
    return eval(expression)


def exec_model_script(question):
    # CRITICAL: model output executed as Python.
    exec(_ask(question))


def unpickle_model_blob(question):
    # CRITICAL: model output deserialized with pickle.
    return pickle.loads(_ask(question).encode())


def shell_model_command(question):
    # CRITICAL: model output run through a shell.
    command = _ask(question)
    subprocess.run(command, shell=True, check=False)


def os_system_model_command(question):
    # CRITICAL: os.system has no non-shell mode at all.
    os.system(_ask(question))


def argv_model_command(question):
    # HIGH: model output as argv[0] chooses the program to execute.
    binary = _ask(question)
    subprocess.check_output([binary, "--version"])


def sql_from_model(cursor, question):
    # HIGH: model-authored SQL executed directly.
    statement = _ask(question)
    cursor.execute(statement)


def open_model_path(question):
    # HIGH: model output as a filesystem path.
    target = _ask(question)
    with open(target) as handle:
        return handle.read()


def delete_model_path(question):
    # HIGH: model output chooses what to delete.
    os.remove(_ask(question))


def pathlib_model_path(question):
    # MEDIUM: model output as a Path.
    return Path(_ask(question)).exists()


def fetch_model_url(question):
    # HIGH: model output as an outbound request target (SSRF).
    url = _ask(question)
    return requests.get(url, timeout=10).text


def render_model_html(question):
    # HIGH: model output rendered as a server-side template.
    return render_template_string(_ask(question))


def mark_model_safe(question):
    # HIGH: model output marked as trusted HTML.
    return Markup(_ask(question))


def anthropic_output_to_shell(task):
    # Provider coverage: Anthropic response shape into a shell.
    message = claude.messages.create(
        model="claude-sonnet-4-5",
        max_tokens=512,
        messages=[{"role": "user", "content": task}],
    )
    plan = message.content[0].text
    os.system(plan)


def langchain_output_to_eval(task):
    # Provider coverage: a LangChain chain result into eval.
    llm = ChatOpenAI(model="gpt-4o-mini")
    answer = llm.invoke(task)
    return eval(answer.content)


def output_through_string_methods(question):
    # Taint must survive normalising string methods and slicing.
    raw = _ask(question)
    cleaned_up = raw.strip().lower().replace("`", "")
    os.system(cleaned_up)


def output_through_loop(questions):
    # Taint must survive a loop body.
    for question in questions:
        command = _ask(question)
        subprocess.run(command, shell=True, check=False)


def output_through_branch(question, flag):
    # May-analysis: tainted on one branch only is still a finding.
    if flag:
        payload = _ask(question)
    else:
        payload = "echo safe"
    os.system(payload)


def output_via_self_attribute(question):
    agent = Agent()
    agent.remember(question)
    agent.act()


class Agent:
    def __init__(self):
        self.client = openai.OpenAI()
        self.last_plan = ""

    def remember(self, question):
        # `self.x` assignment must carry taint across methods of the file.
        reply = self.client.chat.completions.create(
            model="gpt-4o-mini",
            messages=[{"role": "user", "content": question}],
        )
        self.last_plan = reply.choices[0].message.content

    def act(self):
        os.system(self.last_plan)
