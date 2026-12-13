"""
PS-101 positive fixture: untrusted input spliced into prompts.

Every model call below must produce at least one PS-101 finding. The safe
counterpart `ps101_untrusted_prompt_safe.py` keeps the same call sites and the
same providers, and must produce none.
"""

import sys

import anthropic
import litellm
import openai
import requests
from flask import Flask, request
from langchain_core.prompts import ChatPromptTemplate
from langchain_openai import ChatOpenAI

app = Flask(__name__)
oai = openai.OpenAI()
claude = anthropic.Anthropic()


@app.route("/summarise", methods=["POST"])
def summarise():
    # f-string splice of Flask request data into the user prompt.
    document = request.json["document"]
    return oai.chat.completions.create(
        model="gpt-4o-mini",
        messages=[
            {"role": "system", "content": "You summarise documents."},
            {"role": "user", "content": f"Summarise this document: {document}"},
        ],
    )


@app.route("/persona", methods=["POST"])
def persona():
    # Untrusted data concatenated into the *system* prompt.
    style = request.form["style"]
    return claude.messages.create(
        model="claude-sonnet-4-5",
        max_tokens=512,
        system="You are a helpful assistant. Answer in this style: " + style,
        messages=[{"role": "user", "content": "Hello"}],
    )


@app.route("/translate")
def translate():
    # %-formatting into an Anthropic user message.
    phrase = request.args.get("phrase", "")
    return claude.messages.create(
        model="claude-sonnet-4-5",
        max_tokens=256,
        messages=[{"role": "user", "content": "Translate to French: %s" % phrase}],
    )


def classify_from_cli():
    # argv -> .format() -> litellm prompt.
    topic = sys.argv[1]
    return litellm.completion(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": "Classify the topic {}".format(topic)}],
    )


def review_from_stdin():
    # input() -> f-string -> LangChain chain invocation.
    answer = input("Paste the code to review: ")
    llm = ChatOpenAI(model="gpt-4o-mini")
    prompt = ChatPromptTemplate.from_template(f"Review this code:\n{answer}")
    chain = prompt | llm
    return chain.invoke({})


def summarise_remote_page(url):
    # Indirect injection: a fetched page body spliced into the prompt.
    body = requests.get(url).text
    client = openai.OpenAI()
    return client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": f"Summarise this page:\n{body}"}],
    )


def triage_support_rows(cursor):
    # Indirect injection: database rows spliced into the prompt.
    cursor.execute("SELECT body FROM tickets WHERE triaged = 0")
    rows = cursor.fetchall()
    joined = "\n".join(str(row) for row in rows)
    return oai.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": f"Triage these tickets:\n{joined}"}],
    )


def summarise_uploaded_file(path):
    # File contents spliced into the prompt.
    with open(path) as handle:
        contents = handle.read()
    return oai.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": "Summarise:\n" + contents}],
    )


def helper_builds_prompt(user_note):
    # Same-file cross-function propagation: the caller passes tainted data in.
    return oai.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": f"Rewrite this note: {user_note}"}],
    )


@app.route("/note", methods=["POST"])
def note():
    return helper_builds_prompt(request.json["note"])


@app.route("/retrieve", methods=["POST"])
def retrieve_and_answer():
    # Retriever hits are third-party text: indirect prompt injection (LLM08).
    question = request.json["question"]
    docs = app.config["retriever"].get_relevant_documents(question)
    context = "\n\n".join(str(doc) for doc in docs)
    return oai.chat.completions.create(
        model="gpt-4o-mini",
        messages=[
            {"role": "system", "content": "Answer only from the context."},
            {"role": "user", "content": f"Context:\n{context}\n\nQ: {question}"},
        ],
    )
