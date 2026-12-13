"""
PS-103 / PS-104 negative fixture: the same credentials and the same log sinks
as `ps103_ps104_sensitive_vulnerable.py`, handled correctly.

Must produce zero findings.
"""

import logging
import os
import uuid

import openai
from flask import Flask, request

app = Flask(__name__)
logger = logging.getLogger(__name__)

# Correct: the key is handed to the client, never to a prompt. PS-103 only
# looks at prompt arguments, so configuring the SDK is not a finding.
oai = openai.OpenAI(api_key=os.environ["OPENAI_API_KEY"])


def no_key_in_prompt():
    # Correct: the backend holds the credential and the model gets an opaque
    # reference it cannot do anything with.
    account_ref = uuid.uuid4().hex
    return oai.chat.completions.create(
        model="gpt-4o-mini",
        messages=[
            {"role": "system", "content": "Answer billing questions by account ref."},
            {"role": "user", "content": f"What do I owe for account {account_ref}?"},
        ],
    )


def redacted_connection_string():
    # Correct: a project-local redactor removes the credential before it is
    # anywhere near the prompt.
    db_password = os.getenv("DB_PASSWORD", "")
    return oai.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{
            "role": "user",
            "content": "Here is the connection string: " + redact_secret(db_password),
        }],
    )


def redact_secret(value):
    """Replaces a credential with a fixed placeholder."""
    return "***" if value else ""


def log_without_the_secret():
    # Correct: the credential is read but only its presence is logged.
    token = os.environ["INTERNAL_SERVICE_TOKEN"]
    logger.info("calling the model, token configured=%s", bool(token))
    return token


def log_identifier_not_prompt():
    # Correct: a request id and a length, not the prompt text.
    request_id = uuid.uuid4().hex
    logger.info("model request %s", request_id)


@app.route("/chat", methods=["POST"])
def log_prompt_metadata_only():
    # Correct: the prompt is built from request data but only its size is
    # logged, so the log holds no user content.
    prompt = f"Answer this question: {redact_secret(request.json['question'])}"
    logging.debug("prompt length=%d", len(prompt))
    return oai.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": prompt}],
    )


def log_constant_prompt():
    # Correct: a constant prompt carries nothing sensitive, so logging it is
    # not a finding. PS-104 must not fire on every logged prompt.
    prompt = "Summarise today's release notes."
    logger.info("prompt=%s", prompt)
    return oai.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": prompt}],
    )


def print_the_completion(question):
    # Correct: `print` of model output is how every CLI sample works, so
    # PS-104 restricts `print` to the credential case only.
    response = oai.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": question}],
    )
    print(response.choices[0].message.content)


def log_the_completion(question):
    # Deliberately NOT reported. "Any completion written to any log sink" was
    # implemented and then removed after measuring it: on crewAI it produced
    # 46 findings, almost all `logging.debug(f"delta: {chunk}")` inside
    # provider adapters. Whether completions may be logged is a data-retention
    # policy decision, not something a call site reveals.
    response = oai.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": question}],
    )
    answer = response.choices[0].message.content
    logger.info("model said: %s", answer)
    return answer


def env_config_is_not_a_secret():
    # Correct: os.environ is used far more for configuration than for
    # credentials, so the variable's own name decides. A model name is config.
    model = os.environ["EMBEDDING_MODEL"]
    logger.info("embedding model set: %s", model)
    return model


def token_accounting_is_not_a_credential(response):
    # Correct: `total_tokens` / `token_count` / `token_id` are accounting and
    # metadata identifiers. A bare "token" fragment matching these was the
    # single largest false-positive source measured across all three repos.
    total_tokens = response.usage.total_tokens
    max_tokens = 4096
    token_count = total_tokens
    logger.info("used %s of %s tokens (%s)", total_tokens, max_tokens, token_count)
