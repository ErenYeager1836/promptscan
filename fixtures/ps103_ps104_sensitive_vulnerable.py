"""
PS-103 / PS-104 positive fixture: credentials in prompts, and prompts or
completions written to logs.
"""

import logging
import os

import openai
from flask import Flask, request

app = Flask(__name__)
oai = openai.OpenAI()
logger = logging.getLogger(__name__)

HARDCODED_API_KEY = "sk-proj-not-a-real-key-000000000000000000000000"


def key_in_system_prompt():
    # PS-103: an environment secret interpolated into the system prompt.
    internal_token = os.environ["INTERNAL_SERVICE_TOKEN"]
    return oai.chat.completions.create(
        model="gpt-4o-mini",
        messages=[
            {
                "role": "system",
                "content": f"Call the billing API with token {internal_token}.",
            },
            {"role": "user", "content": "What do I owe?"},
        ],
    )


def key_in_user_prompt():
    # PS-103: os.getenv secret in a user-role prompt.
    db_password = os.getenv("DB_PASSWORD", "")
    return oai.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{
            "role": "user",
            "content": "Here is the connection string: postgres://app:" + db_password,
        }],
    )


def hardcoded_key_in_prompt():
    # PS-103: a credential-shaped module constant in the prompt.
    return oai.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": f"Use key {HARDCODED_API_KEY}"}],
    )


def credential_parameter_in_prompt(user_api_key):
    # PS-103: a credential-shaped parameter in the prompt.
    return oai.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": f"Validate this key: {user_api_key}"}],
    )


def log_the_secret():
    # PS-104: a credential written to a log sink.
    token = os.environ["INTERNAL_SERVICE_TOKEN"]
    logger.info("calling the model with token %s", token)
    return token


def print_the_secret():
    # PS-104: `print` only reports the credential case, which this is.
    print(os.environ["OPENAI_API_KEY"])


@app.route("/chat", methods=["POST"])
def log_the_prompt():
    # PS-104: a prompt variable carrying request data is logged.
    prompt = f"Answer this question: {request.json['question']}"
    logging.debug("prompt=%s", prompt)
    return oai.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": prompt}],
    )


def log_the_completion(question):
    # PS-104: the completion itself is logged (LOW; completions echo context).
    response = oai.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": question}],
    )
    answer = response.choices[0].message.content
    logger.info("model said: %s", answer)
    return answer
