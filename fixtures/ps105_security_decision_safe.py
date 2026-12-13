"""
PS-105 negative fixture: branches involving model output that are *not*
security decisions on free text.

Must produce zero findings. The exclusions here are what keep PS-105 from
flagging every `if` that mentions a model response.
"""

import json

import openai
from pydantic import BaseModel

oai = openai.OpenAI()

ALLOWED_ROLES = {"viewer", "editor"}


class Verdict(BaseModel):
    allowed: bool
    reason: str


def _judge(question):
    response = oai.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": question}],
    )
    return response.choices[0].message.content


def error_handling_is_not_a_decision(user_request):
    # Excluded: bare truthiness and None checks are error handling, not
    # control decisions. Flagging these would fire on essentially every
    # model call in existence.
    verdict = _judge(user_request)
    if verdict is None:
        return deny()
    if not verdict:
        return deny()
    if verdict:
        return {"text": verdict}
    return deny()


def structured_output_decision(user_request):
    # Correct: the response is parsed and validated into a schema, and the
    # boolean field is what the branch reads.
    payload = Verdict.model_validate_json(_judge(user_request))
    if payload.allowed:
        return {"role": "editor"}
    return deny()


def parsed_json_decision(user_request):
    # Correct: structural parse first, then a typed field.
    parsed = json.loads(_judge(user_request))
    if parsed["allowed"] is True:
        return {"role": "editor"}
    return deny()


def allowlist_then_branch(user_request):
    # Correct: constrained to an allowlist before any decision is taken.
    requested = _judge(user_request)
    if requested not in ALLOWED_ROLES:
        raise PermissionError("role not permitted")
    if requested == "editor":
        return {"role": "editor"}
    return {"role": "viewer"}


def authorization_enforced_in_code(user_request, session):
    # Correct: the model is only a hint; the real check is against our data.
    hint = _judge(user_request)
    if session["role"] == "admin":
        return {"role": "admin", "hint": hint}
    return deny()


def long_content_comparison(user_request):
    # Excluded: comparing against a long literal is content handling, not a
    # verdict, so the rule's length gate keeps it quiet.
    answer = _judge(user_request)
    if answer == "The quarterly report has already been filed with the registrar.":
        return {"cached": True}
    return {"cached": False}


def deny():
    return {"role": "none"}
