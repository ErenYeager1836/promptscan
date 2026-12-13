"""
PS-105 positive fixture: security decisions taken on unvalidated model output.

Each function must produce a PS-105 finding. The rule is reported at MEDIUM
severity and LOW confidence because static analysis cannot tell an
authorization gate from a benign branch.
"""

import openai

oai = openai.OpenAI()


def _judge(question):
    response = oai.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": question}],
    )
    return response.choices[0].message.content


def substring_verdict(user_request):
    # `if "yes" in verdict` gating a privileged action.
    verdict = _judge(f"Is this request allowed? {user_request}")
    if "yes" in verdict:
        return grant_admin()
    return deny()


def equality_verdict(user_request):
    # Exact-match verdict.
    verdict = _judge(f"Reply ALLOW or DENY for: {user_request}")
    if verdict == "ALLOW":
        return grant_admin()
    return deny()


def normalised_verdict(user_request):
    # Normalising string methods must not hide the flow.
    verdict = _judge(f"Safe? {user_request}")
    if verdict.strip().lower() == "safe":
        return grant_admin()
    return deny()


def startswith_verdict(user_request):
    # `.startswith()` predicate on model output.
    verdict = _judge(f"Classify: {user_request}")
    if verdict.startswith("OK"):
        return grant_admin()
    return deny()


def membership_in_literal_set(user_request):
    # `verdict in {"yes", "y"}` is the same decision shape.
    verdict = _judge(f"Approve? {user_request}")
    if verdict in {"yes", "y", "true"}:
        return grant_admin()
    return deny()


def while_on_verdict(user_request):
    # `while` tests count too.
    verdict = _judge(user_request)
    while verdict != "done":
        verdict = _judge(user_request)
    return verdict


def assert_on_verdict(user_request):
    # `assert` is a control decision when assertions are enabled.
    verdict = _judge(user_request)
    assert verdict == "approved"
    return grant_admin()


def boolop_verdict(user_request, is_internal):
    # The model verdict inside a boolean expression still drives the branch.
    verdict = _judge(user_request)
    if is_internal and "approve" in verdict:
        return grant_admin()
    return deny()


def grant_admin():
    return {"role": "admin"}


def deny():
    return {"role": "none"}
