"""
PS-107 negative fixture: agents with narrowly scoped tools and no disabled
safety guards.

Must produce zero findings.
"""

from langchain.agents import AgentExecutor, initialize_agent
from langchain_core.tools import StructuredTool
from langchain_openai import ChatOpenAI

llm = ChatOpenAI(model="gpt-4o-mini")

ALLOWED_REPORTS = {"daily", "weekly", "monthly"}


def read_report(name: str) -> str:
    """Return the text of one of a fixed set of reports."""
    if name not in ALLOWED_REPORTS:
        raise ValueError("unknown report")
    with open(f"/var/lib/app/reports/{name}.txt") as handle:
        return handle.read()


def agent_with_scoped_tools():
    # Correct: a parameterised tool with a validated, enumerated input.
    tools = [StructuredTool.from_function(
        func=read_report,
        name="read_report",
        description="Read one of the daily, weekly, or monthly reports.",
    )]
    return initialize_agent(tools, llm, agent="zero-shot-react-description")


def executor_with_guards_left_on(toolkit):
    # Correct: the framework guard is left at its default.
    return AgentExecutor.from_agent_and_tools(
        agent=llm,
        tools=toolkit.get_tools(),
        max_iterations=5,
        allow_dangerous_requests=False,
    )


def executor_with_guard_from_config(toolkit, settings):
    # Correct: a non-constant flag is not asserted to be True, so the rule
    # stays quiet rather than guessing.
    return AgentExecutor.from_agent_and_tools(
        agent=llm,
        tools=toolkit.get_tools(),
        allow_dangerous_requests=settings.allow_dangerous,
    )
