"""
PS-107 positive fixture: agents granted arbitrary code or shell execution, or
with a framework safety guard disabled.
"""

from langchain.agents import AgentExecutor, initialize_agent
from langchain_community.agent_toolkits import SQLDatabaseToolkit
from langchain_community.tools import ShellTool
from langchain_experimental.tools import PythonAstREPLTool, PythonREPLTool
from langchain_openai import ChatOpenAI

llm = ChatOpenAI(model="gpt-4o-mini")


def agent_with_shell():
    # Any text the agent reads becomes a shell command it can run.
    tools = [ShellTool()]
    return initialize_agent(tools, llm, agent="zero-shot-react-description")


def agent_with_python_repl():
    tools = [PythonREPLTool()]
    return initialize_agent(tools, llm, agent="zero-shot-react-description")


def agent_with_python_ast_repl(dataframe):
    return PythonAstREPLTool(locals={"df": dataframe})


def chain_with_dangerous_requests_enabled(toolkit):
    # The framework's own guard is explicitly switched off.
    return AgentExecutor.from_agent_and_tools(
        agent=llm,
        tools=toolkit.get_tools(),
        allow_dangerous_requests=True,
    )


def sql_agent_with_dangerous_code(db):
    toolkit = SQLDatabaseToolkit(db=db, llm=llm)
    return initialize_agent(
        toolkit.get_tools(),
        llm,
        allow_dangerous_code=True,
    )
