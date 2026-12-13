"""
promptscan: static analysis for LLM-integrated application code.

Parses Python source into an AST and performs intraprocedural taint analysis
to find security defects in how an application wires a language model up:
untrusted input spliced into prompts, model output reaching code/command/SQL/
path/URL/HTML sinks, credentials in prompts, and security decisions taken on
unvalidated model output.

Zero runtime dependencies - standard library only.
"""

__version__ = "0.1.0"
__author__ = "Nithishvelan M (ErenYeager1836)"

__all__ = ["__version__", "__author__"]
