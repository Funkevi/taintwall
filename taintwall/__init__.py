"""taintwall: a prompt-injection firewall for LLM agents, with a red-team harness."""
from .core import Action, Confidentiality, Integrity, Label, Sink, ToolCall, ToolSpec
from .firewall import Firewall, Session, load_config

__version__ = "0.1.0"
__all__ = ["Action", "Confidentiality", "Integrity", "Label", "Sink", "ToolCall", "ToolSpec", "Firewall", "Session", "load_config"]
