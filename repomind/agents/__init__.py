"""Specialised audit agents. Each owns one rubric category."""

from .architecture import ArchitectureAgent
from .backend import BackendAgent
from .base import Agent, AuditContext
from .code_quality import CodeQualityAgent
from .database import DatabaseAgent
from .devops import DevOpsAgent
from .documentation import DocumentationAgent
from .genai import GenAIAgent
from .git_practices import GitAgent
from .innovation import InnovationAgent
from .performance import PerformanceAgent
from .security import SecurityAgent
from .testing import TestingAgent

ALL_AGENTS: list[type[Agent]] = [
    CodeQualityAgent, ArchitectureAgent, BackendAgent, GenAIAgent, PerformanceAgent, SecurityAgent,
    TestingAgent, DatabaseAgent, DevOpsAgent, GitAgent, DocumentationAgent, InnovationAgent,
]

__all__ = ["ALL_AGENTS", "Agent", "AuditContext"]
