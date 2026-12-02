"""Analyzer registry."""
from __future__ import annotations

from app.analyzers.bandit_runner import BanditAnalyzer
from app.analyzers.base import Analyzer
from app.analyzers.dependency_scan import DependencyAnalyzer
from app.analyzers.secrets_detector import SecretsAnalyzer
from app.analyzers.semgrep_runner import SemgrepAnalyzer


def default_analyzers() -> list[Analyzer]:
    return [BanditAnalyzer(), SemgrepAnalyzer(), SecretsAnalyzer(), DependencyAnalyzer()]
