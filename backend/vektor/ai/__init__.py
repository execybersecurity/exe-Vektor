"""AI layer: triage classifier, attack-chain correlation, forecast, RAG narrator."""

from vektor.ai.correlation import correlate_chains
from vektor.ai.forecast import AttackForecaster
from vektor.ai.narrator import ReportNarrator
from vektor.ai.triage import TriageEngine

__all__ = ["correlate_chains", "AttackForecaster", "ReportNarrator", "TriageEngine"]
