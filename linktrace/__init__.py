"""linkTrace says whether a link looks like a scam, and why."""

from linktrace.engine import CLEAR, SCAM, SUSPICIOUS, Engine, Reason, Result
from linktrace.links import BadLink
from linktrace.phishtank import FeedProblem, update
from linktrace.store import Store

__version__ = "0.1.0"
__all__ = ["CLEAR", "SCAM", "SUSPICIOUS", "BadLink", "Engine", "FeedProblem", "Reason", "Result", "Store", "update"]
