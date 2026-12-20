from typing import Protocol

from whyfail.core.context import DiagnosticContext
from whyfail.core.models import CheckResult


class Check(Protocol):
    def __call__(self, ctx: DiagnosticContext) -> list[CheckResult]: ...
