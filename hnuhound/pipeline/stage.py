"""Composable PipelineStage protocol and PipelineRunner with ablation & profiling."""

from __future__ import annotations

from typing import Any, Callable, Protocol, runtime_checkable

from .context import PipelineContext


@runtime_checkable
class PipelineStage(Protocol):
    """Single modular stage in the Hnuhound v3 analysis pipeline."""

    name: str
    description: str

    def run(self, ctx: PipelineContext) -> None:
        ...


class FunctionStage:
    """Adapter turning a plain ``(ctx: PipelineContext) -> None`` function into a PipelineStage."""

    def __init__(self, name: str, fn: Callable[[PipelineContext], None], description: str = "") -> None:
        self.name = name
        self.description = description
        self._fn = fn

    def run(self, ctx: PipelineContext) -> None:
        self._fn(ctx)


class PipelineRunner:
    """Executes an ordered sequence of PipelineStages with timing and stage-level ablation."""

    def __init__(self, stages: list[PipelineStage] | None = None) -> None:
        self._stages: list[PipelineStage] = list(stages or [])

    @property
    def stages(self) -> list[PipelineStage]:
        return list(self._stages)

    def add_stage(self, stage: PipelineStage) -> "PipelineRunner":
        self._stages.append(stage)
        return self

    def insert_before(self, target_name: str, stage: PipelineStage) -> "PipelineRunner":
        for idx, st in enumerate(self._stages):
            if st.name == target_name:
                self._stages.insert(idx, stage)
                return self
        self._stages.append(stage)
        return self

    def insert_after(self, target_name: str, stage: PipelineStage) -> "PipelineRunner":
        for idx, st in enumerate(self._stages):
            if st.name == target_name:
                self._stages.insert(idx + 1, stage)
                return self
        self._stages.append(stage)
        return self

    def stage_names(self) -> list[str]:
        return [s.name for s in self._stages]

    def describe(self) -> list[dict[str, str]]:
        return [{"name": s.name, "description": getattr(s, "description", "")} for s in self._stages]

    def execute(self, ctx: PipelineContext) -> PipelineContext:
        disabled = ctx.config.disabled_stages or frozenset()
        for stage in self._stages:
            if stage.name in disabled:
                ctx.stage_status[stage.name] = "disabled"
                continue
            ctx.profiler.start(stage.name)
            try:
                stage.run(ctx)
                ctx.stage_status[stage.name] = "executed"
            finally:
                ctx.profiler.stop(stage.name)
        return ctx
