from __future__ import annotations

from collections.abc import Callable
from typing import Any

from pydantic_ai.messages import (
    ModelMessage,
    ModelRequest,
    ModelResponse,
    TextPart,
    ToolCallPart,
    ToolReturnPart,
)
from pydantic_ai.models.function import AgentInfo, FunctionModel
from pydantic_ai.usage import RequestUsage

ScriptedTurnFn = Callable[[list[ModelMessage], AgentInfo], ModelResponse]


def build_fake_llm_model(
    turn_fn: ScriptedTurnFn,
    *,
    model_name: str = "fake-deterministic-ci",
) -> FunctionModel:
    """Wrap a deterministic Python scripted callback in Pydantic AI FunctionModel."""
    return FunctionModel(turn_fn, model_name=model_name)


def count_model_turns(messages: list[ModelMessage]) -> int:
    """Count completed ModelResponse turns in Pydantic AI message history."""
    return sum(1 for m in messages if isinstance(m, ModelResponse))


def extract_tool_returns(messages: list[ModelMessage]) -> list[ToolReturnPart]:
    """Extract chronological tool return parts visible to the model in history."""
    returns: list[ToolReturnPart] = []
    for msg in messages:
        if isinstance(msg, ModelRequest):
            for part in msg.parts:
                if isinstance(part, ToolReturnPart):
                    returns.append(part)
    return returns


def make_tool_call_response(
    calls: list[tuple[str, dict[str, Any], str]],
    *,
    input_tokens: int = 120,
    output_tokens: int = 40,
) -> ModelResponse:
    """Construct a ModelResponse issuing one or more typed tool calls with synthetic usage."""
    parts = [ToolCallPart(tool_name=name, args=args, tool_call_id=cid) for name, args, cid in calls]
    return ModelResponse(
        parts=parts,
        usage=RequestUsage(input_tokens=input_tokens, output_tokens=output_tokens),
    )


def make_final_text_response(
    text: str,
    *,
    input_tokens: int = 90,
    output_tokens: int = 35,
) -> ModelResponse:
    """Construct a ModelResponse ending the Pydantic AI run cleanly."""
    return ModelResponse(
        parts=[TextPart(content=text)],
        usage=RequestUsage(input_tokens=input_tokens, output_tokens=output_tokens),
    )
