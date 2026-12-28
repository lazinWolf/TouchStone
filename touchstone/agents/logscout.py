"""LogScout agent: finds checkout timeout errors and when they began."""

from __future__ import annotations

import json
from typing import Any

from touchstone.agents import llm


class LogScoutAgent:
    agent_id = "LogScout"

    def analyze_logs(
        self,
        logs: list[dict[str, Any]],
        *,
        use_llm: bool = False,
        allow_fallback: bool = True,
    ) -> dict[str, Any]:
        """Return cited timeout line IDs, first timeout timestamp, and summary."""
        llm_error: str | None = None
        if use_llm and llm.llm_available():
            sys_prompt = (
                "You are LogScout. Inspect checkout service logs and identify ONLY true "
                "checkout TIMEOUT 504 error lines (ignore INFO and unrelated WARN/ERROR noise). "
                "Include every timeout line ID, starting with the very first one, and report its timestamp as fault_start. "
                "Respond ONLY with JSON: "
                '{"cited_line_ids": ["L..."], "fault_start": "HH:MM:SS", "summary": "..."}'
            )
            user_prompt = json.dumps(logs[:120], indent=0)
            result, llm_error = llm.call_llm_json_with_meta(sys_prompt, user_prompt)
            if (
                result
                and isinstance(result.get("cited_line_ids"), list)
                and result.get("cited_line_ids")
            ):
                cited_ids = [str(x) for x in result["cited_line_ids"]]
                id_set = set(cited_ids)
                evidence_lines = [line for line in logs if line["line_id"] in id_set][:10]
                return {
                    "cited_line_ids": cited_ids,
                    "fault_start": result.get("fault_start"),
                    "summary": str(result.get("summary", "LLM log triage")),
                    "engine": llm.llm_provider_name(),
                    "evidence_lines": evidence_lines,
                }
            if llm_error is None:
                llm_error = f"unexpected LLM LogScout schema: {result!r}"
            if not allow_fallback:
                return {
                    "cited_line_ids": [],
                    "fault_start": None,
                    "summary": llm_error,
                    "engine": llm.llm_provider_name(),
                    "evidence_lines": [],
                    "llm_error": llm_error,
                }

        # Rule-based fallback
        timeout_lines = [
            line
            for line in logs
            if line.get("service") == "checkout-api" and "TIMEOUT 504" in line.get("message", "")
        ]
        cited_ids = [line["line_id"] for line in timeout_lines]
        fault_start = timeout_lines[0]["timestamp"] if timeout_lines else None
        summary = (
            f"Found {len(timeout_lines)} checkout TIMEOUT 504 lines starting at {fault_start} "
            f"(first line {cited_ids[0]})"
            if timeout_lines
            else "No checkout timeout errors found"
        )
        out: dict[str, Any] = {
            "cited_line_ids": cited_ids,
            "fault_start": fault_start,
            "summary": summary,
            "engine": "rule-based",
            "evidence_lines": timeout_lines[:8],
        }
        if llm_error:
            out["llm_error"] = llm_error
        return out
