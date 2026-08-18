"""
reasoning/nce.py

Narrative Counterfactual Engine (NCE).
Generates plausible attack-progression hypotheses grounded in MITRE ATT&CK.

Design decisions:
- Builds a system prompt instructing the LLM to return a raw JSON list of hypotheses.
- Formats only key reasoning-related fields of the EIO instead of dumping the raw JSON.
- Cleans and parses the LLM output, validating it against pydantic models.
- If the LLM call fails or times out, seamlessly falls back to a deterministic,
  rule-based generator using existing risk indicators, marking each with fallback_used=True.
"""

from __future__ import annotations

import json
import time
import traceback

from reasoning.llm_client import send_chat_completion
from reasoning.schema import AttackHypothesis


def serialize_eio_for_llm(eio: dict) -> str:
    """Extracts and formats key reasoning fields from an EIO to keep prompt token-efficient."""
    actor = eio.get("actor", {})
    src = eio.get("source_entity", {})
    tgt = eio.get("target_entity", {})
    stats = eio.get("event_statistics", {})
    risk = eio.get("risk_indicators", {})
    ctx = eio.get("context", {})

    parts = [
        f"Incident ID: {eio.get('incident_id')}",
        f"Actor: ID={actor.get('id')}, Type={actor.get('type')}, Privilege Tier={actor.get('privilege_tier')}, Auth Strength={actor.get('auth_strength')}",
        f"Source Asset: Host/IP={src.get('host_or_ip')}, Asset Type={src.get('asset_type')}, Criticality={src.get('criticality')}, Zone={src.get('network_zone')}",
        f"Target Asset: Host/IP={tgt.get('host_or_ip')}, Asset Type={tgt.get('asset_type')}, Criticality={tgt.get('criticality')}, Zone={tgt.get('network_zone')}, Protocol={tgt.get('protocol')}",
        f"Event Statistics: Failed Attempts={stats.get('failed_attempts')}, Successful Attempts={stats.get('successful_attempts')}, Total={stats.get('total_raw_events_clustered')}",
        f"Risk Indicators: Cross-Tier={risk.get('cross_tier_access')}, Rare Event={risk.get('rare_event_for_actor')}, Brute-Force={risk.get('brute_force_pattern')}, Flag Confidence={risk.get('confidence_of_flags')}",
        f"Deviation Flags: {', '.join(ctx.get('deviation_flags', []))}",
        f"Attack Technique Hint: {ctx.get('attack_technique_hint') or 'None'}"
    ]
    return "\n".join(parts)


def clean_json_text(text: str) -> str:
    """Removes potential markdown code fences from the LLM's JSON response."""
    text = text.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()
    return text


def generate_fallback_hypotheses(eio: dict) -> list[AttackHypothesis]:
    """Generates a deterministic, rule-based hypothesis set if the LLM is offline or fails."""
    hypotheses = []
    actor = eio.get("actor", {})
    src = eio.get("source_entity", {})
    tgt = eio.get("target_entity", {})
    risk = eio.get("risk_indicators", {})
    ctx = eio.get("context", {})

    # H1: Brute force threat
    if risk.get("brute_force_pattern") or ctx.get("attack_technique_hint") == "T1110":
        hypotheses.append(
            AttackHypothesis(
                id=f"H{len(hypotheses) + 1}",
                description=f"Credential misuse via brute-force attack from {src.get('host_or_ip')} to {tgt.get('host_or_ip')}",
                mitre_techniques=["T1110"],
                confidence=0.75,
                evidence="Multiple authentication failures followed by a success within the observation window.",
                fallback_used=True
            )
        )

    # H2: Lateral movement threat
    if risk.get("cross_tier_access"):
        hypotheses.append(
            AttackHypothesis(
                id=f"H{len(hypotheses) + 1}",
                description=f"Lateral movement from {src.get('host_or_ip')} to {tgt.get('host_or_ip')} violating privilege boundary",
                mitre_techniques=["T1078.002"],
                confidence=0.70,
                evidence=f"Cross-tier access detected: user privilege tier {actor.get('privilege_tier')} accessing high criticality target.",
                fallback_used=True
            )
        )

    # H3: General anomalies (if no specific hypothesis generated yet)
    if not hypotheses and ctx.get("deviation_flags"):
        hypotheses.append(
            AttackHypothesis(
                id=f"H{len(hypotheses) + 1}",
                description=f"Anomalous valid account authentication from {src.get('host_or_ip')} to {tgt.get('host_or_ip')}",
                mitre_techniques=["T1078"],
                confidence=0.45,
                evidence=f"Anomalous access flags: {', '.join(ctx.get('deviation_flags', []))}.",
                fallback_used=True
            )
        )

    # H-Benign: Always include a benign low-confidence alternative
    hypotheses.append(
        AttackHypothesis(
            id=f"H{len(hypotheses) + 1}",
            description=f"Benign administrative action or routine network access by {actor.get('id')}",
            mitre_techniques=[],
            confidence=0.20,
            evidence="Activity may represent atypical but authorized administrative login or system test.",
            fallback_used=True
        )
    )

    return hypotheses


def run_nce(eio: dict) -> tuple[list[AttackHypothesis], float]:
    """
    Orchestrates the NCE phase.
    Returns:
        (hypotheses, elapsed_ms)
    """
    start_time = time.perf_counter()

    system_prompt = (
        "You are an expert SOC threat-hypothesis generator grounded in MITRE ATT&CK.\n"
        "Analyze the provided Enriched Incident Object (EIO) details and propose 2 to 4 plausible attack-progression hypotheses.\n"
        "At least one hypothesis must be a lower-confidence benign explanation when the evidence is ambiguous.\n"
        "Return ONLY a raw JSON array matching this exact shape, without any markdown code fences or conversational text:\n"
        "[\n"
        "  {\n"
        "    \"id\": \"H1\",\n"
        "    \"description\": \"short description\",\n"
        "    \"mitre_techniques\": [\"T1110\"],\n"
        "    \"confidence\": 0.75,\n"
        "    \"evidence\": \"short rationale\"\n"
        "  }\n"
        "]\n"
        "Ensure confidence is a float between 0.0 and 1.0, and mitre_techniques contains valid IDs (e.g. T1110)."
    )

    user_content = serialize_eio_for_llm(eio)
    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_content}
    ]

    try:
        response_text, err = send_chat_completion(messages)
        if response_text:
            cleaned = clean_json_text(response_text)
            parsed = json.loads(cleaned)
            if isinstance(parsed, list):
                hypotheses = []
                for item in parsed:
                    # Validate each item matches the AttackHypothesis schema
                    hyp = AttackHypothesis(
                        id=item.get("id"),
                        description=item.get("description"),
                        mitre_techniques=item.get("mitre_techniques", []),
                        confidence=item.get("confidence", 0.5),
                        evidence=item.get("evidence", ""),
                        fallback_used=False
                    )
                    hypotheses.append(hyp)
                elapsed = (time.perf_counter() - start_time) * 1000.0
                return hypotheses, elapsed
            else:
                print(f"[NCE Warning] LLM response was not a JSON list. Triggering fallback. Raw response: {response_text}")
        else:
            print(f"[NCE Warning] LLM call failed with error: {err}. Triggering fallback.")
    except Exception as e:
        print(f"[NCE Error] Exception during NCE execution: {e}. Triggering fallback.")
        traceback.print_exc()

    # Fallback to rule-based hypotheses
    hypotheses = generate_fallback_hypotheses(eio)
    elapsed = (time.perf_counter() - start_time) * 1000.0
    return hypotheses, elapsed


if __name__ == "__main__":
    import sys
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
        
    # Smoke test NCE
    mock_eio = {
        "incident_id": "INC-0001",
        "actor": {"id": "user123", "type": "user", "privilege_tier": 2, "auth_strength": "password_only"},
        "source_entity": {"host_or_ip": "ws-fin-27", "asset_type": "workstation", "criticality": 3, "network_zone": "corp-lan"},
        "target_entity": {"host_or_ip": "srv-fin-03", "asset_type": "server", "criticality": 9, "network_zone": "prod-core", "protocol": "Kerberos"},
        "event_statistics": {"observation_window": "5 minutes", "failed_attempts": 3, "successful_attempts": 1, "total_raw_events_clustered": 4},
        "risk_indicators": {"cross_tier_access": True, "off_hours": False, "geo_anomaly": False, "rare_event_for_actor": True, "brute_force_pattern": True, "confidence_of_flags": 0.87},
        "context": {"deviation_flags": ["first_observed_user_destination_access", "critical_destination_asset", "brute-force-then-success"], "attack_technique_hint": "T1110"}
    }
    
    hyps, elapsed = run_nce(mock_eio)
    print(f"NCE finished in {elapsed:.2f} ms")
    for h in hyps:
        print(f"[{h.id}] {h.description} | MITRE: {h.mitre_techniques} | Confidence: {h.confidence} | FallbackUsed: {h.fallback_used}")

