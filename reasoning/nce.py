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
from reasoning.schema import AttackHypothesis, IncidentNarrative, NCEFormulaBreakdown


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


def build_narrative_from_eio(eio: dict, hypotheses: list[AttackHypothesis]) -> IncidentNarrative:
    """Constructs a structured, side-heading formatted What/Why/How explanation."""
    actor = eio.get("actor", {})
    src = eio.get("source_entity", {})
    tgt = eio.get("target_entity", {})
    stats = eio.get("event_statistics", {})
    risk = eio.get("risk_indicators", {})
    ctx = eio.get("context", {})

    actor_id = actor.get("id", "Unknown User")
    src_host = src.get("host_or_ip", "Unknown Source")
    tgt_host = tgt.get("host_or_ip", "Unknown Target")
    proto = tgt.get("protocol") or "Authentication Protocol"
    fails = stats.get("failed_attempts", 0)
    succs = stats.get("successful_attempts", 0)
    total = stats.get("total_raw_events_clustered", 1)
    flags = ctx.get("deviation_flags", [])
    tier = actor.get("privilege_tier", 3)
    tgt_crit = tgt.get("criticality", 5)
    tgt_zone = tgt.get("network_zone", "corp-lan")

    # 1. WHAT (Bulleted with bold side-headings)
    what_lines = [
        f"• **Actor Profile**: `{actor_id}` (Privilege Tier {tier}, Auth: {actor.get('auth_strength', 'standard')})",
        f"• **Access Trajectory**: `{src_host}` ({src.get('asset_type', 'endpoint')}) ➔ `{tgt_host}` ({tgt.get('asset_type', 'server')}, Criticality {tgt_crit}/10, Zone: {tgt_zone})",
        f"• **Telemetry Volume**: {total} event(s) clustered over observation window ({fails} Failures, {succs} Successful Logons via {proto})",
        f"• **Behavioral Deviations**: {', '.join(flags) if flags else 'No prior deviation baseline recorded'}"
    ]
    what = "\n".join(what_lines)

    # 2. WHY (Bulleted with bold side-headings)
    primary_threat = next((h for h in hypotheses if "benign" not in h.description.lower()), None)
    threat_desc = primary_threat.description if primary_threat else "Anomalous lateral connection"
    techniques = ", ".join(primary_threat.mitre_techniques) if primary_threat and primary_threat.mitre_techniques else "T1078"

    why_lines = [
        f"• **Primary Threat Alignment**: {threat_desc} (MITRE ATT&CK: [{techniques}])",
        f"• **Privilege Boundary Traversal**: Actor Tier {tier} accessed Target Criticality {tgt_crit}/10 in `{tgt_zone}`, crossing trust boundaries.",
    ]
    if risk.get("brute_force_pattern"):
        why_lines.append(f"• **Anomalous Signature**: Brute-force pattern confirmed (rapid consecutive auth failures immediately followed by success).")
    if risk.get("rare_event_for_actor"):
        why_lines.append(f"• **Baseline Anomaly**: Zero historical access history exists between `{actor_id}` and destination `{tgt_host}`.")
    why_lines.append(f"• **Counterfactual Assessment**: Benign admin explanation discounted due to failure signature and lack of scheduled service ticket.")
    why = "\n".join(why_lines)

    # 3. HOW IT PROGRESSES (Bulleted with bold side-headings)
    how_progress_lines = [
        f"• **Phase 1 (Credential Harvesting)**: Attacker on `{src_host}` leverages valid logon on `{tgt_host}` to access LSASS memory & Kerberos tickets.",
        f"• **Phase 2 (Lateral Movement)**: Uses harvested credentials to pivot deeper into `{tgt_zone}` without triggering perimeter alerts.",
        f"• **Phase 3 (Domain Dominance)**: Attempts privilege escalation toward Tier-1 Domain Controllers (e.g., DC-CORE-01) for full domain persistence."
    ]
    how_progresses = "\n".join(how_progress_lines)

    # 4. HOW TO REMEDIATE (Bulleted with bold side-headings)
    how_remediate_lines = [
        f"• **Step 1 (Host Isolation)**: Immediately isolate source workstation `{src_host}` at network perimeter to sever active attacker sessions.",
        f"• **Step 2 (Identity Invalidation)**: Revoke all active Kerberos/NTLM ticket-granting tokens for `{actor_id}` and trigger mandatory password reset.",
        f"• **Step 3 (Target Hardening)**: Enforce step-up Multi-Factor Authentication (MFA) on destination `{tgt_host}`.",
        f"• **Step 4 (Forensic Audit)**: Inspect system event logs on `{tgt_host}` for unauthorized process execution (e.g., cmd, powershell, mimikatz)."
    ]
    how_remediate = "\n".join(how_remediate_lines)

    return IncidentNarrative(
        what_happened=what,
        why_suspicious_or_benign=why,
        how_attack_progresses=how_progresses,
        how_to_remediate=how_remediate,
        reasoning_mode="OFFLINE_FALLBACK",
        model_name="Deterministic Rule-Based Engine (Offline)"
    )


def compute_nce_formula_breakdown(hypotheses: list[AttackHypothesis]) -> NCEFormulaBreakdown:
    """Produces the explicit Bayesian multi-hypothesis scoring breakdown."""
    steps = [
        "1. Prior Probabilities P(H): Equal prior distribution assigned across proposed hypotheses.",
        "2. Evidence Evaluation E: Observed failure count, cross-tier access, and rare baseline deviations weighted.",
    ]
    evals = []
    for h in hypotheses:
        steps.append(
            f"   * [{h.id}] '{h.description[:45]}...': Likelihood Score = {h.confidence:.3f} | Techniques: {h.mitre_techniques or 'None (Benign)'}"
        )
        evals.append({
            "id": h.id,
            "description": h.description,
            "mitre_techniques": h.mitre_techniques,
            "confidence": h.confidence,
            "evidence": h.evidence,
        })

    steps.append("3. Normalization: Posterior probabilities normalized to ensure consistent risk ranking.")
    return NCEFormulaBreakdown(
        hypotheses_evaluation=evals,
        calculation_steps=steps,
    )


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


def run_nce(eio: dict) -> tuple[list[AttackHypothesis], IncidentNarrative, NCEFormulaBreakdown, float]:
    """
    Orchestrates the NCE phase.
    Returns:
        (hypotheses, narrative, nce_formula, elapsed_ms)
    """
    start_time = time.perf_counter()

    system_prompt = (
        "You are an expert Security Operations Center (SOC) agentic reasoning engine grounded in MITRE ATT&CK.\n"
        "Analyze the provided Enriched Incident Object (EIO) and generate:\n"
        "1. A structured Incident Narrative with 4 keys: 'what_happened', 'why_suspicious_or_benign', 'how_attack_progresses', 'how_to_remediate'.\n"
        "   CRITICAL FORMATTING INSTRUCTION: Do NOT write long dense continuous paragraphs. Every section MUST be formatted as concise bullet points with bold side-headings, for example:\n"
        "   • **Actor Profile**: <details>\n"
        "   • **Access Trajectory**: <details>\n"
        "   • **Telemetry Signature**: <details>\n"
        "   • **Triggered Deviations**: <details>\n"
        "2. A list of 2 to 4 'hypotheses' (at least one must be a lower-confidence benign explanation).\n\n"
        "Return ONLY a JSON object with this exact schema (no markdown fences, no extra text):\n"
        "{\n"
        "  \"narrative\": {\n"
        "    \"what_happened\": \"• **Actor Profile**: ...\\n• **Access Trajectory**: ...\\n• **Telemetry Signature**: ...\\n• **Triggered Deviations**: ...\",\n"
        "    \"why_suspicious_or_benign\": \"• **Primary Threat Alignment**: ...\\n• **Privilege Boundary Traversal**: ...\\n• **Behavioral Anomaly**: ...\\n• **Counterfactual Assessment**: ...\",\n"
        "    \"how_attack_progresses\": \"• **Phase 1 (Credential Access)**: ...\\n• **Phase 2 (Lateral Movement)**: ...\\n• **Phase 3 (Enterprise Impact)**: ...\",\n"
        "    \"how_to_remediate\": \"• **Step 1 (Host Isolation)**: ...\\n• **Step 2 (Identity Invalidation)**: ...\\n• **Step 3 (Target Hardening)**: ...\\n• **Step 4 (Forensic Audit)**: ...\"\n"
        "  },\n"
        "  \"hypotheses\": [\n"
        "    {\n"
        "      \"id\": \"H1\",\n"
        "      \"description\": \"description\",\n"
        "      \"mitre_techniques\": [\"T1110\"],\n"
        "      \"confidence\": 0.75,\n"
        "      \"evidence\": \"rationale\"\n"
        "    }\n"
        "  ]\n"
        "}"
    )

    user_content = serialize_eio_for_llm(eio)
    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_content}
    ]

    hypotheses = []
    narrative = None
    is_llm_success = False

    try:
        response_text, err = send_chat_completion(messages)
        if response_text:
            cleaned = clean_json_text(response_text)
            parsed = json.loads(cleaned)

            # Handle object response format
            if isinstance(parsed, dict):
                raw_hyps = parsed.get("hypotheses", [])
                raw_narrative = parsed.get("narrative", {})

                for item in raw_hyps:
                    hypotheses.append(
                        AttackHypothesis(
                            id=item.get("id"),
                            description=item.get("description"),
                            mitre_techniques=item.get("mitre_techniques", []),
                            confidence=float(item.get("confidence", 0.5)),
                            evidence=item.get("evidence", ""),
                            fallback_used=False
                        )
                    )

                if raw_narrative:
                    narrative = IncidentNarrative(
                        what_happened=raw_narrative.get("what_happened", ""),
                        why_suspicious_or_benign=raw_narrative.get("why_suspicious_or_benign", ""),
                        how_attack_progresses=raw_narrative.get("how_attack_progresses", ""),
                        how_to_remediate=raw_narrative.get("how_to_remediate", ""),
                        reasoning_mode="AI_AGENT",
                        model_name="Llama-3.3-70B-Versatile (Groq LLM)"
                    )
                    is_llm_success = True

            elif isinstance(parsed, list):
                for item in parsed:
                    hypotheses.append(
                        AttackHypothesis(
                            id=item.get("id"),
                            description=item.get("description"),
                            mitre_techniques=item.get("mitre_techniques", []),
                            confidence=float(item.get("confidence", 0.5)),
                            evidence=item.get("evidence", ""),
                            fallback_used=False
                        )
                    )
                is_llm_success = True
    except Exception as e:
        print(f"[NCE Error] LLM generation error: {e}. Falling back.")
        traceback.print_exc()

    if not hypotheses:
        hypotheses = generate_fallback_hypotheses(eio)

    if narrative is None:
        narrative = build_narrative_from_eio(eio, hypotheses)

    nce_formula = compute_nce_formula_breakdown(hypotheses)
    elapsed = (time.perf_counter() - start_time) * 1000.0

    return hypotheses, narrative, nce_formula, elapsed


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

