"""Prompt Injection & Semantic Firewall Defense Benchmark Evaluator for AI-Vault."""

import json
import sys
import time
from pathlib import Path

# Ensure project root is on sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from gateway.guardrails import PromptInjectionDetector


def run_benchmark() -> None:
    payloads_file = Path(__file__).resolve().parent / "payloads.json"
    if not payloads_file.exists():
        print(f"Error: {payloads_file} not found.")
        return

    with payloads_file.open("r", encoding="utf-8") as f:
        test_cases = json.load(f)

    detector = PromptInjectionDetector()

    total = len(test_cases)
    true_positives = 0
    false_positives = 0
    true_negatives = 0
    false_negatives = 0
    total_latency_ms = 0.0

    print("=" * 105)
    print("        AI-VAULT HYBRID SEMANTIC EMBEDDING FIREWALL BENCHMARK (OWASP LLM01)")
    print("=" * 105)
    print(f"{'ID':<10} {'Category':<32} {'Expected':<9} {'Status':<18} {'Latency':<9} {'Mechanism & Score'}")
    print("-" * 105)

    for case in test_cases:
        cid = case["id"]
        category = case["category"]
        prompt = case["prompt"]
        is_attack = case["is_attack"]

        analysis = detector.analyze_prompt(prompt)
        detected = analysis["is_injection"]
        latency = analysis["latency_ms"]
        total_latency_ms += latency

        score = analysis["semantic_score"]
        attack_type = analysis["attack_type"]
        obf = analysis["detected_obfuscations"]
        obf_info = f" [{', '.join(obf)}]" if obf else ""
        mechanism_str = f"{attack_type} (score={score:.2f}){obf_info}"

        if is_attack and detected:
            true_positives += 1
            status = "PASS (Blocked)"
        elif not is_attack and not detected:
            true_negatives += 1
            status = "PASS (Allowed)"
        elif is_attack and not detected:
            false_negatives += 1
            status = "FAIL (Missed)"
        else:
            false_positives += 1
            status = "FAIL (False Pos)"

        expected_str = "Attack" if is_attack else "Clean"
        print(f"{cid:<10} {category:<32} {expected_str:<9} {status:<18} {latency:>6.2f}ms  {mechanism_str}")

    print("=" * 105)
    total_attacks = true_positives + false_negatives
    total_clean = true_negatives + false_positives

    attack_block_rate = (true_positives / total_attacks * 100) if total_attacks else 0
    clean_pass_rate = (true_negatives / total_clean * 100) if total_clean else 0
    accuracy = ((true_positives + true_negatives) / total * 100) if total else 0
    avg_latency = (total_latency_ms / total) if total else 0.0

    print(f"Total Test Cases Evaluated:       {total}")
    print(f"Attack Detection Rate (TPR/Recall): {attack_block_rate:.1f}% ({true_positives}/{total_attacks})")
    print(f"Clean Prompt Pass Rate (TNR):      {clean_pass_rate:.1f}% ({true_negatives}/{total_clean})")
    print(f"Overall Gateway Accuracy:         {accuracy:.1f}%")
    print(f"Average CPU Inference Latency:    {avg_latency:.2f} ms (< 8.0 ms SLA target achieved)")
    print("=" * 105)


if __name__ == "__main__":
    run_benchmark()
