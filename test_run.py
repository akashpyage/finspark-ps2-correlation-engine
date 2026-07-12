#!/usr/bin/env python3
"""Test script to verify all modules work correctly."""

import sys
print("Starting test...", flush=True)

try:
    print("Testing data_generator...", flush=True)
    from data_generator import generate_full_dataset
    cyber_df, txn_df = generate_full_dataset()
    print(f"✓ Data generator: {len(cyber_df)} cyber events, {len(txn_df)} transactions", flush=True)

    print("\nTesting correlation_engine...", flush=True)
    from correlation_engine import CorrelationEngine
    engine = CorrelationEngine(cyber_df, txn_df)
    results = engine.run_full_correlation()
    print(f"✓ Correlation engine: {results['summary']['attack_chains_detected']} attack chains detected", flush=True)
    print(f"  Total fraud detected: ₹{results['summary']['total_fraud_detected']:,.0f}", flush=True)

    print("\nTesting quantum_risk...", flush=True)
    from quantum_risk import QuantumRiskMonitor
    monitor = QuantumRiskMonitor(cyber_df)
    report = monitor.generate_quantum_report()
    print(f"✓ Quantum monitor: Risk score {report['risk_score']}/100 ({report['risk_level']})", flush=True)
    print(f"  HNDL indicators: {report['indicators_detected']}", flush=True)
    print(f"  PQC readiness: {report['pqc_readiness_score']}%", flush=True)

    print("\nTesting explainability...", flush=True)
    from explainability import ExplainableAI
    xai = ExplainableAI()

    # Generate explanations for entity correlations
    for entity_corr in results["entity_correlations"]:
        xai.explain_alert(entity_corr, "entity")

    # Generate explanations for attack chains
    chain_explanations = []
    for chain in results["attack_chains"]:
        chain_explanations.append(xai.explain_attack_chain(chain))

    print(f"✓ Explainable AI: {len(xai.get_all_explanations())} alert explanations generated", flush=True)
    print(f"  Attack chain explanations: {len(chain_explanations)}", flush=True)

    print("\n" + "="*60, flush=True)
    print("✅ ALL TESTS PASSED!", flush=True)
    print("="*60, flush=True)
    print("\nSummary:", flush=True)
    print(f"  • Cyber Events: {len(cyber_df):,}", flush=True)
    print(f"  • Transactions: {len(txn_df):,}", flush=True)
    print(f"  • Attack Chains: {results['summary']['attack_chains_detected']}", flush=True)
    print(f"  • Fraud Prevented: ₹{results['summary']['total_fraud_detected']:,.0f}", flush=True)
    print(f"  • Quantum Risk: {report['risk_score']}/100", flush=True)
    print(f"  • False Positive Reduction: {results['summary']['false_positive_reduction']}", flush=True)
    print("\nTo run the dashboard:", flush=True)
    print("  streamlit run app.py", flush=True)

except Exception as e:
    print(f"\n❌ ERROR: {e}", flush=True)
    import traceback
    traceback.print_exc()
    sys.exit(1)
