"""
FinSpark'26 — PS2: AI-Driven Correlation Engine
================================================
Explainability Module
Generates human-readable explanations for every alert and correlation.
This is critical for banking security teams who need to understand WHY
an alert was raised, not just THAT an alert was raised.
"""

import pandas as pd
from datetime import datetime


class ExplainableAI:
    """
    Explainable AI module that provides human-readable explanations for:
    1. Why a specific cyber event + transaction combination is suspicious
    2. What the attack chain looks like in plain English
    3. What actions the security team should take
    4. Confidence levels and contributing factors
    """

    def __init__(self):
        self.explanations = []

    def explain_alert(self, correlation_data, correlation_type="temporal"):
        """Generate human-readable explanation for a single alert."""

        explanation = {
            "alert_id": f"ALERT-{datetime.now().strftime('%Y%m%d')}-{len(self.explanations)+1:04d}",
            "timestamp": datetime.now().isoformat(),
            "correlation_type": correlation_type,
            "confidence_score": 0,
            "summary": "",
            "detailed_explanation": "",
            "contributing_factors": [],
            "recommended_actions": [],
            "severity": "",
            "attack_category": ""
        }

        if correlation_type == "temporal":
            explanation.update(self._explain_temporal(correlation_data))
        elif correlation_type == "entity":
            explanation.update(self._explain_entity(correlation_data))
        elif correlation_type == "behavioural":
            explanation.update(self._explain_behavioural(correlation_data))

        self.explanations.append(explanation)
        return explanation

    def _explain_temporal(self, data):
        """Explain temporal correlation between cyber events and transactions."""

        cyber_count = data.get("correlated_cyber_events", 0)
        severity = data.get("max_cyber_severity", "medium")
        event_types = data.get("cyber_event_types", [])
        amount = data.get("amount", 0)
        txn_type = data.get("transaction_type", "transaction")

        # Calculate confidence based on multiple factors
        confidence = 50
        if cyber_count >= 3:
            confidence += 20
        if severity in ["high", "critical"]:
            confidence += 20
        if amount > 1_00_000:
            confidence += 10

        # Build contributing factors
        factors = []
        if cyber_count > 0:
            factors.append(f"{cyber_count} high-severity cybersecurity events detected within 60 minutes of transaction")
        if severity == "critical":
            factors.append(f"CRITICAL severity cyber events detected (highest threat level)")
        elif severity == "high":
            factors.append(f"HIGH severity cyber events detected (significant threat)")

        if "auth_failure" in event_types:
            factors.append("Multiple authentication failures detected — possible credential stuffing or brute force attack")
        if "privilege_escalation" in event_types:
            factors.append("Privilege escalation detected — attacker may have gained elevated access")
        if "data_exfiltration" in event_types:
            factors.append("Data exfiltration detected — sensitive information may have been stolen")
        if "phishing_click" in event_types:
            factors.append("Phishing email clicked by user — common initial attack vector")

        if amount > 5_00_000:
            factors.append(f"Large transaction amount (₹{amount:,.0f}) — above typical threshold")
        elif amount > 1_00_000:
            factors.append(f"Elevated transaction amount (₹{amount:,.0f}) — warrants investigation")

        # Build summary
        summary = (
            f"⚠️ ALERT: {txn_type} transaction of ₹{amount:,.0f} correlates with "
            f"{cyber_count} cybersecurity events (max severity: {severity.upper()}) "
            f"within a 60-minute window."
        )

        # Build detailed explanation
        detailed = (
            f"OUR AI ENGINE detected a suspicious pattern: a {txn_type} transaction of "
            f"₹{amount:,.0f} occurred at the same time as {cyber_count} high-severity "
            f"cybersecurity events.\n\n"
            f"WHY THIS MATTERS: Traditional banking systems monitor security events and "
            f"transactions separately. When an attacker compromises credentials (seen in "
            f"cyber logs) and immediately commits fraud (seen in transaction logs), siloed "
            f"systems miss the connection. Our engine correlates these across domains.\n\n"
            f"WHAT WE FOUND: The cybersecurity events include: {', '.join(event_types[:3])}. "
            f"These events, combined with the ₹{amount:,.0f} transaction, suggest a coordinated "
            f"attack where the attacker first gained unauthorized access and then executed fraud."
        )

        # Recommended actions
        actions = [
            "IMMEDIATE: Freeze the transaction if still pending",
            "IMMEDIATE: Block the user account and reset credentials",
            "WITHIN 1 HOUR: Investigate the source IP and device fingerprint",
            "WITHIN 4 HOURS: Check for similar patterns across other accounts",
            "WITHIN 24 HOURS: File FIR if fraud confirmed, notify RBI if required"
        ]

        return {
            "confidence_score": min(confidence, 95),
            "summary": summary,
            "detailed_explanation": detailed,
            "contributing_factors": factors,
            "recommended_actions": actions,
            "severity": severity.upper(),
            "attack_category": "Credential Compromise → Fraud" if "auth_failure" in event_types else "Insider Threat" if "privilege_escalation" in event_types else "Unknown Attack Pattern"
        }

    def _explain_entity(self, data):
        """Explain entity-based correlation (same user across cyber + transaction)."""

        user = data.get("user", "Unknown")
        cyber_events = data.get("high_severity_cyber_events", 0)
        event_types = data.get("cyber_event_types", [])
        txn_count = data.get("total_transactions", 0)
        txn_amount = data.get("total_transaction_amount", 0)
        risk_score = data.get("risk_score", 0)

        confidence = min(90, risk_score)

        factors = []
        if cyber_events > 5:
            factors.append(f"User generated {cyber_events} high-severity cybersecurity events — far above normal")
        elif cyber_events > 2:
            factors.append(f"User generated {cyber_events} high-severity cybersecurity events")

        if "file_access" in event_types:
            factors.append("Unauthorized file access detected — user accessing restricted data")
        if "privilege_escalation" in event_types:
            factors.append("Privilege escalation detected — user gained elevated access")
        if "usb_insert" in event_types:
            factors.append("Unauthorized USB device connected — potential data exfiltration")

        if txn_count > 10:
            factors.append(f"User executed {txn_count} transactions — unusual volume")
        if txn_amount > 5_00_000:
            factors.append(f"Total transaction value ₹{txn_amount:,.0f} — significant financial activity")

        summary = (
            f"⚠️ ALERT: User {user} shows correlated suspicious behaviour across "
            f"cybersecurity ({cyber_events} high-severity events) and transactions "
            f"({txn_count} transactions totaling ₹{txn_amount:,.0f}). Risk score: {risk_score}/100."
        )

        detailed = (
            f"OUR AI ENGINE identified that user {user} is exhibiting suspicious behaviour "
            f"in BOTH cybersecurity logs AND transaction logs.\n\n"
            f"CYBERSECURITY SIDE: This user generated {cyber_events} high-severity security "
            f"events including: {', '.join(event_types[:3])}.\n\n"
            f"TRANSACTION SIDE: The same user executed {txn_count} transactions totaling "
            f"₹{txn_amount:,.0f}.\n\n"
            f"WHY THIS IS SUSPICIOUS: When a user shows high-severity security events "
            f"(like unauthorized access or privilege escalation) AND executes unusual "
            f"transactions, it strongly suggests either:\n"
            f"  1. Insider threat — employee abusing their access\n"
            f"  2. Account compromise — attacker using stolen credentials\n\n"
            f"RISK SCORE: {risk_score}/100 — this is calculated based on the severity and "
            f"volume of both security events and transaction anomalies."
        )

        actions = [
            "IMMEDIATE: Review all recent activity by this user",
            "IMMEDIATE: Check if this is an insider threat or account compromise",
            "WITHIN 1 HOUR: Interview the user (if insider) or reset credentials (if compromise)",
            "WITHIN 4 HOURS: Audit all files accessed and transactions executed",
            "WITHIN 24 HOURS: Implement additional monitoring for this user account"
        ]

        return {
            "confidence_score": confidence,
            "summary": summary,
            "detailed_explanation": detailed,
            "contributing_factors": factors,
            "recommended_actions": actions,
            "severity": "CRITICAL" if risk_score > 80 else "HIGH" if risk_score > 60 else "MEDIUM",
            "attack_category": "Insider Threat" if "file_access" in event_types or "privilege_escalation" in event_types else "Account Compromise"
        }

    def _explain_behavioural(self, data):
        """Explain behavioural anomaly correlation."""

        user = data.get("user", "Unknown")
        cyber_anomaly = data.get("cyber_anomaly_score", 0)
        txn_anomaly = data.get("txn_anomaly_score", 0)
        combined = data.get("combined_anomaly_score", 0)
        critical_events = data.get("critical_cyber_events", 0)
        anomalous_txns = data.get("anomalous_transactions", 0)

        confidence = min(85, combined)

        factors = []
        if critical_events > 0:
            factors.append(f"{critical_events} CRITICAL severity cyber events detected")
        if cyber_anomaly > 50:
            factors.append("Cyber behaviour significantly deviates from user's historical baseline")
        if txn_anomaly > 30:
            factors.append("Transaction amounts significantly exceed user's normal patterns")
        if anomalous_txns > 0:
            factors.append(f"{anomalous_txns} transactions exceed 2 standard deviations above user's average")

        summary = (
            f"⚠️ ALERT: User {user} exhibits significant behavioural anomalies "
            f"(cyber anomaly score: {cyber_anomaly}, transaction anomaly score: {txn_anomaly}). "
            f"Combined deviation score: {combined}/100."
        )

        detailed = (
            f"OUR AI ENGINE detected that user {user}'s current behaviour deviates "
            f"significantly from their established baseline.\n\n"
            f"BASELINE ANALYSIS: We built a behavioural profile for this user based on "
            f"their historical cybersecurity activity and transaction patterns.\n\n"
            f"DEVIATION DETECTED:\n"
            f"  • Cyber anomaly score: {cyber_anomaly}/100 (normal: <20)\n"
            f"  • Transaction anomaly score: {txn_anomaly}/100 (normal: <15)\n"
            f"  • Combined score: {combined}/100\n\n"
            f"WHAT THIS MEANS: The user's current activity is statistically abnormal. "
            f"They are generating more high-severity security events AND making larger "
            f"transactions than their historical pattern. This could indicate:\n"
            f"  • Account compromise (attacker using stolen credentials)\n"
            f"  • Insider threat (employee turning malicious)\n"
            f"  • Unusual but legitimate activity (requires investigation)"
        )

        actions = [
            "IMMEDIATE: Review the specific events causing the anomaly",
            "WITHIN 1 HOUR: Determine if this is legitimate or suspicious activity",
            "WITHIN 4 HOURS: If suspicious, block the account and initiate investigation",
            "WITHIN 24 HOURS: Update the user's baseline profile based on findings"
        ]

        return {
            "confidence_score": confidence,
            "summary": summary,
            "detailed_explanation": detailed,
            "contributing_factors": factors,
            "recommended_actions": actions,
            "severity": "CRITICAL" if combined > 80 else "HIGH" if combined > 60 else "MEDIUM",
            "attack_category": "Behavioural Anomaly — Requires Investigation"
        }

    def explain_attack_chain(self, chain_data):
        """Generate human-readable explanation for an entire attack chain."""

        scenario = chain_data.get("scenario_display", "Unknown Attack")
        duration = chain_data.get("duration_minutes", 0)
        cyber_events = chain_data.get("cyber_events", 0)
        transactions = chain_data.get("transactions", 0)
        fraud_amount = chain_data.get("total_fraud_amount", 0)
        severity = chain_data.get("severity", "UNKNOWN")
        phases = chain_data.get("attack_phases", [])
        description = chain_data.get("description", "")

        explanation = {
            "chain_name": scenario,
            "severity": severity,
            "duration_minutes": duration,
            "total_events": cyber_events + transactions,
            "fraud_amount": fraud_amount,
            "executive_summary": (
                f"🚨 ATTACK CHAIN DETECTED: {scenario}\n\n"
                f"DURATION: {duration:.0f} minutes\n"
                f"SEVERITY: {severity}\n"
                f"IMPACT: {cyber_events} cyber events, {transactions} fraudulent transactions, "
                f"₹{fraud_amount:,.0f} at risk\n\n"
                f"{description}"
            ),
            "attack_timeline": phases,
            "how_we_detected_it": (
                f"Traditional security systems would see {cyber_events} separate alerts and "
                f"{transactions} separate transactions — but would NOT connect them.\n\n"
                f"OUR ENGINE correlated these events across domains:\n"
                f"  1. Temporal correlation — events happening in tight time windows\n"
                f"  2. Entity correlation — same user/account across systems\n"
                f"  3. Behavioural correlation — deviation from normal patterns\n"
                f"  4. Semantic correlation — attack chain pattern matching\n\n"
                f"This multi-dimensional approach detected the full attack chain {duration:.0f} minutes "
                f"after it started — enabling rapid response."
            ),
            "business_impact": (
                f"FINANCIAL IMPACT: ₹{fraud_amount:,.0f} in fraudulent transactions detected and prevented.\n"
                f"REPUTATIONAL IMPACT: Prevented potential data breach affecting customer trust.\n"
                f"REGULATORY IMPACT: Avoided potential RBI penalties for security failures.\n"
                f"OPERATIONAL IMPACT: Mean-time-to-detect reduced from hours/days to minutes."
            )
        }

        return explanation

    def get_all_explanations(self):
        """Return all generated explanations."""
        return self.explanations
