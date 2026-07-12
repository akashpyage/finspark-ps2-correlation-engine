"""
FinSpark'26 — PS2: AI-Driven Correlation Engine
================================================
Data Generator Module
Generates realistic simulated banking cybersecurity telemetry + transaction data
with embedded attack scenarios for demonstration.
"""

import pandas as pd
import numpy as np
from datetime import datetime, timedelta
import random
import string

random.seed(42)
np.random.seed(42)

# ─── Configuration ──────────────────────────────────────────────────────────────

BRANCHES = ["Mumbai-Fort", "Pune-Camp", "Nagpur-Sitabuldi", "Bengaluru-MG Road",
            "Delhi-CP", "Hyderabad-Abids", "Chennai-Anna Nagar", "Kolkata-Dalhousie"]

DEPARTMENTS = ["Retail Banking", "Corporate Banking", "Treasury", "IT Operations",
               "Loan Processing", "Forex", "Clearing", "Customer Service"]

CYBER_EVENT_TYPES = [
    "firewall_block", "firewall_allow", "ids_alert", "endpoint_scan",
    "auth_failure", "auth_success", "privilege_escalation", "malware_detected",
    "phishing_click", "data_exfiltration", "anomalous_dns", "tls_anomaly",
    "vpn_connect", "vpn_disconnect", "file_access", "usb_insert",
    "email_suspicious", "lateral_movement", "port_scan", "brute_force"
]

TRANSACTION_TYPES = ["NEFT", "RTGS", "IMPS", "UPI", "ATM_Withdrawal",
                     "Branch_Deposit", "Online_Purchase", "Beneficiary_Add",
                     "Bulk_Transfer", "Standing_Order"]

THREAT_SEVERITIES = ["info", "low", "medium", "high", "critical"]


# ─── Attack Scenario Templates ──────────────────────────────────────────────────

class AttackScenarios:
    """Defines realistic attack scenarios that span both cyber + transaction data."""

    @staticmethod
    def credential_compromise_fraud(base_time, victim_user, victim_account):
        """
        Attack Chain: Phishing → Credential Theft → Unauthorized Login → Fund Transfer
        This is the MOST COMMON banking attack — and traditional siloed systems
        miss the correlation between the phishing event and the fraud.
        """
        attacker_ip = f"103.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}"
        events = []

        # Phase 1: Phishing email received and clicked (T+0)
        events.append({
            "timestamp": base_time,
            "event_type": "email_suspicious",
            "source": "email_gateway",
            "user": victim_user,
            "severity": "medium",
            "details": f"Suspicious email from spoofed sender, link clicked by user",
            "attack_scenario": "credential_compromise",
            "phase": 1,
            "attacker_ip": None
        })

        # Phase 2: Failed login attempts from attacker IP (T+30min)
        for i in range(5):
            events.append({
                "timestamp": base_time + timedelta(minutes=30 + i),
                "event_type": "auth_failure",
                "source": "identity_provider",
                "user": victim_user,
                "severity": "low" if i < 3 else "medium",
                "details": f"Failed login attempt {i+1}/5 from new IP {attacker_ip}",
                "attack_scenario": "credential_compromise",
                "phase": 2,
                "attacker_ip": attacker_ip
            })

        # Phase 3: Successful login (T+35min)
        events.append({
            "timestamp": base_time + timedelta(minutes=35),
            "event_type": "auth_success",
            "source": "identity_provider",
            "user": victim_user,
            "severity": "high",
            "details": f"Successful login from new IP {attacker_ip} — device fingerprint unknown",
            "attack_scenario": "credential_compromise",
            "phase": 3,
            "attacker_ip": attacker_ip
        })

        # Phase 4: Privilege escalation / beneficiary add (T+38min)
        events.append({
            "timestamp": base_time + timedelta(minutes=38),
            "event_type": "privilege_escalation",
            "source": "core_banking",
            "user": victim_user,
            "severity": "critical",
            "details": f"New beneficiary added for international transfer — unusual for this account",
            "attack_scenario": "credential_compromise",
            "phase": 4,
            "attacker_ip": attacker_ip
        })

        # Phase 5: Fraudulent transaction (T+40min)
        events.append({
            "timestamp": base_time + timedelta(minutes=40),
            "event_type": "data_exfiltration",
            "source": "dlp_system",
            "user": victim_user,
            "severity": "critical",
            "details": f"Large data download detected — account statements & customer data exported",
            "attack_scenario": "credential_compromise",
            "phase": 5,
            "attacker_ip": attacker_ip
        })

        # Transaction component
        transactions = [{
            "timestamp": base_time + timedelta(minutes=42),
            "transaction_type": "NEFT",
            "account": victim_account,
            "user": victim_user,
            "amount": 4_75_000,
            "beneficiary": "Shell Corp International Ltd",
            "beneficiary_bank": "Unknown Offshore Bank",
            "is_fraudulent": True,
            "attack_scenario": "credential_compromise",
            "details": "Large NEFT transfer to newly added international beneficiary"
        }]

        return events, transactions

    @staticmethod
    def insider_smurfing(base_time, insider_user, insider_account):
        """
        Attack Chain: Privilege Abuse → Structured Small Transfers (Smurfing)
        An insider exploiting their access to siphon money in small amounts
        below the reporting threshold.
        """
        events = []
        transactions = []

        # Insider accesses systems outside their scope
        for i in range(8):
            events.append({
                "timestamp": base_time + timedelta(minutes=i * 5),
                "event_type": "file_access",
                "source": "dlp_system",
                "user": insider_user,
                "severity": "medium" if i < 3 else "high",
                "details": f"Accessed restricted file: {random.choice(['high_value_accounts.xlsx', 'loan_sanction_list.csv', 'customer_pan_data.db', 'swift_credentials.conf'])}",
                "attack_scenario": "insider_smurfing",
                "phase": i + 1,
                "attacker_ip": "10.0.1.45"  # internal IP
            })

        # Small structured transfers (just below ₹50,000 threshold)
        for i in range(12):
            transactions.append({
                "timestamp": base_time + timedelta(minutes=10 + i * 8),
                "transaction_type": "IMPS",
                "account": insider_account,
                "user": insider_user,
                "amount": random.randint(45000, 49999),
                "beneficiary": f"Ben_{random.choice(['Kumar', 'Sharma', 'Singh', 'Patel'])}_{random.randint(100,999)}",
                "beneficiary_bank": random.choice(["SBI", "HDFC", "ICICI", "PNB"]),
                "is_fraudulent": True,
                "attack_scenario": "insider_smurfing",
                "details": f"Structured transfer ₹{transactions[-1]['amount'] if transactions else 47000} — below reporting threshold"
            })

        # USB insert (data exfiltration evidence)
        events.append({
            "timestamp": base_time + timedelta(hours=2),
            "event_type": "usb_insert",
            "source": "endpoint_agent",
            "user": insider_user,
            "severity": "critical",
            "details": "Unauthorized USB device connected — 2.3GB data copied",
            "attack_scenario": "insider_smurfing",
            "phase": 9,
            "attacker_ip": "10.0.1.45"
        })

        return events, transactions

    @staticmethod
    def ddos_distraction(base_time, target_branch):
        """
        Attack Chain: DDoS Attack → Fraudulent Transactions via Secondary Channel
        Classic diversionary tactic — DDoS on online banking while fraud happens
        through less-monitored channels.
        """
        events = []
        transactions = []
        attacker_ips = [f"45.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}" for _ in range(20)]

        # DDoS flood on public-facing systems
        for i in range(15):
            events.append({
                "timestamp": base_time + timedelta(seconds=i * 10),
                "event_type": "brute_force",
                "source": "waf",
                "user": "N/A",
                "severity": "high" if i < 10 else "critical",
                "details": f"DDoS traffic spike — {random.randint(10000, 50000)} req/s from botnet (IP: {attacker_ips[i % 20]})",
                "attack_scenario": "ddos_distraction",
                "phase": 1,
                "attacker_ip": attacker_ips[i % 20]
            })

        # Simultaneous fraud through branch/channel that's understaffed during crisis
        compromised_accounts = random.sample(range(10000, 99999), 5)
        for acc in compromised_accounts:
            transactions.append({
                "timestamp": base_time + timedelta(minutes=random.randint(2, 15)),
                "transaction_type": random.choice(["UPI", "ATM_Withdrawal"]),
                "account": str(acc),
                "user": f"CUST_{acc}",
                "amount": random.randint(20000, 80000),
                "beneficiary": "Cash_Out",
                "beneficiary_bank": target_branch,
                "is_fraudulent": True,
                "attack_scenario": "ddos_distraction",
                "details": f"Fraudulent transaction during DDoS — security team focused on main attack"
            })

        return events, transactions

    @staticmethod
    def harvest_now_decrypt_later(base_time, target_system):
        """
        Attack Chain: TLS Anomalies → Encrypted Data Harvesting → Quantum Threat
        Adversary is exfiltrating encrypted data now, planning to decrypt it
        when quantum computers become capable (HNDL attack).
        """
        events = []

        # TLS anomalies — unusual cipher suite requests
        for i in range(6):
            events.append({
                "timestamp": base_time + timedelta(minutes=i * 15),
                "event_type": "tls_anomaly",
                "source": "network_monitor",
                "user": "system",
                "severity": "medium",
                "details": f"Anomalous TLS handshake detected — client requesting legacy cipher suites (RSA key exchange) susceptible to quantum attack on {target_system}",
                "attack_scenario": "hndl_attack",
                "phase": i + 1,
                "attacker_ip": f"198.51.{random.randint(1,255)}.{random.randint(1,255)}"
            })

        # Data exfiltration — encrypted data leaving network
        for i in range(4):
            events.append({
                "timestamp": base_time + timedelta(hours=1 + i),
                "event_type": "data_exfiltration",
                "source": "dlp_system",
                "user": "unknown_service_account",
                "severity": "critical",
                "details": f"Large encrypted data transfer ({random.randint(50, 200)}GB) to external IP via DNS tunneling — pattern consistent with HNDL harvesting",
                "attack_scenario": "hndl_attack",
                "phase": i + 7,
                "attacker_ip": f"198.51.{random.randint(1,255)}.{random.randint(1,255)}"
            })

        # Anomalous DNS queries
        for i in range(3):
            events.append({
                "timestamp": base_time + timedelta(hours=1 + i, minutes=30),
                "event_type": "anomalous_dns",
                "source": "dns_monitor",
                "user": "unknown_service_account",
                "severity": "high",
                "details": f"DNS tunneling detected — {random.randint(500, 2000)} queries/min to suspicious domain (potential data exfil channel)",
                "attack_scenario": "hndl_attack",
                "phase": i + 11,
                "attacker_ip": f"198.51.{random.randint(1,255)}.{random.randint(1,255)}"
            })

        # No immediate transaction impact — THIS is what makes HNDL dangerous
        return events, []


# ─── Data Generation Functions ──────────────────────────────────────────────────

def generate_normal_cyber_events(start_time, num_events=500):
    """Generate normal (non-attack) cybersecurity telemetry data."""
    events = []
    users = [f"EMP_{i:03d}" for i in range(1, 51)]

    for _ in range(num_events):
        event_type = random.choice(CYBER_EVENT_TYPES)
        severity = random.choices(
            THREAT_SEVERITIES,
            weights=[40, 30, 20, 8, 2],
            k=1
        )[0]

        events.append({
            "timestamp": start_time + timedelta(minutes=random.randint(0, 2880)),
            "event_type": event_type,
            "source": random.choice(["firewall", "ids", "endpoint_agent", "email_gateway",
                                     "identity_provider", "dlp_system", "waf", "siem"]),
            "user": random.choice(users),
            "severity": severity,
            "details": f"Normal {event_type.replace('_', ' ')} event logged",
            "attack_scenario": None,
            "phase": None,
            "attacker_ip": f"10.0.{random.randint(1,10)}.{random.randint(1,254)}"
        })

    return events


def generate_normal_transactions(start_time, num_transactions=300):
    """Generate normal (non-fraudulent) transaction data."""
    transactions = []
    accounts = [f"ACC_{i:05d}" for i in range(1, 101)]
    users = [f"CUST_{i:04d}" for i in range(1, 101)]

    for _ in range(num_transactions):
        txn_type = random.choice(TRANSACTION_TYPES)
        amount = random.randint(500, 2_00_000)

        transactions.append({
            "timestamp": start_time + timedelta(minutes=random.randint(0, 2880)),
            "transaction_type": txn_type,
            "account": random.choice(accounts),
            "user": random.choice(users),
            "amount": amount,
            "beneficiary": f"Ben_{random.choice(['Sharma', 'Verma', 'Gupta', 'Joshi', 'Reddy'])}",
            "beneficiary_bank": random.choice(["SBI", "HDFC", "ICICI", "PNB", "BOI"]),
            "is_fraudulent": False,
            "attack_scenario": None,
            "details": f"Normal {txn_type} transaction"
        })

    return transactions


def generate_full_dataset():
    """
    Generate complete dataset with both normal + attack scenario data.
    Returns: cyber_events (DataFrame), transactions (DataFrame)
    """
    base_time = datetime(2026, 7, 10, 8, 0, 0)  # Morning of July 10, 2026

    all_cyber_events = []
    all_transactions = []

    # 1. Normal background traffic
    all_cyber_events.extend(generate_normal_cyber_events(base_time, 500))
    all_transactions.extend(generate_normal_transactions(base_time, 300))

    # 2. Attack Scenario 1: Credential Compromise → Fraud
    emp1 = "EMP_012"
    acc1 = "ACC_00045"
    cyber, txn = AttackScenarios.credential_compromise_fraud(
        base_time + timedelta(hours=2), emp1, acc1
    )
    all_cyber_events.extend(cyber)
    all_transactions.extend(txn)

    # 3. Attack Scenario 2: Insider Smurfing
    emp2 = "EMP_028"
    acc2 = "ACC_00078"
    cyber, txn = AttackScenarios.insider_smurfing(
        base_time + timedelta(hours=4), emp2, acc2
    )
    all_cyber_events.extend(cyber)
    all_transactions.extend(txn)

    # 4. Attack Scenario 3: DDoS Distraction
    cyber, txn = AttackScenarios.ddos_distraction(
        base_time + timedelta(hours=6), "Pune-Camp"
    )
    all_cyber_events.extend(cyber)
    all_transactions.extend(txn)

    # 5. Attack Scenario 4: HNDL (Harvest Now, Decrypt Later)
    cyber, txn = AttackScenarios.harvest_now_decrypt_later(
        base_time + timedelta(hours=8), "Core Banking System"
    )
    all_cyber_events.extend(cyber)
    all_transactions.extend(txn)

    # Convert to DataFrames
    cyber_df = pd.DataFrame(all_cyber_events)
    txn_df = pd.DataFrame(all_transactions)

    # Sort by timestamp
    cyber_df = cyber_df.sort_values("timestamp").reset_index(drop=True)
    txn_df = txn_df.sort_values("timestamp").reset_index(drop=True)

    return cyber_df, txn_df


if __name__ == "__main__":
    cyber_df, txn_df = generate_full_dataset()
    print(f"Cyber Events: {len(cyber_df)} rows")
    print(f"Transactions: {len(txn_df)} rows")
    print(f"\nAttack Scenarios Embedded:")
    for scenario in cyber_df["attack_scenario"].dropna().unique():
        count = len(cyber_df[cyber_df["attack_scenario"] == scenario])
        print(f"  - {scenario}: {count} cyber events")
    for scenario in txn_df["attack_scenario"].dropna().unique():
        count = len(txn_df[txn_df["attack_scenario"] == scenario])
        fraud_amt = txn_df[txn_df["attack_scenario"] == scenario]["amount"].sum()
        print(f"  - {scenario}: {count} transactions (₹{fraud_amt:,.0f} fraudulent)")
