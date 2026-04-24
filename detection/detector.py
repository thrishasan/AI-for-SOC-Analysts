

from detection.memory import load_incident_memory, get_recommended_response

memory = load_incident_memory()

from detection.knowledge_graph import load_attack_graph, get_attack_impact
graph = load_attack_graph()

def get_risk_level(attack_type):
    if attack_type == "Brute Force":
        return "Medium"
    elif attack_type == "Suspicious File Execution":
        return "High"
    elif attack_type == "Port Scanning":
        return "Low"
    return "Unknown"


def get_risk_score(attack_type, details):
    if attack_type == "Brute Force":
        attempts = details
        return min(100, 40 + attempts * 5)

    elif attack_type == "Port Scanning":
        num_ports = details
        return min(100, 20 + num_ports * 5)

    elif attack_type == "Suspicious File Execution":
        file = details
        if "unknown" in file:
            return 90
        elif file.endswith(".exe"):
            return 85
        return 70

    return 0


def detect_attacks(logs):
    results = []

    # --- Brute Force ---
    failed_attempts = {}
    for log in logs:
        if log["event"] == "login_failed":
            ip = log["ip"]
            failed_attempts[ip] = failed_attempts.get(ip, 0) + 1

    for ip, count in failed_attempts.items():
        if count >= 5:
            attack_type = "Brute Force"
            results.append({
                "attack": attack_type,
                "ip": ip,
                "details": f"{count} failed logins",
                "risk": get_risk_level(attack_type),
                "risk_score": get_risk_score(attack_type, count),  # ✅ correct
                "impact": get_attack_impact(attack_type, graph),
                "response": get_recommended_response(attack_type, memory)
            })

    # --- Suspicious File ---
    for log in logs:
        if log["event"] == "file_executed":
            file = log["file"]
            if "unknown" in file or file.endswith(".exe"):
                attack_type = "Suspicious File Execution"
                results.append({
                    "attack": attack_type,
                    "ip": log["ip"],
                    "details": file,
                    "risk": get_risk_level(attack_type),
                    "risk_score": get_risk_score(attack_type, file),  # ✅ FIXED
                    "impact": get_attack_impact(attack_type, graph),
                    "response": get_recommended_response(attack_type, memory)
                })

    # --- Port Scanning ---
    port_activity = {}
    for log in logs:
        if log["event"] == "connection_attempt":
            ip = log["ip"]
            port_activity.setdefault(ip, set()).add(log["port"])

    for ip, ports in port_activity.items():
        if len(ports) >= 4:
            attack_type = "Port Scanning"
            results.append({
                "attack": attack_type,
                "ip": ip,
                "details": f"Ports scanned: {list(ports)}",
                "risk": get_risk_level(attack_type),
                "risk_score": get_risk_score(attack_type, len(ports)),  # ✅ FIXED
               "impact": get_attack_impact(attack_type, graph),
                "response": get_recommended_response(attack_type, memory)
            })

    return results if results else [{"attack": "No attack detected"}]