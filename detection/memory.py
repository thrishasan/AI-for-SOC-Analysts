import json

def load_incident_memory():
    with open("data/incidents.json") as f:
        return json.load(f)

def get_recommended_response(attack_type, memory):
    for incident in memory:
        if incident["attack"] == attack_type:
            return incident["response"]
    return "No recommendation found"