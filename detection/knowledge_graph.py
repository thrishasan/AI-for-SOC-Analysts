import json

def load_attack_graph():
    with open("data/attack_graph.json") as f:
        return json.load(f)

def get_attack_impact(attack_type, graph):
    if attack_type in graph:
        return graph[attack_type]["impact"]
    return ["Unknown"]