import json
from detection.detector import detect_attacks

def load_logs(file_path):
    try:
        with open(file_path, "r") as f:
            return json.load(f)
    except Exception as e:
        print(f"Error loading logs: {e}")
        return []

def print_report(results):
    print("\n=== Incident Report ===")

    if not results:
        print("No data to analyze.")
        return

    for idx, res in enumerate(results, start=1):
        print(f"\n--- Attack {idx} ---")
        for key, value in res.items():
            print(f"{key}: {value}")

def main():
    logs = load_logs("logs/sample_logs.json")

    if not logs:
        print("No logs found. Exiting...")
        return

    results = detect_attacks(logs)
    print_report(results)

if __name__ == "__main__":
    main()