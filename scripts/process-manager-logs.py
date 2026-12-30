
#!/usr/bin/env python3

import json
import os
import tempfile
from pathlib import Path
from datetime import datetime

BASE_DIR = Path("/opt/wazuh-monitor/data/operational-logs/manager")
OUTPUT_DIR = BASE_DIR / "processed"


def main():
    OUTPUT_DIR.mkdir(mode=0o750, parents=True, exist_ok=True)

    raw_files = sorted(BASE_DIR.glob("manager-*.jsonl"))

    if not raw_files:
        print("Nenhum arquivo bruto encontrado.")
        return 0

    temp_files = {}
    counts = {}

    try:
        for raw_file in raw_files:
            with raw_file.open("r", encoding="utf-8") as source:
                for line_number, line in enumerate(source, 1):
                    if not line.strip():
                        continue

                    try:
                        record = json.loads(line)
                        timestamp = record.get("__REALTIME_TIMESTAMP")

                        if timestamp is None:
                            raise ValueError("Timestamp ausente")

                        event_time = datetime.fromtimestamp(
                            int(timestamp) / 1_000_000
                        ).astimezone()

                        event_date = event_time.strftime("%Y-%m-%d")
                        output_name = f"manager-{event_date}.jsonl"

                    except (
                        json.JSONDecodeError,
                        ValueError,
                        TypeError,
                        OverflowError
                    ):
                        output_name = "manager-unclassified.jsonl"

                    if output_name not in temp_files:
                        fd, temp_path = tempfile.mkstemp(
                            prefix=".manager-",
                            suffix=".tmp",
                            dir=OUTPUT_DIR
                        )
                        os.close(fd)

                        temp_files[output_name] = temp_path
                        counts[output_name] = 0

                    temp_path = temp_files[output_name]

                    with open(temp_path, "a", encoding="utf-8") as output:
                        output.write(line)

                    counts[output_name] += 1

        for output_name, temp_path in temp_files.items():
            final_path = OUTPUT_DIR / output_name
            os.chmod(temp_path, 0o640)
            os.replace(temp_path, final_path)

        for existing in OUTPUT_DIR.glob("manager-*.jsonl"):
            if existing.name not in temp_files:
                existing.unlink()

        for filename in sorted(counts):
            print(f"{filename}: {counts[filename]} registros")

        print("Processamento concluído com sucesso.")
        return 0

    finally:
        for temp_path in temp_files.values():
            if os.path.exists(temp_path):
                os.unlink(temp_path)


if __name__ == "__main__":
    raise SystemExit(main())
