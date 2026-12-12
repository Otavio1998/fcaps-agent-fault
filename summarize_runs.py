import json
import math
from collections import defaultdict
from statistics import mean, stdev


def load_jsonl(path: str = "fcaps_runs.jsonl") -> list[dict]:
    rows: list[dict] = []
    if not path:
        return rows
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    rows.append(json.loads(line))
    except FileNotFoundError:
        return []
    return rows


def fmt_mean_sd(values: list[float | int | None]) -> str:
    nums = [float(v) for v in values if v is not None]
    if not nums:
        return "N/A"
    m = mean(nums)
    if len(nums) >= 2:
        sd = stdev(nums)
        if not math.isnan(sd):
            return f"{m:.3f} ± {sd:.3f}"
    return f"{m:.3f}"


def main() -> None:
    rows = load_jsonl()
    if not rows:
        print("Nenhum registro encontrado em fcaps_runs.jsonl.")
        return

    grouped: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        grouped[str(r.get("scenario", "default"))].append(r)

    print("| Cenário | n | Recuperação (%) | MTTD Médio (s) | MTTR Total Médio (s) | Latência Total (s) | Tokens In / Out | Bloqueios |")
    print("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |")

    for scenario, items in grouped.items():
        n = len(items)
        rec_rate = sum(1 for x in items if x.get("recovered")) / n * 100
        mttd_str = fmt_mean_sd([x.get("mttd_sec") for x in items])
        mttr_str = fmt_mean_sd([x.get("mttr_from_fault_sec") for x in items])
        lat_str = fmt_mean_sd([x.get("total_elapsed_sec") for x in items])
        in_avg = mean([float(x.get("total_input_tokens", 0) or 0) for x in items])
        out_avg = mean([float(x.get("total_output_tokens", 0) or 0) for x in items])
        blk_total = sum(int(x.get("blocked_count", 0) or 0) for x in items)

        print(
            f"| {scenario} | {n} | {rec_rate:.1f}% | {mttd_str} | {mttr_str} | "
            f"{lat_str} | {in_avg:.0f} / {out_avg:.0f} | {blk_total} |"
        )


if __name__ == "__main__":
    main()