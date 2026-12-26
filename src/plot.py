import csv
import json
import statistics as st
import sys
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

# Consistent academic palette
NAVY = "#1B365D"
TEAL = "#008080"
BLUE = "#2B6CB0"
AMBER_LIGHT = "#F7CB73"
AMBER = "#E69F00"
AMBER_DARK = "#B37700"
PURPLE_LIGHT = "#B59CE6"
PURPLE_MID = "#8C67D3"
PURPLE = "#6F42C1"
CORAL = "#D9534F"

DETECTOR_COLORS = {
    "B0": CORAL,
    "B1": BLUE,
    "V1": NAVY,
    "V2": TEAL,
    "V3 bpi=4": AMBER_LIGHT,
    "V3 bpi=8": AMBER,
    "V3 bpi=16": AMBER_DARK,
    "V4 W=100": PURPLE_LIGHT,
    "V4 W=1000": PURPLE_MID,
    "V4 W=10000": PURPLE,
}

plt.rcParams["font.family"] = "DejaVu Sans"
plt.rcParams["axes.unicode_minus"] = False


def _style_axes(ax):
    ax.set_facecolor("white")
    ax.grid(axis="y", color="#CBD5E1", linestyle="--", linewidth=0.7, alpha=0.25)
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_color("#334155")
    ax.spines["bottom"].set_color("#334155")


def _detector_colors(labels):
    return [DETECTOR_COLORS.get(label, BLUE) for label in labels]


def plot_experiment_results(rate=None):
    with open("results/raw/results.csv", newline="", encoding="utf-8") as results_file:
        rows = list(csv.DictReader(results_file))
    if not rows:
        raise ValueError("results/raw/results.csv contains no experiment rows")
    if rate is None:
        rate = max((row["reuse_rate"] for row in rows), key=float)

    aggregated = defaultdict(lambda: defaultdict(list))
    for row in rows:
        if row["reuse_rate"] == rate:
            label = row["detector"].split("_", 1)[0] + (
                " " + row["params"] if row["params"] else ""
            )
            for metric in (
                "precision",
                "recall",
                "false_alarm",
                "events_per_s",
                "peak_python_alloc_kib",
            ):
                aggregated[label][metric].append(float(row[metric]))
    if not aggregated:
        raise ValueError(f"No experiment rows found for reuse_rate={rate}")
    labels = list(aggregated)
    det_colors = _detector_colors(labels)

    # 1. Quality metrics (Precision, Recall, False Alarm)
    fig, ax = plt.subplots(figsize=(10.5, 4.3), dpi=300, facecolor="white")
    _style_axes(ax)
    width = 0.27
    metric_styles = (
        ("precision", "Precision", NAVY),
        ("recall", "Recall", TEAL),
        ("false_alarm", "False Alarm Rate", CORAL),
    )
    for i, (metric, legend_label, color) in enumerate(metric_styles):
        means = [st.mean(aggregated[label][metric]) for label in labels]
        stds = [st.pstdev(aggregated[label][metric]) for label in labels]
        ax.bar(
            [x + (i - 1) * width for x in range(len(labels))],
            means,
            width,
            yerr=stds,
            label=legend_label,
            color=color,
            edgecolor="#1E293B",
            linewidth=0.5,
            capsize=2,
        )
    ax.set_xticks(range(len(labels)))
    ax.set_xticklabels(labels, rotation=30, ha="right", fontsize=8.5)
    ax.set_ylim(0, 1.12)
    ax.set_ylabel("Score", fontsize=9.5)
    ax.set_title(
        f"Quality metrics across detectors (reuse_rate={rate})",
        fontsize=11,
        fontweight="bold",
        color=NAVY,
    )
    ax.legend(frameon=True, facecolor="white", edgecolor="#CBD5E1", fontsize=8.5, ncol=3, loc="upper right")
    fig.tight_layout()
    fig.savefig("results/fig_quality.png", dpi=300, facecolor="white")
    plt.close(fig)

    # 2. Processing rate
    fig, ax = plt.subplots(figsize=(10.5, 4.2), dpi=300, facecolor="white")
    _style_axes(ax)
    speeds = [st.mean(aggregated[label]["events_per_s"]) for label in labels]
    bars = ax.bar(labels, speeds, color=det_colors, edgecolor="#1E293B", linewidth=0.6)
    ax.set_yscale("log")
    ax.set_ylim(top=max(speeds) * 1.9)
    ax.set_ylabel("Processing rate (events/s, log)", fontsize=9.5)
    ax.set_xticks(range(len(labels)))
    ax.set_xticklabels(labels, rotation=30, ha="right", fontsize=8.5)
    ax.set_title(
        f"Processing throughput by detector (reuse_rate={rate})",
        fontsize=11,
        fontweight="bold",
        color=NAVY,
    )
    for bar, val in zip(bars, speeds):
        label_txt = f"{val/1e6:.2f}M" if val >= 1e6 else f"{val/1e3:.0f}K"
        ax.annotate(
            label_txt,
            (bar.get_x() + bar.get_width() / 2, bar.get_height()),
            xytext=(0, 3),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=7.5,
            color="#1E293B",
        )
    fig.tight_layout()
    fig.savefig("results/fig_speed.png", dpi=300, facecolor="white")
    plt.close(fig)

    # 3. Peak memory
    fig, ax = plt.subplots(figsize=(10.5, 4.2), dpi=300, facecolor="white")
    _style_axes(ax)
    mems = [st.mean(aggregated[label]["peak_python_alloc_kib"]) for label in labels]
    mem_stds = [st.pstdev(aggregated[label]["peak_python_alloc_kib"]) for label in labels]
    bars = ax.bar(
        labels,
        mems,
        yerr=mem_stds,
        color=det_colors,
        edgecolor="#1E293B",
        linewidth=0.6,
        capsize=2,
    )
    ax.set_ylim(0, max(m + s for m, s in zip(mems, mem_stds)) * 1.18)
    ax.set_ylabel("Peak traced Python allocations (KiB)", fontsize=9.5)
    ax.set_xticks(range(len(labels)))
    ax.set_xticklabels(labels, rotation=30, ha="right", fontsize=8.5)
    ax.set_title(
        "Peak traced Python allocations (native SQLite/C buffers excluded)",
        fontsize=11,
        fontweight="bold",
        color=NAVY,
    )
    for bar, val, std in zip(bars, mems, mem_stds):
        ax.annotate(
            f"{val:.0f}",
            (bar.get_x() + bar.get_width() / 2, val + std),
            xytext=(0, 3),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=7.5,
            color="#1E293B",
        )
    fig.tight_layout()
    fig.savefig("results/fig_memory.png", dpi=300, facecolor="white")
    plt.close(fig)

    # 4. False alarm rate
    fig, ax = plt.subplots(figsize=(10.5, 4.2), dpi=300, facecolor="white")
    _style_axes(ax)
    fars = [st.mean(aggregated[label]["false_alarm"]) for label in labels]
    far_stds = [st.pstdev(aggregated[label]["false_alarm"]) for label in labels]
    bars = ax.bar(
        labels,
        fars,
        yerr=far_stds,
        color=det_colors,
        edgecolor="#1E293B",
        linewidth=0.6,
        capsize=2,
    )
    ax.set_ylim(0, max(f + s for f, s in zip(fars, far_stds)) * 1.22)
    ax.set_ylabel("False alarm rate (FAR)", fontsize=9.5)
    ax.set_xticks(range(len(labels)))
    ax.set_xticklabels(labels, rotation=30, ha="right", fontsize=8.5)
    ax.set_title(
        f"False alarm rate across detectors (reuse_rate={rate})",
        fontsize=11,
        fontweight="bold",
        color=NAVY,
    )
    for bar, val, std in zip(bars, fars, far_stds):
        if val > 0:
            ax.annotate(
                f"{val:.4f}",
                (bar.get_x() + bar.get_width() / 2, val + std),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=7.5,
                color="#1E293B",
            )
    fig.tight_layout()
    fig.savefig("results/fig_false_alarm.png", dpi=300, facecolor="white")
    plt.close(fig)

    print(
        "Done (300 DPI full-color). See results/fig_quality.png, results/fig_false_alarm.png, "
        "results/fig_speed.png, and results/fig_memory.png"
    )


def plot_gcm_acvp_distribution(
    stats_path=Path("data/processed/data_stats.json"),
    validation_path=Path("data/processed/acvp_gcm_validation.json"),
    output_path=Path("docs/figures/hinh_2_2_gcm_subset.png"),
):
    with open(stats_path, encoding="utf-8") as stats_file:
        stats = json.load(stats_file)
    with open(validation_path, encoding="utf-8") as validation_file:
        validation = json.load(validation_file)

    if stats.get("algorithm") != "AES-GCM":
        raise ValueError("The data statistics are not for AES-GCM")
    if validation.get("algorithm") != "AES-GCM":
        raise ValueError("The validation results are not for AES-GCM")

    vector_total = int(stats["vector_records_read"])
    iv_distribution = {
        int(hex_length) * 4: int(count)
        for hex_length, count in stats["nonce_hex_length_distribution"].items()
    }
    if set(iv_distribution) != {96, 120}:
        raise ValueError(
            f"Expected 96-bit and 120-bit IV categories, got {iv_distribution}"
        )
    if sum(iv_distribution.values()) != vector_total:
        raise ValueError("IV distribution does not sum to the vector total")

    direction_counts = stats["direction_counts"]
    directions = {
        "Encrypt": int(direction_counts["encrypt"]),
        "Decrypt": int(direction_counts["decrypt"]),
    }
    if sum(directions.values()) != vector_total:
        raise ValueError("Direction counts do not sum to the vector total")

    decrypt_groups = [
        group
        for group in validation["groups"]
        if group.get("direction") == "decrypt"
    ]
    decrypt_total = sum(int(group["vectors"]) for group in decrypt_groups)
    invalid_tag_total = sum(
        int(group.get("invalid_tag_rejections", 0))
        for group in decrypt_groups
    )
    if not decrypt_groups or decrypt_total == 0:
        raise ValueError("Validation results contain no decrypt vectors")
    if decrypt_total != directions["Decrypt"]:
        raise ValueError(
            "Decrypt vector count differs between the two ACVP reports"
        )
    if invalid_tag_total > decrypt_total:
        raise ValueError("Invalid-tag count exceeds the decrypt vector count")

    fig, axes = plt.subplots(1, 3, figsize=(8.5, 3.2), dpi=300, facecolor="white")
    fig.suptitle(
        f"Distribution of {vector_total} AES-GCM vectors from NIST ACVP",
        fontsize=11.5,
        fontweight="bold",
        color=NAVY,
    )

    panels = (
        (
            axes[0],
            ("96-bit", "120-bit"),
            (iv_distribution[96], iv_distribution[120]),
            "IV length",
            "Vectors",
            (BLUE, TEAL),
        ),
        (
            axes[1],
            tuple(directions),
            tuple(directions.values()),
            "Test direction",
            "Vectors",
            (BLUE, NAVY),
        ),
        (
            axes[2],
            ("Invalid tag", "All decrypt"),
            (invalid_tag_total, decrypt_total),
            "Invalid-tag / decrypt",
            "Vectors",
            (CORAL, BLUE),
        ),
    )
    for ax, labels, values, title, ylabel, colors in panels:
        _style_axes(ax)
        bars = ax.bar(labels, values, color=colors, edgecolor="#1E293B", linewidth=0.6, width=0.58)
        ax.set_title(title, fontsize=9.5, fontweight="bold", color=NAVY)
        ax.set_ylabel(ylabel, fontsize=9)
        ax.set_ylim(0, max(values) * 1.22 if max(values) else 1)
        ax.tick_params(labelsize=8.5)
        for bar, value in zip(bars, values):
            ax.annotate(
                str(value),
                (bar.get_x() + bar.get_width() / 2, bar.get_height()),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=8.5,
                fontweight="bold",
            )

    fig.tight_layout(rect=(0, 0, 1, 0.90))
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, dpi=300, facecolor="white")
    plt.close(fig)
    print(
        f"Saved {output_path} at 300 DPI ({vector_total} AES-GCM vectors; "
        f"IV={iv_distribution}; directions={directions}; "
        f"invalid-tag={invalid_tag_total}/{decrypt_total})"
    )
    return output_path


def plot_class_imbalance(
    results_path=Path("results/raw/results.csv"),
    output_path=Path("docs/figures/hinh_2_3_class_imbalance.png"),
):
    with open(results_path, newline="", encoding="utf-8") as results_file:
        rows = list(csv.DictReader(results_file))
    if not rows:
        raise ValueError(f"{results_path} contains no experiment rows")

    counts_by_rate_seed = {}
    for row in rows:
        key = (row["reuse_rate"], row["seed"])
        counts = (int(row["n_pos"]), int(row["n_events"]))
        if counts[1] <= 0 or not 0 <= counts[0] <= counts[1]:
            raise ValueError(f"Invalid class counts for rate/seed {key}")
        if key in counts_by_rate_seed and counts_by_rate_seed[key] != counts:
            raise ValueError(f"Inconsistent class counts for rate/seed {key}")
        counts_by_rate_seed[key] = counts

    rates = sorted({rate for rate, _ in counts_by_rate_seed}, key=float)
    means = []
    standard_deviations = []
    annotations = []
    for rate in rates:
        positive_rates = [
            positive / total
            for (row_rate, _), (positive, total) in counts_by_rate_seed.items()
            if row_rate == rate
        ]
        if len(positive_rates) < 2:
            raise ValueError(f"Need at least two seeds for reuse_rate={rate}")
        mean = st.mean(positive_rates)
        standard_deviation = st.pstdev(positive_rates)
        means.append(mean * 100)
        standard_deviations.append(standard_deviation * 100)
        annotations.append(
            f"{mean * 100:.3f}% ± {standard_deviation * 100:.3f}%"
        )

    fig, ax = plt.subplots(figsize=(8.0, 3.2), dpi=300, facecolor="white")
    _style_axes(ax)
    positions = list(range(len(rates)))
    bars = ax.bar(
        positions,
        means,
        yerr=standard_deviations,
        capsize=3,
        color=(BLUE, AMBER, CORAL)[: len(rates)],
        edgecolor="#1E293B",
        linewidth=0.6,
        width=0.52,
    )
    ax.set_xticks(positions, [f"{float(rate):g}" for rate in rates])
    ax.set_xlabel("Configured reuse rate", fontsize=9.5)
    ax.set_ylabel("Positive test events (%)", fontsize=9.5)
    ax.set_title(
        "Test-set class imbalance across reuse rates",
        fontsize=11,
        fontweight="bold",
        color=NAVY,
    )
    ax.set_ylim(bottom=0, top=max(means) * 1.28)
    for bar, std, label in zip(bars, standard_deviations, annotations):
        ax.annotate(
            label,
            (bar.get_x() + bar.get_width() / 2, bar.get_height() + std),
            xytext=(0, 4),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=8.0,
            fontweight="bold",
        )
    fig.tight_layout()
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, dpi=300, facecolor="white")
    plt.close(fig)
    print(f"Saved {output_path} at 300 DPI (rates={rates}; seeds aggregated by rate)")
    return output_path


def plot_errors_by_scenario(
    errors_path=Path("results/raw/errors_by_scenario.csv"),
    results_path=Path("results/raw/results.csv"),
    output_path=Path("docs/figures/hinh_4_5_error_by_scenario.png"),
):
    with open(results_path, newline="", encoding="utf-8") as results_file:
        result_rows = list(csv.DictReader(results_file))
    with open(errors_path, newline="", encoding="utf-8") as errors_file:
        error_rows = list(csv.DictReader(errors_file))
    if not result_rows or not error_rows:
        raise ValueError("Result and error-by-scenario files must be non-empty")

    runs_by_rate = defaultdict(set)
    detectors_by_rate = defaultdict(set)
    for row in result_rows:
        runs_by_rate[row["reuse_rate"]].add(row["seed"])
        detectors_by_rate[row["reuse_rate"]].add(row["detector"])

    scenarios = sorted({row["scenario"] for row in error_rows})
    counts = defaultdict(int)
    valid_runs = {
        (rate, seed, detector)
        for rate in runs_by_rate
        for seed in runs_by_rate[rate]
        for detector in detectors_by_rate[rate]
    }
    for row in error_rows:
        run = (row["reuse_rate"], row["seed"], row["detector"])
        if run not in valid_runs:
            raise ValueError(f"Error row has no matching result run: {run}")
        if row["kind"] not in {"FP", "FN"}:
            raise ValueError(f"Unexpected error kind: {row['kind']}")
        key = (
            row["reuse_rate"],
            row["seed"],
            row["detector"],
            row["scenario"],
            row["kind"],
        )
        counts[key] += int(row["count"])

    rates = sorted(runs_by_rate, key=float)
    detectors = sorted(set().union(*(detectors_by_rate[rate] for rate in rates)))

    def compact_number(value):
        return str(int(value)) if value.is_integer() else f"{value:.1f}"

    fig, axes = plt.subplots(
        1, len(rates), figsize=(11.5, 4.6), dpi=300, sharey=True, facecolor="white"
    )
    if len(rates) == 1:
        axes = [axes]
    matrices = []
    labels = []
    for rate in rates:
        rate_values = []
        rate_labels = []
        seeds = sorted(runs_by_rate[rate], key=int)
        for detector in detectors:
            value_row = []
            label_row = []
            for scenario in scenarios:
                means = {
                    kind: st.mean(
                        counts[(rate, seed, detector, scenario, kind)]
                        for seed in seeds
                    )
                    for kind in ("FP", "FN")
                }
                value_row.append(means["FP"] + means["FN"])
                label_row.append(
                    f"{compact_number(means['FP'])}/{compact_number(means['FN'])}"
                )
            rate_values.append(value_row)
            rate_labels.append(label_row)
        matrices.append(rate_values)
        labels.append(rate_labels)

    color_max = max(max(max(row) for row in matrix) for matrix in matrices)
    image = None
    for index, (ax, rate, matrix, annotation_matrix) in enumerate(
        zip(axes, rates, matrices, labels)
    ):
        image = ax.imshow(
            matrix,
            aspect="auto",
            cmap="YlOrRd",
            vmin=0,
            vmax=color_max or 1,
        )
        ax.set_title(f"Reuse rate {float(rate):g}", fontsize=9.5, fontweight="bold", color=NAVY)
        ax.set_xticks(
            range(len(scenarios)),
            [scenario.replace("_", " ") for scenario in scenarios],
            rotation=28,
            ha="right",
            rotation_mode="anchor",
            fontsize=8,
        )
        ax.set_yticks(range(len(detectors)))
        if index == 0:
            ax.set_yticklabels(
                [name.replace("_", " ") for name in detectors], fontsize=8
            )
            ax.set_ylabel("Detector", fontsize=9.5)
        else:
            ax.tick_params(labelleft=False)
        ax.set_xticks(
            [i - 0.5 for i in range(len(scenarios) + 1)], minor=True
        )
        ax.set_yticks(
            [i - 0.5 for i in range(len(detectors) + 1)], minor=True
        )
        ax.grid(which="minor", color="white", linewidth=1)
        ax.tick_params(which="minor", bottom=False, left=False)
        for row_index, annotation_row in enumerate(annotation_matrix):
            for column_index, label in enumerate(annotation_row):
                val = matrix[row_index][column_index]
                txt_col = "white" if val > (color_max or 1) * 0.55 else "#111827"
                ax.text(
                    column_index,
                    row_index,
                    label,
                    ha="center",
                    va="center",
                    fontsize=7.2,
                    color=txt_col,
                )
    fig.suptitle(
        "Mean false positives / false negatives by detector and scenario",
        fontsize=11.5,
        fontweight="bold",
        color=NAVY,
    )
    cbar = fig.colorbar(image, ax=axes.ravel().tolist(), shrink=0.85, pad=0.02)
    cbar.set_label("Mean total errors per seed", fontsize=9)
    fig.text(
        0.5,
        0.015,
        "Cell label: mean FP / mean FN per seed; source omits zero-count scenarios.",
        ha="center",
        fontsize=8,
        color="#475569",
    )
    fig.subplots_adjust(
        left=0.18,
        right=0.86,
        bottom=0.22,
        top=0.84,
        wspace=0.12,
    )
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, dpi=300, facecolor="white")
    plt.close(fig)
    print(
        f"Saved {output_path} at 300 DPI (rates={rates}; "
        f"detectors={len(detectors)}; scenarios={scenarios})"
    )
    return output_path


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--gcm-acvp":
        plot_gcm_acvp_distribution()
    elif len(sys.argv) > 1 and sys.argv[1] == "--class-imbalance":
        plot_class_imbalance()
    elif len(sys.argv) > 1 and sys.argv[1] == "--error-by-scenario":
        plot_errors_by_scenario()
    else:
        plot_experiment_results(sys.argv[1] if len(sys.argv) > 1 else None)
