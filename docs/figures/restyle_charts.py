"""Generate full-color academic quantitative charts at 300 dpi for report/slides."""
import csv
import json
import statistics as st
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

REPO = Path(__file__).resolve().parents[2]
OUT_DIR = Path(__file__).resolve().parent
plt.rcParams["font.family"] = "DejaVu Sans"
plt.rcParams["axes.unicode_minus"] = False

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


def style_axes(ax):
    ax.set_facecolor("white")
    ax.grid(axis="y", color="#CBD5E1", linestyle="--", linewidth=0.7, alpha=0.25)
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_color("#334155")
    ax.spines["bottom"].set_color("#334155")


def restyle_hinh_3_3():
    stats = json.loads((REPO / "data/processed/data_stats.json").read_text(encoding="utf-8"))
    val = json.loads((REPO / "data/processed/acvp_gcm_validation.json").read_text(encoding="utf-8"))
    iv_dist = {int(k) * 4: int(v) for k, v in stats["nonce_hex_length_distribution"].items()}
    dirs = {"Encrypt": int(stats["direction_counts"]["encrypt"]), "Decrypt": int(stats["direction_counts"]["decrypt"])}
    dec_groups = [g for g in val["groups"] if g.get("direction") == "decrypt"]
    dec_total = sum(int(g["vectors"]) for g in dec_groups)
    inv_total = sum(int(g.get("invalid_tag_rejections", 0)) for g in dec_groups)

    fig, axes = plt.subplots(1, 3, figsize=(8.5, 3.0), dpi=300, facecolor="white")
    panels = [
        (axes[0], ("96-bit", "120-bit"), (iv_dist[96], iv_dist[120]), "Độ dài IV", (BLUE, TEAL)),
        (axes[1], ("Encrypt", "Decrypt"), (dirs["Encrypt"], dirs["Decrypt"]), "Hướng kiểm thử", (BLUE, NAVY)),
        (axes[2], ("Tag lỗi", "Tổng decrypt"), (inv_total, dec_total), "Tag lỗi / decrypt", (CORAL, BLUE)),
    ]
    for ax, labels, vals, xlabel, cols in panels:
        style_axes(ax)
        bars = ax.bar(labels, vals, color=cols, edgecolor="#1E293B", linewidth=0.7, width=0.56)
        ax.set_xlabel(xlabel, fontsize=9, fontweight="bold", color=NAVY)
        ax.set_ylabel("Số vector", fontsize=9)
        ax.set_ylim(0, max(vals) * 1.24)
        ax.tick_params(labelsize=8.5)
        for b, v in zip(bars, vals):
            ax.annotate(
                str(v),
                (b.get_x() + b.get_width() / 2, b.get_height()),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=8.5,
                fontweight="bold",
            )
    fig.tight_layout()
    fig.savefig(OUT_DIR / "hinh_3_3.png", dpi=300, bbox_inches="tight", pad_inches=0.06, facecolor="white")
    plt.close(fig)


def restyle_hinh_3_4():
    with open(REPO / "results/raw/results.csv", newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    by_rs = {}
    for r in rows:
        key = (r["reuse_rate"], r["seed"])
        if key not in by_rs:
            by_rs[key] = 100.0 * float(r["n_pos"]) / float(r["n_events"])
    rates = sorted({k[0] for k in by_rs}, key=float)
    means = [st.mean([by_rs[(rt, s)] for (r2, s) in by_rs if r2 == rt]) for rt in rates]
    stds = [st.pstdev([by_rs[(rt, s)] for (r2, s) in by_rs if r2 == rt]) for rt in rates]

    fig, ax = plt.subplots(figsize=(8.0, 3.1), dpi=300, facecolor="white")
    style_axes(ax)
    bars = ax.bar(
        rates,
        means,
        yerr=stds,
        capsize=3,
        color=[BLUE, AMBER, CORAL],
        edgecolor="#1E293B",
        linewidth=0.7,
        width=0.52,
    )
    ax.set_xlabel("Tỷ lệ tái sử dụng cấu hình (reuse rate)", fontsize=9.5)
    ax.set_ylabel("Tỷ lệ sự kiện dương (%)", fontsize=9.5)
    ax.set_ylim(0, max(m + s for m, s in zip(means, stds)) * 1.25)
    ax.tick_params(labelsize=9)
    for b, m, s in zip(bars, means, stds):
        ax.annotate(
            f"{m:.3f}% ± {s:.3f}%",
            (b.get_x() + b.get_width() / 2, m + s),
            xytext=(0, 4),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=8.5,
            fontweight="bold",
        )
    fig.tight_layout()
    fig.savefig(OUT_DIR / "hinh_3_4.png", dpi=300, bbox_inches="tight", pad_inches=0.06, facecolor="white")
    plt.close(fig)


def restyle_hinh_4_1_to_4_4():
    with open(REPO / "results/raw/results.csv", newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    rate = "0.05"
    agg = defaultdict(lambda: defaultdict(list))
    for r in rows:
        if r["reuse_rate"] == rate:
            lbl = r["detector"].split("_", 1)[0] + (" " + r["params"] if r["params"] else "")
            for m in ("precision", "recall", "false_alarm", "events_per_s", "peak_python_alloc_kib"):
                agg[lbl][m].append(float(r[m]))
    labels = list(agg)
    det_colors = [DETECTOR_COLORS.get(l, BLUE) for l in labels]

    # 4.1 Quality
    fig, ax = plt.subplots(figsize=(9.8, 3.8), dpi=300, facecolor="white")
    style_axes(ax)
    w = 0.26
    series_cfg = [
        ("precision", "Precision", NAVY),
        ("recall", "Recall", TEAL),
        ("false_alarm", "False Alarm", CORAL),
    ]
    for i, (m, legend_lbl, col) in enumerate(series_cfg):
        ax.bar(
            [x + (i - 1) * w for x in range(len(labels))],
            [st.mean(agg[l][m]) for l in labels],
            w,
            yerr=[st.pstdev(agg[l][m]) for l in labels],
            capsize=2,
            color=col,
            edgecolor="#1E293B",
            linewidth=0.5,
            label=legend_lbl,
        )
    ax.set_xticks(range(len(labels)))
    ax.set_xticklabels(labels, rotation=30, ha="right", fontsize=8.5)
    ax.set_ylim(0, 1.12)
    ax.set_ylabel("Giá trị thước đo", fontsize=9.5)
    ax.legend(frameon=True, facecolor="white", edgecolor="#CBD5E1", fontsize=8.5, ncol=3, loc="upper right")
    fig.tight_layout()
    fig.savefig(OUT_DIR / "hinh_4_1.png", dpi=300, bbox_inches="tight", pad_inches=0.06, facecolor="white")
    plt.close(fig)

    # 4.2 False alarm
    fig, ax = plt.subplots(figsize=(9.8, 3.5), dpi=300, facecolor="white")
    style_axes(ax)
    fars = [st.mean(agg[l]["false_alarm"]) for l in labels]
    far_stds = [st.pstdev(agg[l]["false_alarm"]) for l in labels]
    bars = ax.bar(
        labels,
        fars,
        yerr=far_stds,
        capsize=2,
        color=det_colors,
        edgecolor="#1E293B",
        linewidth=0.6,
    )
    ax.set_ylim(0, max(f + s for f, s in zip(fars, far_stds)) * 1.22)
    ax.set_xticks(range(len(labels)))
    ax.set_xticklabels(labels, rotation=30, ha="right", fontsize=8.5)
    ax.set_ylabel("Tỷ lệ cảnh báo nhầm (FAR)", fontsize=9.5)
    for b, v, s in zip(bars, fars, far_stds):
        if v > 0:
            ax.annotate(f"{v:.4f}", (b.get_x() + b.get_width() / 2, v + s), xytext=(0, 3),
                        textcoords="offset points", ha="center", va="bottom", fontsize=7.5)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "hinh_4_2.png", dpi=300, bbox_inches="tight", pad_inches=0.06, facecolor="white")
    plt.close(fig)

    # 4.3 Processing rate
    fig, ax = plt.subplots(figsize=(9.8, 3.5), dpi=300, facecolor="white")
    style_axes(ax)
    speeds = [st.mean(agg[l]["events_per_s"]) for l in labels]
    bars = ax.bar(labels, speeds, color=det_colors, edgecolor="#1E293B", linewidth=0.6)
    ax.set_yscale("log")
    ax.set_ylim(top=max(speeds) * 1.9)
    ax.set_xticks(range(len(labels)))
    ax.set_xticklabels(labels, rotation=30, ha="right", fontsize=8.5)
    ax.set_ylabel("Thông lượng (events/s, log)", fontsize=9.5)
    for b, v in zip(bars, speeds):
        txt = f"{v/1e6:.2f}M" if v >= 1e6 else f"{v/1e3:.0f}K"
        ax.annotate(txt, (b.get_x() + b.get_width() / 2, v), xytext=(0, 3),
                    textcoords="offset points", ha="center", va="bottom", fontsize=7.5)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "hinh_4_3.png", dpi=300, bbox_inches="tight", pad_inches=0.06, facecolor="white")
    plt.close(fig)

    # 4.4 Peak memory
    fig, ax = plt.subplots(figsize=(9.8, 3.5), dpi=300, facecolor="white")
    style_axes(ax)
    mems = [st.mean(agg[l]["peak_python_alloc_kib"]) for l in labels]
    mem_stds = [st.pstdev(agg[l]["peak_python_alloc_kib"]) for l in labels]
    bars = ax.bar(
        labels,
        mems,
        yerr=mem_stds,
        capsize=2,
        color=det_colors,
        edgecolor="#1E293B",
        linewidth=0.6,
    )
    ax.set_ylim(0, max(m + s for m, s in zip(mems, mem_stds)) * 1.18)
    ax.set_xticks(range(len(labels)))
    ax.set_xticklabels(labels, rotation=30, ha="right", fontsize=8.5)
    ax.set_ylabel("Đỉnh cấp phát Python (KiB)", fontsize=9.5)
    for b, v, s in zip(bars, mems, mem_stds):
        ax.annotate(f"{v:.0f}", (b.get_x() + b.get_width() / 2, v + s), xytext=(0, 3),
                    textcoords="offset points", ha="center", va="bottom", fontsize=7.5)
    fig.tight_layout()
    fig.savefig(OUT_DIR / "hinh_4_4.png", dpi=300, bbox_inches="tight", pad_inches=0.06, facecolor="white")
    plt.close(fig)


def restyle_hinh_4_5():
    with open(REPO / "results/raw/results.csv", newline="", encoding="utf-8") as f:
        res_rows = list(csv.DictReader(f))
    with open(REPO / "results/raw/errors_by_scenario.csv", newline="", encoding="utf-8") as f:
        err_rows = list(csv.DictReader(f))

    det_order = []
    for r in res_rows:
        d = r["detector"] + (" " + r["params"] if r["params"] else "")
        if d not in det_order:
            det_order.append(d)
    rates = sorted({r["reuse_rate"] for r in res_rows}, key=float)
    scenarios = ["case_variant", "clean", "cross_key", "reuse_far"]
    seeds = {r["seed"] for r in res_rows}
    n_seeds = len(seeds)

    counts = defaultdict(lambda: [0, 0])
    for r in err_rows:
        d = r["detector"] + (" " + r["params"] if r["params"] else "")
        k = (r["reuse_rate"], d, r["scenario"])
        if r["kind"] == "FP":
            counts[k][0] += int(r["count"])
        elif r["kind"] == "FN":
            counts[k][1] += int(r["count"])

    fig, axes = plt.subplots(1, len(rates), figsize=(11.5, 4.6), dpi=300, facecolor="white", sharey=True)
    vmax = max(
        (counts[(rt, d, s)][0] + counts[(rt, d, s)][1]) / n_seeds
        for rt in rates for d in det_order for s in scenarios
    )
    im = None
    for idx, (ax, rt) in enumerate(zip(axes, rates)):
        mat = [
            [(counts[(rt, d, s)][0] + counts[(rt, d, s)][1]) / n_seeds for s in scenarios]
            for d in det_order
        ]
        im = ax.imshow(mat, cmap="YlOrRd", vmin=0, vmax=vmax, aspect="auto")
        ax.set_title(f"Reuse rate {rt}", fontsize=9.5, fontweight="bold", color=NAVY)
        ax.set_xticks(range(len(scenarios)))
        ax.set_xticklabels([s.replace("_", " ") for s in scenarios], rotation=30, ha="right", fontsize=8)
        if idx == 0:
            ax.set_yticks(range(len(det_order)))
            ax.set_yticklabels([d.replace("_", " ") for d in det_order], fontsize=8)
        for ri, d in enumerate(det_order):
            for ci, s in enumerate(scenarios):
                fp_m = counts[(rt, d, s)][0] / n_seeds
                fn_m = counts[(rt, d, s)][1] / n_seeds
                val = fp_m + fn_m
                txt_col = "white" if val > vmax * 0.55 else "#111827"
                fmt_fp = f"{fp_m:.1f}".rstrip("0").rstrip(".")
                fmt_fn = f"{fn_m:.1f}".rstrip("0").rstrip(".")
                ax.text(ci, ri, f"{fmt_fp}/{fmt_fn}", ha="center", va="center", color=txt_col, fontsize=7.2)

    cbar = fig.colorbar(im, ax=axes.ravel().tolist(), shrink=0.85, pad=0.02)
    cbar.set_label("Trung bình lỗi / seed", fontsize=9)
    fig.savefig(OUT_DIR / "hinh_4_5.png", dpi=300, bbox_inches="tight", pad_inches=0.06, facecolor="white")
    plt.close(fig)


if __name__ == "__main__":
    restyle_hinh_3_3()
    restyle_hinh_3_4()
    restyle_hinh_4_1_to_4_4()
    restyle_hinh_4_5()
    print("Generated full-color 300 DPI charts: hinh_3_3.png, hinh_3_4.png, hinh_4_1.png..hinh_4_5.png")
