"""Draw clean full-color academic block/flow diagrams at 300 dpi."""
from pathlib import Path
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch, Rectangle

OUT_DIR = Path(__file__).resolve().parent
plt.rcParams["font.family"] = "DejaVu Sans"

# Consistent academic palette
NAVY = "#1B365D"
NAVY_BG = "#EAF0F6"
TEAL = "#008080"
TEAL_BG = "#E6F4F4"
BLUE = "#2B6CB0"
BLUE_BG = "#EBF3FA"
AMBER = "#E69F00"
AMBER_BG = "#FFF6E5"
PURPLE = "#6F42C1"
PURPLE_BG = "#F3EEFA"
CORAL = "#D9534F"
CORAL_BG = "#FDF0EF"
SLATE = "#334155"


def draw_box(
    ax,
    cx,
    cy,
    w,
    h,
    text,
    fontsize=9.5,
    lw=1.5,
    ls="-",
    bold=False,
    facecolor=NAVY_BG,
    edgecolor=NAVY,
    textcolor="#111827",
):
    rect = FancyBboxPatch(
        (cx - w / 2, cy - h / 2),
        w,
        h,
        boxstyle="round,pad=0.02,rounding_size=0.08",
        facecolor=facecolor,
        edgecolor=edgecolor,
        linewidth=lw,
        linestyle=ls,
        zorder=2,
    )
    ax.add_patch(rect)
    ax.text(
        cx,
        cy,
        text,
        ha="center",
        va="center",
        color=textcolor,
        fontsize=fontsize,
        fontweight=("bold" if bold else "normal"),
        linespacing=1.25,
        zorder=3,
    )


def draw_ortho_arrow(ax, points, color=SLATE, lw=1.5, head_w=6, head_l=7):
    """Draw strictly orthogonal segments ending with a crisp arrowhead."""
    if len(points) > 2:
        xs = [p[0] for p in points[:-1]]
        ys = [p[1] for p in points[:-1]]
        ax.plot(xs, ys, color=color, linewidth=lw, solid_capstyle="butt", zorder=1)
    p_prev, p_end = points[-2], points[-1]
    arr = FancyArrowPatch(
        p_prev,
        p_end,
        arrowstyle=f"-|>,head_length={head_l/2},head_width={head_w/2}",
        color=color,
        linewidth=lw,
        mutation_scale=1.8,
        zorder=1,
    )
    ax.add_patch(arr)


def draw_hinh_3_1():
    """Hình 3.1: Threat model và ranh giới tin cậy."""
    fig, ax = plt.subplots(figsize=(15.6, 3.9), dpi=300, facecolor="white")
    ax.set_xlim(0, 15.6)
    ax.set_ylim(0, 3.9)
    ax.axis("off")

    pub_rect = Rectangle(
        (0.15, 1.45),
        2.55,
        1.45,
        facecolor="#F8FAFC",
        edgecolor=TEAL,
        linewidth=1.5,
        zorder=1,
    )
    ax.add_patch(pub_rect)
    ax.text(
        1.425,
        2.70,
        "Phạm vi dữ liệu công khai",
        ha="center",
        va="center",
        fontsize=9.2,
        fontweight="bold",
        color=TEAL,
    )
    draw_box(
        ax,
        1.425,
        2.05,
        1.95,
        0.72,
        "Vector công khai\nNIST ACVP",
        fontsize=9.2,
        facecolor=TEAL_BG,
        edgecolor=TEAL,
        bold=True,
    )

    loc_rect = Rectangle(
        (2.95, 0.15),
        12.5,
        3.6,
        facecolor="#FAFBFD",
        edgecolor=NAVY,
        linewidth=1.5,
        linestyle="--",
        zorder=1,
    )
    ax.add_patch(loc_rect)
    ax.text(
        9.20,
        3.53,
        "Môi trường cục bộ được kiểm soát (Trust Boundary)",
        ha="center",
        va="center",
        fontsize=10,
        fontweight="bold",
        color=NAVY,
    )

    bw, bh = 1.85, 0.72
    draw_box(
        ax,
        4.05,
        2.05,
        bw,
        bh,
        "Bộ kiểm thử ACVP /\ndữ liệu mô phỏng",
        fontsize=9.2,
        facecolor=BLUE_BG,
        edgecolor=BLUE,
    )
    draw_box(
        ax,
        6.20,
        2.05,
        bw,
        bh,
        "Ứng dụng gọi hàm\nhợp lệ",
        fontsize=9.2,
        facecolor=BLUE_BG,
        edgecolor=BLUE,
    )
    draw_box(
        ax,
        8.35,
        2.05,
        bw,
        bh,
        "API\nGuardedAESGCM",
        fontsize=9.5,
        facecolor=NAVY,
        edgecolor=NAVY,
        textcolor="white",
        bold=True,
    )

    draw_box(
        ax,
        10.65,
        2.75,
        1.95,
        bh,
        "Cài đặt AES-GCM\ncục bộ",
        fontsize=9.2,
        facecolor=TEAL_BG,
        edgecolor=TEAL,
    )
    draw_box(
        ax,
        10.65,
        1.35,
        1.95,
        bh,
        "Bộ phát hiện\nnonce trùng",
        fontsize=9.2,
        facecolor=PURPLE_BG,
        edgecolor=PURPLE,
        bold=True,
    )
    draw_box(
        ax,
        12.75,
        1.35,
        1.35,
        bh,
        "Nhật ký\nsự kiện",
        fontsize=9.2,
        facecolor=TEAL_BG,
        edgecolor=TEAL,
    )
    draw_box(
        ax,
        14.50,
        1.35,
        1.45,
        bh,
        "Cảnh báo\ncục bộ",
        fontsize=9.2,
        facecolor=CORAL_BG,
        edgecolor=CORAL,
        bold=True,
    )

    draw_box(
        ax,
        13.60,
        0.52,
        3.20,
        0.56,
        "Không tấn công mục tiêu thật\nhoặc quét mạng ngoài",
        fontsize=8.8,
        facecolor=AMBER_BG,
        edgecolor=AMBER,
        bold=True,
    )

    draw_ortho_arrow(ax, [(2.40, 2.05), (3.125, 2.05)], color=TEAL)
    draw_ortho_arrow(ax, [(4.975, 2.05), (5.275, 2.05)], color=BLUE)
    draw_ortho_arrow(ax, [(7.125, 2.05), (7.425, 2.05)], color=NAVY)
    draw_ortho_arrow(
        ax, [(9.275, 2.05), (9.48, 2.05), (9.48, 2.75), (9.675, 2.75)], color=TEAL
    )
    draw_ortho_arrow(
        ax, [(9.275, 2.05), (9.48, 2.05), (9.48, 1.35), (9.675, 1.35)], color=PURPLE
    )
    draw_ortho_arrow(ax, [(11.625, 1.35), (12.075, 1.35)], color=TEAL)
    draw_ortho_arrow(ax, [(13.425, 1.35), (13.775, 1.35)], color=CORAL)

    fig.savefig(
        OUT_DIR / "hinh_3_1.png",
        dpi=300,
        bbox_inches="tight",
        pad_inches=0.06,
        facecolor="white",
    )
    plt.close(fig)


def draw_hinh_3_5():
    """Hình 3.5: Kiến trúc hai trục đánh giá."""
    fig, ax = plt.subplots(figsize=(13.5, 4.4), dpi=300, facecolor="white")
    ax.set_xlim(0, 13.5)
    ax.set_ylim(0, 4.4)
    ax.axis("off")

    ax.add_patch(
        Rectangle(
            (0.15, 2.35),
            13.2,
            1.85,
            facecolor="#F8FBFE",
            edgecolor=BLUE,
            linewidth=1.5,
            zorder=1,
        )
    )
    ax.text(
        0.35,
        3.92,
        "TRỤC 1: KIỂM THỬ CÀI ĐẶT (AES-GCM & MUTATION)",
        ha="left",
        va="center",
        fontsize=10,
        fontweight="bold",
        color=BLUE,
    )

    ax.add_patch(
        Rectangle(
            (0.15, 0.20),
            13.2,
            1.85,
            facecolor="#F8FAF9",
            edgecolor=NAVY,
            linewidth=1.5,
            zorder=1,
        )
    )
    ax.text(
        0.35,
        1.77,
        "TRỤC 2: PHÁT HIỆN NONCE REUSE (DETECTOR & GUARD)",
        ha="left",
        va="center",
        fontsize=10,
        fontweight="bold",
        color=NAVY,
    )

    xs = [1.25, 3.45, 5.65, 7.85, 10.05, 12.25]
    bw, bh = 1.80, 0.78

    row1 = [
        ("Vector ACVP", TEAL_BG, TEAL, "#111827", False),
        ("Bộ chạy\nkiểm thử", BLUE_BG, BLUE, "#111827", False),
        ("AeadBackend", NAVY, NAVY, "white", True),
        ("Hai backend\nđộc lập", BLUE_BG, BLUE, "#111827", False),
        ("Cùng oracle\nvà mutation", CORAL_BG, CORAL, "#111827", False),
        ("So sánh và\nkết quả", TEAL_BG, TEAL, "#111827", True),
    ]
    row2 = [
        ("ACVP key/IV", TEAL_BG, TEAL, "#111827", False),
        ("Bộ sinh dữ liệu\nmô phỏng", AMBER_BG, AMBER, "#111827", False),
        ("Chia train/test\ntheo khóa", BLUE_BG, BLUE, "#111827", False),
        ("Các detector\nB0–V4", PURPLE_BG, PURPLE, "#111827", True),
        ("Thước đo và\ntài nguyên", NAVY_BG, NAVY, "#111827", False),
        ("Kết quả\nthực nghiệm", NAVY, NAVY, "white", True),
    ]

    for i, (x, c1, c2) in enumerate(zip(xs, row1, row2)):
        draw_box(
            ax,
            x,
            3.05,
            bw,
            bh,
            c1[0],
            fontsize=9.3,
            facecolor=c1[1],
            edgecolor=c1[2],
            textcolor=c1[3],
            bold=c1[4],
        )
        draw_box(
            ax,
            x,
            0.90,
            bw,
            bh,
            c2[0],
            fontsize=9.3,
            facecolor=c2[1],
            edgecolor=c2[2],
            textcolor=c2[3],
            bold=c2[4],
        )
        if i > 0:
            draw_ortho_arrow(ax, [(xs[i - 1] + bw / 2, 3.05), (x - bw / 2, 3.05)], color=BLUE)
            draw_ortho_arrow(ax, [(xs[i - 1] + bw / 2, 0.90), (x - bw / 2, 0.90)], color=NAVY)

    fig.savefig(
        OUT_DIR / "hinh_3_5.png",
        dpi=300,
        bbox_inches="tight",
        pad_inches=0.06,
        facecolor="white",
    )
    plt.close(fig)


def draw_hinh_3_6():
    """Hình 3.6: AeadBackend và hai adapter."""
    fig, ax = plt.subplots(figsize=(12.2, 4.2), dpi=300, facecolor="white")
    ax.set_xlim(0, 12.2)
    ax.set_ylim(0, 4.2)
    ax.axis("off")

    bw, bh = 2.0, 0.80
    draw_box(
        ax,
        1.25,
        2.75,
        bw,
        bh,
        "Vector ACVP +\nmutation",
        fontsize=9.5,
        facecolor=TEAL_BG,
        edgecolor=TEAL,
        bold=True,
    )
    draw_box(
        ax,
        3.65,
        2.75,
        bw,
        bh,
        "Bộ chạy\nkiểm thử",
        fontsize=9.5,
        facecolor=BLUE_BG,
        edgecolor=BLUE,
    )
    draw_box(
        ax,
        6.05,
        2.75,
        bw,
        bh,
        "AeadBackend\nencrypt/decrypt",
        fontsize=9.5,
        facecolor=NAVY,
        edgecolor=NAVY,
        textcolor="white",
        bold=True,
    )

    draw_box(
        ax,
        8.65,
        3.45,
        bw,
        bh,
        "Adapter\ncryptography",
        fontsize=9.5,
        facecolor=BLUE_BG,
        edgecolor=BLUE,
        bold=True,
    )
    draw_box(
        ax,
        8.65,
        2.05,
        bw,
        bh,
        "Adapter\nPyCryptodome",
        fontsize=9.5,
        facecolor=AMBER_BG,
        edgecolor=AMBER,
        bold=True,
    )

    draw_box(
        ax,
        11.05,
        2.75,
        1.95,
        bh,
        "Kết quả kỳ vọng\nvà đối chiếu",
        fontsize=9.5,
        facecolor=TEAL_BG,
        edgecolor=TEAL,
    )
    draw_box(
        ax,
        11.05,
        0.95,
        1.95,
        bh,
        "Báo cáo\nso sánh (0 sai khác)",
        fontsize=9.5,
        facecolor=NAVY,
        edgecolor=NAVY,
        textcolor="white",
        bold=True,
    )

    draw_ortho_arrow(ax, [(2.25, 2.75), (2.65, 2.75)], color=TEAL)
    draw_ortho_arrow(ax, [(4.65, 2.75), (5.05, 2.75)], color=NAVY)
    draw_ortho_arrow(
        ax, [(7.05, 2.75), (7.35, 2.75), (7.35, 3.45), (7.65, 3.45)], color=BLUE
    )
    draw_ortho_arrow(
        ax, [(7.05, 2.75), (7.35, 2.75), (7.35, 2.05), (7.65, 2.05)], color=AMBER
    )
    draw_ortho_arrow(
        ax, [(9.65, 3.45), (9.88, 3.45), (9.88, 2.75), (10.075, 2.75)], color=BLUE
    )
    draw_ortho_arrow(
        ax, [(9.65, 2.05), (9.88, 2.05), (9.88, 2.75), (10.075, 2.75)], color=AMBER
    )
    draw_ortho_arrow(ax, [(11.05, 2.35), (11.05, 1.35)], color=NAVY)

    fig.savefig(
        OUT_DIR / "hinh_3_6.png",
        dpi=300,
        bbox_inches="tight",
        pad_inches=0.06,
        facecolor="white",
    )
    plt.close(fig)


def draw_hinh_3_7():
    """Hình 3.7: Luồng GuardedAESGCM."""
    fig, ax = plt.subplots(figsize=(8.6, 7.2), dpi=300, facecolor="white")
    ax.set_xlim(0, 8.6)
    ax.set_ylim(0, 7.2)
    ax.axis("off")

    bw, bh = 4.6, 0.68
    ys = [6.65, 5.55, 4.45, 3.35, 2.25]
    steps = [
        ("encrypt(key, nonce, plaintext, aad)", NAVY, NAVY, "white", True),
        ("Kiểm tra đầu vào nonce (khác rỗng)", BLUE_BG, BLUE, "#111827", False),
        ("Tạo key_id (SHA-256) và chuẩn hóa nonce", TEAL_BG, TEAL, "#111827", False),
        ("detector.process(key_id, nonce)", PURPLE_BG, PURPLE, "#111827", True),
        ("Phát hiện trùng nonce?", AMBER_BG, AMBER, "#111827", True),
    ]
    for i, (y, (lbl, fc, ec, tc, bd)) in enumerate(zip(ys, steps)):
        draw_box(
            ax,
            4.3,
            y,
            bw,
            bh,
            lbl,
            fontsize=9.8,
            facecolor=fc,
            edgecolor=ec,
            textcolor=tc,
            bold=bd,
        )
        if i > 0:
            draw_ortho_arrow(ax, [(4.3, ys[i - 1] - bh / 2), (4.3, y + bh / 2)], color=NAVY)

    draw_box(
        ax,
        2.0,
        0.65,
        3.4,
        0.74,
        "Cảnh báo và chặn;\nkhông gọi mã hóa",
        fontsize=9.8,
        facecolor=CORAL_BG,
        edgecolor=CORAL,
        bold=True,
    )
    draw_box(
        ax,
        6.6,
        0.65,
        3.4,
        0.74,
        "Gọi AESGCM.encrypt\nvà trả về kết quả",
        fontsize=9.8,
        facecolor=TEAL_BG,
        edgecolor=TEAL,
        bold=True,
    )

    draw_ortho_arrow(ax, [(4.3, 1.91), (4.3, 1.45), (2.0, 1.45), (2.0, 1.02)], color=CORAL)
    draw_ortho_arrow(ax, [(4.3, 1.91), (4.3, 1.45), (6.6, 1.45), (6.6, 1.02)], color=TEAL)
    ax.text(3.15, 1.62, "Có (Reuse)", ha="center", va="center", fontsize=9.5, fontweight="bold", color=CORAL)
    ax.text(5.45, 1.62, "Không (Hợp lệ)", ha="center", va="center", fontsize=9.5, fontweight="bold", color=TEAL)

    fig.savefig(
        OUT_DIR / "hinh_3_7.png",
        dpi=300,
        bbox_inches="tight",
        pad_inches=0.06,
        facecolor="white",
    )
    plt.close(fig)


if __name__ == "__main__":
    draw_hinh_3_1()
    draw_hinh_3_5()
    draw_hinh_3_6()
    draw_hinh_3_7()
    print("Generated full-color 300 DPI diagrams: hinh_3_1.png, hinh_3_5.png, hinh_3_6.png, hinh_3_7.png")
