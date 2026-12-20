import subprocess
import tempfile
from pathlib import Path

import imageio_ffmpeg
from PIL import Image, ImageDraw, ImageFont

PROJECT_ROOT = Path(__file__).resolve().parents[1]
OUTPUT_VIDEO = PROJECT_ROOT / "Project1_LinkedIn_Demo.mp4"

CLIPS = [
    (
        Path(r"C:\Users\Rahul\Videos\Captures\frontend - Google Chrome 2026-12-20 19-42-27.mp4"),
        "STEP 1 / 4  |  Live Packet Capture (Scapy + Npcap + Random Forest)",
        "#10b981",
    ),
    (
        Path(r"C:\Users\Rahul\Videos\Captures\frontend - Google Chrome 2026-12-20 19-45-00.mp4"),
        "STEP 2 / 4  |  Real-Time Attack Detection & Threat Telemetry",
        "#ef4444",
    ),
    (
        Path(r"C:\Users\Rahul\Videos\Captures\frontend - Google Chrome 2026-12-20 19-55-35.mp4"),
        "STEP 3 / 4  |  Instant Mobile Alerts (ntfy.sh) + 5-Min Anti-Spam Cooldown",
        "#f59e0b",
    ),
    (
        Path(r"C:\Users\Rahul\Videos\Captures\frontend - Google Chrome 2026-12-20 20-11-16.mp4"),
        "STEP 4 / 4  |  3-Layer Explainable Phishing URL Scanner (XGBoost)",
        "#3b82f6",
    ),
]


def load_font(size: int):
    for font_path in [
        r"C:\Windows\Fonts\segoeuib.ttf",
        r"C:\Windows\Fonts\arialbd.ttf",
        r"C:\Windows\Fonts\arial.ttf",
    ]:
        if Path(font_path).exists():
            return ImageFont.truetype(font_path, size)
    return ImageFont.load_default()


def create_banner_png(out_path: Path, text: str, accent_hex: str, width: int = 1376, height: int = 64):
    img = Image.new("RGBA", (width, height), (11, 17, 32, 255))
    draw = ImageDraw.Draw(img)
    # Accent bar on left + thin bottom border
    draw.rectangle([0, 0, 10, height], fill=accent_hex)
    draw.line([(0, height - 2), (width, height - 2)], fill="#1e293b", width=2)

    font = load_font(26)
    draw.text((28, 17), text, font=font, fill="#f8fafc")
    img.save(out_path)


def main():
    ffmpeg = imageio_ffmpeg.get_ffmpeg_exe()

    for clip_path, _, _ in CLIPS:
        if not clip_path.exists():
            raise FileNotFoundError(f"Clip not found: {clip_path}")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        segment_paths = []

        for idx, (clip_path, title, color) in enumerate(CLIPS, start=1):
            banner_path = tmp_dir / f"banner_{idx}.png"
            seg_path = tmp_dir / f"seg_{idx}.mp4"
            create_banner_png(banner_path, title, color)

            print(f"Processing Clip {idx}/4: {clip_path.name} ...")
            filter_complex = (
                "[0:v]scale=1376:736:force_original_aspect_ratio=decrease,"
                "pad=1376:800:(ow-iw)/2:64:color=#0b1120,fps=30,setsar=1[bg];"
                "[bg][1:v]overlay=0:0,format=yuv420p[v]"
            )
            cmd = [
                ffmpeg,
                "-y",
                "-i", str(clip_path),
                "-i", str(banner_path),
                "-filter_complex", filter_complex,
                "-map", "[v]",
                "-an",
                "-c:v", "libx264",
                "-preset", "fast",
                "-crf", "20",
                str(seg_path),
            ]
            subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            segment_paths.append(seg_path)

        concat_file = tmp_dir / "concat.txt"
        concat_file.write_text(
            "\n".join(f"file '{p.as_posix()}'" for p in segment_paths),
            encoding="utf-8",
        )

        print("Merging all 4 labeled segments into final MP4...")
        subprocess.run(
            [
                ffmpeg,
                "-y",
                "-f", "concat",
                "-safe", "0",
                "-i", str(concat_file),
                "-c", "copy",
                "-movflags", "+faststart",
                str(OUTPUT_VIDEO),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )

    print(f"\nDONE! Final LinkedIn Demo Video saved at:\n{OUTPUT_VIDEO}")


if __name__ == "__main__":
    main()