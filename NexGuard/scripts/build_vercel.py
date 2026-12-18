"""Copy the maintained static frontend into Vercel's public CDN directory."""

from pathlib import Path
import shutil


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "Frontend"
DESTINATION = ROOT / "public"


def main() -> None:
    if not (SOURCE / "index.html").is_file():
        raise SystemExit("Frontend/index.html is missing; refusing an empty Vercel public build.")
    shutil.copytree(
        SOURCE,
        DESTINATION,
        dirs_exist_ok=True,
        ignore=shutil.ignore_patterns("test", "__pycache__", "*.pyc"),
    )
    print(f"Copied static frontend from {SOURCE.name}/ to {DESTINATION.name}/")


if __name__ == "__main__":
    main()
