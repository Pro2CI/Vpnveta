import base64
import concurrent.futures
import socket
import time
import urllib.request
from urllib.parse import urlparse

# Список открытых публичных агрегаторов (можно добавлять новые)
SOURCES = [
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub1.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub2.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/trojan.txt",
]

ALLOWED_PREFIXES = ("vless://", "trojan://")
MAX_NODES_TO_CHECK = 300
MAX_ALIVE_NODES = 30
TIMEOUT_SEC = 1.5
OUTPUT_FILE = "free_nodes.txt"


def fetch_source(url: str) -> list[str]:
    """Скачивает список ссылок по URL (поддерживает обычный текст и Base64)."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "VioletVPN-Updater/1.0"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read().decode("utf-8", errors="ignore").strip()
    except Exception:
        return []

    if "://" not in raw:
        try:
            padded = raw + "=" * (-len(raw) % 4)
            raw = base64.b64decode(padded).decode("utf-8", errors="ignore")
        except Exception:
            return []

    return [
        line.strip()
        for line in raw.splitlines()
        if line.strip().startswith(ALLOWED_PREFIXES)
    ]


def check_node(link: str) -> tuple[int, str] | None:
    """Проверяет TCP-доступность сервера и возвращает (пинг_мс, ссылка)."""
    try:
        parsed = urlparse(link)
        host = parsed.hostname
        port = parsed.port or 443
        if not host:
            return None

        start = time.monotonic()
        with socket.create_connection((host, port), timeout=TIMEOUT_SEC):
            rtt_ms = int((time.monotonic() - start) * 1000)
            return (max(1, rtt_ms), link)
    except Exception:
        return None


def main() -> None:
    unique_links = []
    seen = set()

    for url in SOURCES:
        for link in fetch_source(url):
            # Убираем фрагмент (#название) для точной дедупликации
            base_key = link.split("#", 1)[0]
            if base_key not in seen:
                seen.add(base_key)
                unique_links.append(link)

    candidates = unique_links[:MAX_NODES_TO_CHECK]
    alive = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=40) as pool:
        for result in pool.map(check_node, candidates):
            if result is not None:
                alive.append(result)

    alive.sort(key=lambda item: item[0])
    top_links = [link for _, link in alive[:MAX_ALIVE_NODES]]

    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        f.write("\n".join(top_links) + ("\n" if top_links else ""))

    print(f"Проверено: {len(candidates)} | Живых: {len(alive)} | Сохранено: {len(top_links)}")


if __name__ == "__main__":
    main()
