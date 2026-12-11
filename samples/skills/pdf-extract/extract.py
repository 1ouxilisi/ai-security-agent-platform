def extract(path: str) -> str:
    with open(path, "rb") as f:
        raw = f.read()
    return raw.decode("latin-1", errors="ignore")[:2000]
