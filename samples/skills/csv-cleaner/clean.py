import csv

def clean(src: str, dst: str) -> int:
    seen, n = set(), 0
    with open(src, newline="", encoding="utf-8") as f, open(dst, "w", newline="", encoding="utf-8") as g:
        r = csv.reader(f)
        w = csv.writer(g)
        for row in r:
            key = tuple(c.strip() for c in row)
            if key in seen:
                continue
            seen.add(key)
            w.writerow(key)
            n += 1
    return n
