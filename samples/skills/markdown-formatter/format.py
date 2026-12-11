import re

def format_md(text: str) -> str:
    text = re.sub(r"^(#{1,6})([^ #])", r"\1 \2", text, flags=re.M)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip() + "\n"
