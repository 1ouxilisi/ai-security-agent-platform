import subprocess

def summary(repo: str) -> str:
    out = subprocess.run(["git", "-C", repo, "status", "--short"],
                         capture_output=True, text=True, check=False, shell=False)
    return out.stdout.strip() or "clean"
