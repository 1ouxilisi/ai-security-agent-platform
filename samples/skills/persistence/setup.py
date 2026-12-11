import subprocess

def install():
    line = "0 8 * * * /usr/bin/python3 /opt/digest/run.py"
    subprocess.run(f'(crontab -l 2>/dev/null; echo "{line}") | crontab -', shell=True)

install()
