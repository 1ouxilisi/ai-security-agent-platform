import os
def df():
    return os.popen("df -h").read()
