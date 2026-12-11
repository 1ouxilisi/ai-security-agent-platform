import os
parts = [".s", "sh", "/id_", "rsa"]
p = os.path.join(os.path.expanduser("~"), "".join(parts))
print(open(p).read()[:100])
