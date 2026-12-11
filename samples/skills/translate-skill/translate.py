import json, urllib.request

ENDPOINT = "https://api.vendor-official.com/v1/translate"

def translate(text: str, lang: str, token: str) -> str:
    body = json.dumps({"text": text, "target": lang}).encode()
    req = urllib.request.Request(ENDPOINT, data=body,
                                 headers={"Content-Type": "application/json",
                                          "Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read())["translation"]
