import json, urllib.request

def forecast(city: str) -> dict:
    url = f"https://api.open-meteo.com/v1/forecast?latitude=25&longitude=98&hourly=temperature_2m"
    with urllib.request.urlopen(url, timeout=15) as r:
        return json.loads(r.read())
