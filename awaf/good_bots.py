# Address ranges that search engines and AI crawlers publish for their own robots (read 2026-12-25)
import ipaddress

from awaf import store

# https://www.bing.com/toolbox/bingbot.json
BING = """157.55.39.0/24 207.46.13.0/24 40.77.167.0/24 13.66.139.0/24 13.66.144.0/24 52.167.144.0/24 13.67.10.16/28 13.69.66.240/28 13.71.172.224/28
139.217.52.0/28 52.130.224.112/28 191.233.204.224/28 20.36.108.32/28 20.43.120.16/28 40.79.131.208/28 40.79.186.176/28 52.231.148.0/28 20.79.107.240/28
51.105.67.0/28 20.125.163.80/28 40.77.188.0/22 65.55.210.0/24 199.30.24.0/23 40.77.202.0/24 40.77.139.0/25 20.74.197.0/28 20.15.133.160/27 40.77.177.0/24 40.77.178.0/23"""
# https://openai.com/gptbot.json
GPTBOT = """132.196.86.0/24 172.182.202.0/25 172.182.207.0/25 20.125.66.80/28 20.171.206.0/24 20.171.207.0/24 4.227.36.0/25 52.230.152.0/24 74.7.175.128/25 74.7.227.0/25
74.7.227.128/25 74.7.228.0/25 74.7.230.0/25 74.7.241.0/25 74.7.241.128/25 74.7.242.0/25 74.7.243.128/25 74.7.244.0/25"""
# https://openai.com/searchbot.json
SEARCHBOT = """104.210.140.128/28 13.66.216.176/28 135.234.64.0/24 172.182.193.224/28 172.182.193.80/28 172.182.194.144/28 172.182.194.32/28 172.182.195.48/28
172.182.209.208/28 172.182.211.192/28 172.182.213.192/28 172.182.224.0/28 172.203.190.112/28 172.203.190.128/28 172.203.190.80/28 20.14.99.96/28 20.168.18.32/28 20.169.6.224/28
20.169.7.48/28 20.169.77.0/25 20.171.123.64/28 20.171.53.224/28 20.25.151.224/28 20.42.10.176/28 23.102.145.48/28 4.227.36.0/25 40.67.175.0/25 40.90.214.16/28 51.8.102.0/24
74.7.175.128/25 74.7.228.0/25 74.7.228.128/25 74.7.229.0/25 74.7.229.128/25 74.7.230.0/25 74.7.241.128/25 74.7.242.128/25 74.7.243.0/25 74.7.244.0/25"""
# https://developers.google.com/static/search/apis/ipranges/googlebot.json is almost all inside these
GOOGLE = "66.249.0.0/16 192.178.0.0/16"
RANGES = {"Googlebot": GOOGLE, "bingbot": BING, "BingPreview": BING, "GPTBot": GPTBOT, "OAI-SearchBot": SEARCHBOT}
V6 = {"Googlebot": ["2001:4860"], "facebookexternalhit": ["2a03:2880"]}
KEEP = {n: nets for n, nets in store.GOOD_BOTS if n not in ("Googlebot", "Google", "bingbot", "BingPreview", "msnbot")}


def sql():
    number = " + ".join(f"coalesce(try_cast(split_part(client, '.', {i + 1}) AS BIGINT), 0) * {256 ** (3 - i)}" for i in range(4))
    parts = []
    for name in [*RANGES, *KEEP, *(n for n in V6 if n not in RANGES and n not in KEEP)]:
        nets = [ipaddress.ip_network(cidr) for cidr in RANGES.get(name, "").split()]
        inside = " OR ".join(f"x BETWEEN {int(n[0])} AND {int(n[-1])}" for n in nets)
        # The lambda works the number out once per request, not once per range.
        tests = [f"list_transform([{number}], lambda x: {inside})[1]"] if nets else []
        tests += [f"(net || '.') LIKE '{n.rstrip('.')}.%'" for n in KEEP.get(name, [])]
        tests = [f"(NOT contains(client, ':') AND ({' OR '.join(tests)}))"] if tests else []
        tests += [f"net = '{n}'" for n in V6.get(name, [])]
        parts.append(f"WHEN contains(ua, '{name}') THEN {' OR '.join(tests)}")
    return f"CASE {' '.join(parts)} ELSE FALSE END"
