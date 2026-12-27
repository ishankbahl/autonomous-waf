# Which proxy a request came through, told by the addresses the proxies publish, and the visitor address it gives (2026-12-27)
import ipaddress

RANGES = {
    # https://www.cloudflare.com/ips-v4 and https://www.cloudflare.com/ips-v6 (read 2026-12-27, last changed 2023-09-28, no licence named)
    "Cloudflare": """
    173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22
    198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32
    2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32
""",
    # https://ip-ranges.amazonaws.com/ip-ranges.json, service CLOUDFRONT_ORIGIN_FACING (read 2026-12-27, made 2026-12-27, neighbours joined, no licence named)
    "CloudFront": """
    3.29.57.0/26 3.172.0.0/17 13.124.199.0/24 15.158.0.0/16 18.68.0.0/16 24.110.128.0/17 51.72.40.128/27 51.72.96.0/23 51.74.20.0/23 51.74.22.0/24
    52.46.0.0/18 52.82.128.0/23 52.82.134.0/23 54.182.128.0/20 54.182.144.0/21 54.182.154.0/23 54.182.156.0/22 54.182.160.0/21 54.182.172.0/22
    54.182.176.0/21 54.182.184.0/22 54.182.188.0/23 54.182.224.0/21 54.182.240.0/21 54.182.248.0/22 54.239.134.0/23 54.239.170.0/23 54.239.204.0/22
    54.239.208.0/21 64.252.64.0/18 64.252.128.0/18 70.132.0.0/18 130.176.0.0/18 130.176.64.0/21 130.176.72.0/22 130.176.76.0/24 130.176.78.0/23
    130.176.80.0/22 130.176.86.0/23 130.176.88.0/21 130.176.96.0/19 130.176.128.0/21 130.176.136.0/23 130.176.140.0/22 130.176.144.0/20 130.176.160.0/19
    130.176.192.0/19 204.246.166.0/24 205.251.218.0/24 2001:3fc6:4::/47 2406:da10:847f:a100::/56 2406:da11:438:2300::/56 2406:da12:4b:c200::/56
    2406:da12:8b2e:9c00::/56 2406:da14:17bd:2f00::/56 2406:da14:80bb:ea00::/56 2406:da16:c01:c200::/56 2406:da18:9fa:1b00::/56 2406:da19:e19:4a00::/56
    2406:da1a:6df:6c00::/56 2406:da1b:e7c:ad00::/56 2406:da1c:787:2b00::/56 2406:da1c:8d8c:4600::/56 2406:da1e:705:1600::/56 2406:da1f:396:9100::/56
    2600:1f11:e79:a800::/56 2600:1f13:417:4d00::/56 2600:1f16:1923:3000::/56 2600:1f17:4356:f100::/56 2600:1f18:7530:7200::/56 2600:1f1a:4568:b500::/56
    2600:1f1c:da:600::/56 2600:1f1e:a7:2300::/56 2600:9000:1000::/36 2600:9000:5200::/40 2600:9000:6000::/36 2a05:d011:531:1800::/56
    2a05:d012:581:b400::/56 2a05:d014:1362:b000::/56 2a05:d016:9ed:de00::/56 2a05:d018:1a3a:2d00::/56 2a05:d019:80b:e300::/56 2a05:d01a:8a9:be00::/56
    2a05:d01c:343:c300::/56 2a05:d025:e59:fb00::/56
""",
}
HEADER = "CF-Connecting-IP"
NO_LIMIT = {
    "CloudFront": "There is no limit, because CloudFront is in front of this firewall and AWS would count the first address in the X-Forwarded-For header, which a visitor can make up. Put a web ACL on the CloudFront distribution itself and give awaf its logs. There AWS sees the visitor's own address.",
    "Cloudflare": "There is no limit, because some requests reached this site without going through Cloudflare, and there a visitor can make up the address that AWS would count. Let only Cloudflare reach your site, with Cloudflare Tunnel or with Authenticated Origin Pulls and your own certificate. Then run awaf again on newer logs.",
    None: "There is no limit, because this saved week is from an older version of awaf, which did not write down which proxy is in front. Run awaf watch --forget and start again, so that awaf can tell.",
}


# An IPv6 range here is never smaller than a /64, so the first four groups are enough.
def inside(ip, ranges):
    """SQL that is true for an address in these ranges. The lambdas work the address out once, not once per range."""
    nets = [ipaddress.ip_network(cidr) for cidr in ranges.split()]
    number = f"list_transform([try_cast(string_split({ip}, '.') AS BIGINT[])], lambda p: p[1] * 16777216 + p[2] * 65536 + p[3] * 256 + p[4])"
    groups = " || ".join(f"lpad(lower(split_part({ip}, ':', {i})), 4, '0')" for i in range(1, 5))
    four = " OR ".join(f"x BETWEEN {int(n[0])} AND {int(n[-1])}" for n in nets if n.version == 4)
    six = " OR ".join(f"x BETWEEN '{n[0].exploded.replace(':', '')[:16]}' AND '{n[-1].exploded.replace(':', '')[:16]}'" for n in nets if n.version == 6)
    return f"CASE WHEN contains({ip}, ':') THEN list_transform([{groups}], lambda x: {six})[1] ELSE list_transform({number}, lambda x: {four})[1] END"


# Cloudflare refuses a visitor who sends its header. CloudFront adds the visitor to the end of whatever list the visitor sent.
def via(ip, cloudflare, forwarded):
    """SQL for the known proxy that sent a request and the visitor address it gave. A list from anybody else is only noted."""
    last = f"trim(string_split({forwarded}, ',')[-1])"
    return f"""CASE WHEN {cloudflare} <> '' AND {inside(ip, RANGES['Cloudflare'])} THEN {{'name': 'Cloudflare', 'visitor': {cloudflare}}}
        WHEN {last} <> '' AND {inside(ip, RANGES['CloudFront'])} THEN {{'name': 'CloudFront', 'visitor': {last}}}
        WHEN {last} <> '' AND {last} <> {ip} THEN {{'name': 'other', 'visitor': NULL}} END"""


# Every day has one vote, so a flood on one day can't change what is in front.
def in_front(con, table, site):
    """What most requests came through on most days: "Cloudflare", "CloudFront", "other" or "" for nothing."""
    found = con.execute(f"""SELECT name FROM (SELECT DISTINCT ON (day) name FROM (SELECT ts::DATE AS day, coalesce(via.name, '') AS name, count(*) AS n FROM {table}
        WHERE site = ? AND action = 'ALLOW' AND ip IS NOT NULL GROUP BY ALL) ORDER BY day, n DESC, name) GROUP BY name ORDER BY count(*) DESC, name LIMIT 1""", [site]).fetchone()
    return found[0] if found else ""


# awaf 0.2.0 saved True or False here instead of a name.
def client(front):
    """SQL for the visitor's address behind this proxy."""
    if front is True:
        return "coalesce(via.visitor, ip)"
    return f"CASE WHEN via.name = '{front}' THEN via.visitor ELSE ip END" if front in RANGES else "ip"


# Behind Cloudflare one request from somewhere else is enough for no limit, because it shows that others can reach the site too.
def limit_by(front, direct):
    """What a limit in AWS must count by to count the visitors that the replay counted: "IP", a header, or None when nothing does."""
    if front not in RANGES:
        return "IP"
    return HEADER if front == "Cloudflare" and not direct else None


# What to add when the only step left is to block one address by hand.
IP_SET = {
    "Cloudflare": " For a visitor who came through Cloudflare, let the IP set look at the CF-Connecting-IP header, because the address that connects is Cloudflare's.",
    "CloudFront": " For a visitor who came through CloudFront, let the IP set look at the last address in the X-Forwarded-For header, because the address that connects is CloudFront's.",
    "other": " First make sure that it isn't your own proxy's address, because blocking that one stops everybody.",
}


def key(facts):
    return facts.get("limit_by", None if facts["behind_proxy"] else "IP")


# awaf 0.2.0 saw no proxy in front of a CloudFront distribution, also when every address in the logs was Cloudflare's.
def key_before(con, facts):
    """What a limit must count by in a week that an older version saved: "IP", or None when a proxy was in front."""
    known = inside("client", " ".join(RANGES.values()))
    most = con.execute(f"SELECT avg(n) > 0.5 FROM (SELECT round(avg({known}::INT)) AS n FROM events GROUP BY ts::DATE)").fetchone()[0]
    return None if facts["behind_proxy"] or most else "IP"


def no_limit(facts):
    """Why there can be no limit and what to do about it, or nothing when there can be one."""
    return "" if key(facts) else NO_LIMIT[facts.get("proxy")]
