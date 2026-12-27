# Traces: AWAF-REPLAY
import ipaddress

from awaf import good_bots, store


def test_a_crawler_name_counts_only_from_its_owners_addresses():
    wanted = {}
    for name, ranges in good_bots.RANGES.items():
        nets = [ipaddress.ip_network(n) for n in ranges.split()]
        for net in nets:
            for number in (int(net[0]) - 1, int(net[0]), int(net[-1]), int(net[-1]) + 1):
                address = ipaddress.ip_address(number)
                wanted[(str(address), f"Mozilla/5.0 (compatible; {name}/1.0)")] = any(address in n for n in nets)
    wanted[("66.249.1.1", "Mozilla/5.0 Chrome/140")] = False
    wanted[("2001:4860::1", "Googlebot")] = True
    wanted[("2001:4861::1", "Googlebot")] = False
    wanted[("not an address", "Googlebot")] = False
    con = store.connect("1GB", 1)
    con.execute("CREATE TABLE seen (client VARCHAR, ua VARCHAR)")
    con.executemany("INSERT INTO seen VALUES (?, ?)", list(wanted))
    rows = con.execute(f"SELECT client, ua, {good_bots.sql()} FROM (SELECT *, {store.net_sql('client')} AS net FROM seen)").fetchall()
    assert {(client, ua): found for client, ua, found in rows} == wanted
    assert set(wanted.values()) == {True, False}


def test_a_rented_machine_is_not_a_crawler_whatever_name_it_uses():
    rented = [("54.208.10.10", "DuckDuckBot/1.1"), ("107.21.1.1", "DuckDuckBot/1.1"), ("50.16.1.1", "DuckDuckBot/1.1"), ("23.21.9.9", "DuckDuckBot/1.1")]
    rented += [("130.193.40.1", "YandexBot/3.0"), ("178.154.200.1", "YandexBot/3.0")]
    rented += [("220.181.1.1", "Baiduspider/2.0"), ("180.76.1.1", "Baiduspider/2.0"), ("216.244.64.9", "DotBot/1.2"), ("38.111.1.1", "TurnitinBot/3.0")]
    rented += [("31.13.200.1", "facebookexternalhit/1.1"), ("77.75.90.1", "SeznamBot/4.0")]
    real = [("20.191.45.212", "DuckDuckBot/1.1"), ("5.255.231.1", "YandexBot/3.0"), ("178.154.171.1", "YandexBot/3.0")]
    real += [("31.13.24.9", "facebookexternalhit/1.1"), ("173.252.70.1", "facebookexternalhit/1.1"), ("77.75.76.165", "SeznamBot/4.0"), ("17.241.208.170", "Applebot/0.1")]
    real += [("199.47.87.1", "TurnitinBot/3.0")]
    con = store.connect("1GB", 1)
    con.execute("CREATE TABLE seen (client VARCHAR, ua VARCHAR)")
    con.executemany("INSERT INTO seen VALUES (?, ?)", rented + real)
    good = con.execute(f"SELECT client FROM (SELECT *, {store.net_sql('client')} AS net FROM seen) WHERE {good_bots.sql()}").fetchall()
    assert {client for client, in good} == {client for client, _ in real}
