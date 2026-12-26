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
