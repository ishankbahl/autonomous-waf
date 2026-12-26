# Quick look at a loaded log: top pages, crawlers, sign-in traffic (2026-12-25)
import sys

import duckdb

c=duckdb.connect(); f="'"+sys.argv[1]+"'"
q=lambda s:[print(tuple(str(x)[:70] for x in r)) for r in c.execute(s).fetchall()]
q(f"select tmpl,count(*) n from {f} group by 1 order by 2 desc limit 14")
print(); q(f"select net, ua, count(*) from {f} where good_bot group by all order by 3 desc limit 8")
print(); q(f"select net, ua, count(*) from {f} where not good_bot and regexp_matches(ua,'(?i)bot|crawl|spider') group by all order by 3 desc limit 12")
print(); q(f"select tmpl,method,status,count(*) from {f} where method='POST' or tmpl like '/MyRes%' group by all order by 4 desc limit 10")
