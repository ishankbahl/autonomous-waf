# Checks that the shipped failed-request limit stops what stage 1's version stopped (2026-12-25)
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from awaf import compare
from bench import score

con, start, end, camps = score.load(sys.argv[1], sys.argv[2], "6GB", 6)
old = score.failed_limit(con, start, end)[compare.LIMIT]
compare.block(con, "mixed")
sql = "FROM mixed m WHERE NOT good_bot AND EXISTS (SELECT 1 FROM spans s WHERE s.client = m.client AND m.ts BETWEEN s.a AND s.b)"
new = dict(con.execute(f"SELECT label, count(*) {sql} AND label IS NOT NULL GROUP BY 1").fetchall())
people = con.execute(f"SELECT count(DISTINCT client) {sql} AND label IS NULL AND ts >= ? AND ts < ?", [start, end]).fetchone()[0]
print(sys.argv[2], "same attacks and counts:", new == old["stopped"], len(new), "| visitors", people, old["visitors"])
