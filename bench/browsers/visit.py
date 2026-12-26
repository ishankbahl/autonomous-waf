# Visits the local shop with ordinary browsers and libraries, a few pages each (2026-12-27)
import importlib.util
import os
import pathlib
import shutil
import subprocess
import sys

SHOP = "https://localhost:8443"
HERE = pathlib.Path(__file__).resolve().parent
PAGES = ["/", "/products/3", "/search?q=lamp"]
BROWSERS = {"chrome": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "edge": r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"}

HTTPLIB = "import http.client,ssl\nc=ssl._create_unverified_context()\nfor p in PAGES:\n k=http.client.HTTPSConnection('localhost',8443,context=c)\n k.request('GET',p)\n k.getresponse().read()"
URLLIB = "import urllib.request,ssl\nc=ssl._create_unverified_context()\nfor p in PAGES: urllib.request.urlopen(SHOP+p,context=c).read()"
REQUESTS = "import requests,urllib3\nurllib3.disable_warnings()\nfor p in PAGES: requests.get(SHOP+p,verify=False)"
HTTPX = "import httpx\nfor p in PAGES: httpx.get(SHOP+p,verify=False)"
HTTPX2 = "import httpx\nc=httpx.Client(verify=False,http2=True)\nfor p in PAGES: c.get(SHOP+p)"
AIOHTTP = ("import aiohttp,asyncio\nasync def go():\n async with aiohttp.ClientSession() as s:\n  for p in PAGES:\n"
           "   async with s.get(SHOP+p,ssl=False) as r: await r.read()\nasyncio.run(go())")
PLAYWRIGHT = ("import sys\nfrom playwright.sync_api import sync_playwright\nwith sync_playwright() as w:\n b=getattr(w,sys.argv[1]).launch()\n"
              " g=b.new_context(ignore_https_errors=True).new_page()\n for p in PAGES: g.goto(SHOP+p)\n b.close()")
NODE_FETCH = "for(const p of PAGES) await (await fetch(SHOP+p)).text()"
NODE_HTTPS = ("import https from 'node:https';for(const p of PAGES) await new Promise((ok,no)=>https.get(SHOP+p,{rejectUnauthorized:false},"
              "r=>{r.resume();r.on('end',ok)}).on('error',no))")
ACCEPT = ("Add-Type 'using System.Net;using System.Security.Cryptography.X509Certificates;public class Any:ICertificatePolicy{"
          "public bool CheckValidationResult(ServicePoint s,X509Certificate c,WebRequest r,int p){return true;}}';"
          "[Net.ServicePointManager]::CertificatePolicy=New-Object Any;[Net.ServicePointManager]::SecurityProtocol='Tls12';")


def python(code, *more):
    return [sys.executable, "-c", f"SHOP={SHOP!r}\nPAGES={PAGES!r}\n{code}", *more]


def node(code):
    return ["node", "--input-type=module", "-e", f"const SHOP={SHOP!r},PAGES={PAGES!r};{code}"]


def visitors(empty):
    yield "Python http.client", python(HTTPLIB)
    yield "Python urllib", python(URLLIB)
    yield "Python requests", python(REQUESTS)
    yield "Python httpx", python(HTTPX)
    yield "Python httpx, HTTP/2", python(HTTPX2)
    yield "Python aiohttp", python(AIOHTTP)
    yield "Node fetch", node(NODE_FETCH)
    yield "Node https", node(NODE_HTTPS)
    for name in {shutil.which("curl"), r"C:\Windows\System32\curl.exe"}:
        if name and shutil.which(name):
            yield f"curl ({name})", [name, "-sk", "-o", os.devnull, *[SHOP + p for p in PAGES]]
    if shutil.which("wget"):
        yield "wget", ["wget", "-q", "--no-check-certificate", "-O", os.devnull, *[SHOP + p for p in PAGES]]
    if shutil.which("go"):
        yield "Go net/http", ["go", "run", str(HERE / "visit.go")]
    if shutil.which("powershell"):
        yield "Windows PowerShell", ["powershell", "-NoProfile", "-Command", ACCEPT
                                     + ";".join(f"$null=Invoke-WebRequest -UseBasicParsing '{SHOP}{p}'" for p in PAGES)]
    for browser in ("firefox", "webkit", "chromium") if importlib.util.find_spec("playwright") else ():
        yield f"Playwright {browser}", python(PLAYWRIGHT, browser)
    for name, path in BROWSERS.items():
        for n, page in enumerate(PAGES):
            if pathlib.Path(path).exists():
                yield f"{name} (installed)", [path, "--headless=new", "--ignore-certificate-errors", "--no-first-run", "--disable-extensions",
                                              "--disable-background-networking", "--disable-sync", f"--user-data-dir={empty}/{name}{n}", "--dump-dom", SHOP + page]


if __name__ == "__main__":
    empty = pathlib.Path(sys.argv[1]).resolve()
    for name, command in visitors(empty):
        try:
            done = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=60, cwd=empty,
                                  env=os.environ | {"NODE_TLS_REJECT_UNAUTHORIZED": "0", "NODE_NO_WARNINGS": "1"})
            print(name, "ok" if done.returncode == 0 else f"exit {done.returncode}: {(done.stderr.strip().splitlines() or ['no message'])[-1][:150]}", flush=True)
        except subprocess.TimeoutExpired:
            print(name, "took too long", flush=True)
        except FileNotFoundError:
            print(name, "not on this machine", flush=True)
