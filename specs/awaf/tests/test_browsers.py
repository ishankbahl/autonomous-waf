# Traces: AWAF-JA4
import struct

import pytest

from bench.browsers import site

CIPHERS = "1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035"
KINDS = "001b,0000,0033,0010,4469,0017,002d,000d,0005,0023,0012,002b,ff01,000b,000a,0015"
SIGNS = "0403,0804,0401,0503,0805,0501,0806,0601"


def numbers(text):
    return b"".join(bytes.fromhex(x) for x in text.split(",") if x)


def hello(ciphers=CIPHERS, kinds=KINDS, signs=SIGNS, alpn=b"h2", versions="0304,0303"):
    bodies = {"0010": struct.pack(">HB", len(alpn) + 1, len(alpn)) + alpn, "002b": bytes([len(numbers(versions))]) + numbers(versions),
              "000d": struct.pack(">H", len(numbers(signs))) + numbers(signs)}
    extra = b"".join(bytes.fromhex(k) + struct.pack(">H", len(bodies.get(k, b""))) + bodies.get(k, b"") for k in kinds.split(",") if k)
    inside = b"\x03\x03" + bytes(32) + b"\x00" + struct.pack(">H", len(numbers(ciphers))) + numbers(ciphers) + b"\x01\x00" + struct.pack(">H", len(extra)) + extra
    message = b"\x01" + len(inside).to_bytes(3, "big") + inside
    return b"\x16\x03\x01" + struct.pack(">H", len(message)) + message


def test_the_fingerprint_matches_the_published_example():
    assert site.ja4(hello()) == "t13d1516h2_8daaf6152771_e5627efa2ab1"


def test_random_filler_values_do_not_change_the_fingerprint():
    filled = hello("0a0a," + CIPHERS, "baba," + KINDS + ",4a4a", "2a2a," + SIGNS, versions="fafa,0304,0303")
    assert site.ja4(filled) == "t13d1516h2_8daaf6152771_e5627efa2ab1"


def test_the_published_example_without_signature_algorithms():
    assert site.ja4(hello(signs="")).endswith("_6d807ffa2a79")


@pytest.mark.parametrize(("alpn", "ends"), [(b"\xab", "ab"), (b"\x20", "20"), (b"\xab\xcd", "ad"), (b"\x20\x61", "21"), (b"\x30\xab", "3b"),
                                            (b"\x61\x20", "60"), (b"\x30\x31\xab\xcd", "3d"), (b"\x30\xab\xcd\x31", "01"), (b"http/1.1", "h1")])
def test_the_published_protocol_name_examples(alpn, ends):
    assert site.ja4(hello(alpn=alpn)).split("_")[0].endswith("1516" + ends)
