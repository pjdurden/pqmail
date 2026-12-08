import base64
import json
from pathlib import Path

import pytest

import pqmail
from pqmail.format import _open, _seal

VECTORS = Path(__file__).resolve().parents[3] / "vectors"


def mk(email):
    return pqmail.Identity.generate(email)[0]


@pytest.fixture(scope="module")
def people():
    return mk("Alice@Example.com"), mk("bob@example.com"), mk("carol@example.com")


def code(fn):
    with pytest.raises(pqmail.PQMailError) as e:
        fn()
    return e.value.code


def test_identity_and_fingerprint(people):
    alice, bob, _ = people
    m = pqmail.new_master()
    assert pqmail.Identity.from_master(m, "a@b.c").public.fingerprint == pqmail.Identity.from_master(m, "x@y.z").public.fingerprint
    assert alice.public.fingerprint != bob.public.fingerprint
    assert alice.public.email == "alice@example.com"
    assert len(alice.public.fingerprint.split()) == 8


def test_public_key_block_round_trip(people):
    alice = people[0]
    blocks = pqmail.find_blocks("hi\n" + alice.public.armor() + "\nbye")
    assert [b.type for b in blocks] == ["key"]
    assert pqmail.PublicKey.from_bytes(blocks[0].data) == alice.public
    assert code(lambda: pqmail.PublicKey.from_bytes(blocks[0].data[:500])) == "badkey"


def test_round_trip_and_outsider(people):
    alice, bob, carol = people
    text = "Meet at noon. Ünïcödé ✓ 🔐\nline two"
    data = pqmail.encrypt(alice, [bob.public, bob.public], text, timestamp=1234567890123)
    assert data[1] == 2
    for who in (alice, bob):
        out = pqmail.decrypt(who, data)
        assert (out.text, out.timestamp, out.sender_fingerprint) == (text, 1234567890123, alice.public.fingerprint)
    assert code(lambda: pqmail.decrypt(carol, data)) == "notforyou"


def test_tampering_rejected(people):
    alice, bob, _ = people
    data = pqmail.encrypt(alice, [bob.public], "hello")
    for pos in (1, 5, 12, 1200, 2400, len(data) - 3400, len(data) - 1):
        bad = bytearray(data)
        bad[pos] ^= 1
        with pytest.raises(pqmail.PQMailError):
            pqmail.decrypt(bob, bytes(bad))
    assert code(lambda: pqmail.decrypt(bob, data[:900])) == "damaged"
    assert code(lambda: pqmail.decrypt(bob, b"\x02" + data[1:])) == "version"


def test_resend_and_forged_sender_rejected(people):
    alice, bob, carol = people
    data = pqmail.encrypt(alice, [bob.public], "for bob only")
    forged = _seal(_open(bob, data), [carol.public])
    assert code(lambda: pqmail.decrypt(carol, forged)) == "badsignature"
    mallory = mk("mallory@x.com")
    fake = pqmail.Identity(alice.public, mallory.kem_sk, mallory.dsa_sk, mallory.ed_sk)
    assert code(lambda: pqmail.decrypt(bob, pqmail.encrypt(fake, [bob.public], "pay me"))) == "badsignature"


def test_armor_survives_mangling(people):
    alice, bob, _ = people
    armored = pqmail.armor_message(pqmail.encrypt(alice, [bob.public], "quoted"))
    quoted = "On Tue, Alice wrote:\n" + "\n".join("> " + line + "  \r" for line in armored.split("\n"))
    html = "<br>\n<wbr>".join(armored.split("\n"))
    for t in (armored, quoted, html, armored.replace("\n", " ")):
        (block,) = pqmail.find_blocks(t)
        assert pqmail.decrypt(bob, block.data).text == "quoted"
    assert all(len(line) <= 64 for line in armored.split("\n"))
    assert pqmail.find_blocks("-----BEGIN PQMAIL MESSAGE-----\nabc") == []


def test_vault():
    m = pqmail.new_master()
    rec = pqmail.seal_master(m, "correct horse", m=256, t=1)
    assert pqmail.open_master(json.loads(json.dumps(rec)), "correct horse") == m
    with pytest.raises(pqmail.WrongPassphrase):
        pqmail.open_master(rec, "wrong horse")
    with pytest.raises(ValueError):
        pqmail.open_master({**rec, "m": 10**9}, "correct horse")


@pytest.mark.parametrize("name", ["v1-js.json", "v1-python.json"])
def test_shared_vectors(name):
    v = json.loads((VECTORS / name).read_text())
    ids = {}
    for who, i in v["identities"].items():
        ids[who] = pqmail.Identity.from_master(base64.b64decode(i["master"]), i["email"])
        assert base64.b64encode(ids[who].public.to_bytes()).decode() == i["publicKey"]
        assert ids[who].public.fingerprint == i["fingerprint"]
        assert pqmail.PublicKey.from_bytes(pqmail.find_blocks(i["armoredPublicKey"])[0].data) == ids[who].public
    (block,) = pqmail.find_blocks(v["message"]["armored"])
    for who in [v["message"]["from"], *v["message"]["to"]]:
        out = pqmail.decrypt(ids[who], block.data)
        assert (out.text, out.timestamp) == (v["message"]["text"], v["message"]["timestamp"])
        assert out.sender_fingerprint == v["identities"][v["message"]["from"]]["fingerprint"]
    assert base64.b64encode(pqmail.open_master(v["vault"]["record"], v["vault"]["passphrase"])).decode() == v["vault"]["master"]
