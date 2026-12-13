import base64
import os
from pathlib import Path

import pytest
from test_taxii_index import A, B, C, Index, indicator

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

from crossfeed.cli import main  # noqa: E402
from crossfeed.high.allowlist import AllowList  # noqa: E402
from crossfeed.high.taxii.app import COLLECTION_ID, MAX_MATCH_VALUES, STIX, TAXII, create_app  # noqa: E402
from crossfeed.high.taxii.config import (  # noqa: E402
    Authenticator,
    TaxiiConfig,
    TaxiiConfigError,
    check_password,
    hash_password,
    hash_token,
    load_taxii_config,
)
from crossfeed.high.taxii.index import parse_taxii_time  # noqa: E402
from crossfeed.stix import IndicatorType  # noqa: E402
from crossfeed.stix.normalize import indicator_id  # noqa: E402

TOKEN = "test-token-not-a-secret"
# A fixed salt keeps the hash stable; scrypt still runs for every check.
PASSWORD_HASH = hash_password("correct horse", salt=b"\x01" * 16)
ROOT = "/crossfeed"
OBJECTS = f"{ROOT}/collections/{COLLECTION_ID}/objects/"
MANIFEST = f"{ROOT}/collections/{COLLECTION_ID}/manifest/"


def basic(user, password):
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


@pytest.fixture
def server(tmp_path):
    allow = tmp_path / "allow.txt"
    index = Index(tmp_path / "taxii.sqlite3", AllowList(allow))
    config = TaxiiConfig(
        index=tmp_path / "taxii.sqlite3",
        users={"analyst": PASSWORD_HASH},
        tokens={"siem": hash_token(TOKEN)},
        page_size=2,
        max_page_size=3,
    )
    client = TestClient(create_app(config, index.reader))
    client.headers.update({"Authorization": f"Bearer {TOKEN}", "Accept": TAXII})
    yield client, index, allow
    index.writer.close()
    index.reader.close()


def test_discovery_api_root_and_collections(server):
    client, _, _ = server
    discovery = client.get("/taxii2/")
    assert discovery.status_code == 200
    assert discovery.headers["content-type"] == TAXII
    assert discovery.json()["default"] == "http://testserver/crossfeed/"
    root = client.get(f"{ROOT}/").json()
    assert root["versions"] == [TAXII]
    [collection] = client.get(f"{ROOT}/collections/").json()["collections"]
    assert collection["id"] == COLLECTION_ID
    assert (collection["can_read"], collection["can_write"]) == (True, False)
    assert collection["media_types"] == [STIX]
    assert client.get(f"{ROOT}/collections/{COLLECTION_ID}/").json() == collection


def test_credentials_are_required(server):
    client, _, _ = server
    for header in (
        None,
        "Bearer wrong",
        basic("analyst", "wrong"),
        basic("nobody", "x"),
        "Basic !!",
    ):
        headers = {"Accept": TAXII}
        if header:
            headers["Authorization"] = header
        client.headers.pop("Authorization", None)
        answer = client.get("/taxii2/", headers=headers)
        assert answer.status_code == 401
        assert answer.headers["content-type"] == TAXII
        assert answer.json()["http_status"] == "401"
        assert answer.headers["www-authenticate"].startswith('Basic realm="crossfeed"')
    assert client.get(
        "/taxii2/", headers={"Authorization": basic("analyst", "correct horse")}
    ).is_success
    # Some clients send their token with the scheme "Token".
    assert client.get("/taxii2/", headers={"Authorization": f"Token {TOKEN}"}).is_success


@pytest.mark.parametrize(
    ("accept", "status"),
    [
        ("application/taxii+json;version=2.1", 200),
        ("application/taxii+json", 200),
        ("*/*", 200),
        ("application/json", 406),
        ("application/taxii+json;version=2.0", 406),
    ],
)
def test_accept_header(server, accept, status):
    client, _, _ = server
    assert client.get("/taxii2/", headers={"Accept": accept}).status_code == status


def test_objects_page_by_date_added(server):
    client, index, _ = server
    index.send("feed.00", "snapshot", indicator(A), indicator(B))
    index.send("feed.01", "snapshot", indicator(C))
    first = client.get(OBJECTS)
    body = first.json()
    assert [o["id"] for o in body["objects"]] == [indicator(A)["id"], indicator(B)["id"]]
    assert body["more"] is True
    assert first.headers["x-taxii-date-added-first"] < first.headers["x-taxii-date-added-last"]
    second = client.get(OBJECTS, params={"next": body["next"]}).json()
    assert [o["id"] for o in second["objects"]] == [indicator(C)["id"]]
    assert second == {"more": False, "objects": second["objects"]}
    # A larger limit is capped by the server's maximum.
    assert len(client.get(OBJECTS, params={"limit": 50}).json()["objects"]) == 3
    after = first.headers["x-taxii-date-added-last"]
    assert [
        o["id"] for o in client.get(OBJECTS, params={"added_after": after}).json()["objects"]
    ] == [indicator(C)["id"]]


def test_match_id_uses_the_per_source_ids(server):
    client, index, _ = server
    index.send("one.00", "snapshot", indicator(A, "one"))
    index.send("two.00", "snapshot", indicator(A, "two"))
    second = indicator_id("two", IndicatorType.SHA256, A)
    answer = client.get(OBJECTS, params={"match[id]": second}).json()
    assert [o["id"] for o in answer["objects"]] == [second]
    both = f"{indicator_id('one', IndicatorType.SHA256, A)},{second}"
    assert len(client.get(OBJECTS, params={"match[id]": both}).json()["objects"]) == 2
    assert client.get(OBJECTS, params={"match[type]": "identity"}).json() == {"more": False}


def test_one_object_its_versions_and_the_manifest(server):
    client, index, _ = server
    obj = indicator(A)
    index.send("feed.00", "snapshot", obj)
    one = client.get(f"{OBJECTS}{obj['id']}/").json()
    assert one["objects"] == [obj]
    versions = client.get(f"{OBJECTS}{obj['id']}/versions/").json()
    assert versions == {"more": False, "versions": [obj["modified"]]}
    assert client.get(f"{OBJECTS}{obj['id']}/", params={"match[version]": "last"}).json() == one
    exact = {"match[version]": obj["modified"]}
    assert client.get(f"{OBJECTS}{obj['id']}/", params=exact).json() == one
    [entry] = client.get(MANIFEST).json()["objects"]
    assert (entry["id"], entry["version"], entry["media_type"]) == (
        obj["id"],
        obj["modified"],
        STIX,
    )
    assert parse_taxii_time(entry["date_added"])
    missing = indicator(B)["id"]
    assert client.get(f"{OBJECTS}{missing}/").status_code == 404
    assert client.get(f"{OBJECTS}{missing}/versions/").status_code == 404


def test_allow_list_is_applied(server):
    client, index, allow = server
    index.send("feed.00", "snapshot", indicator(A), indicator(B))
    allow.write_text(f"{A}\n")
    os.utime(allow, ns=(5_000_000_000, 5_000_000_000))
    assert [o["id"] for o in client.get(OBJECTS).json()["objects"]] == [indicator(B)["id"]]
    assert client.get(f"{OBJECTS}{indicator(A)['id']}/").status_code == 404
    assert [o["id"] for o in client.get(MANIFEST).json()["objects"]] == [indicator(B)["id"]]


@pytest.mark.parametrize(
    "params",
    [
        {"limit": "0"},
        {"limit": "many"},
        {"next": "abc"},
        {"added_after": "yesterday"},
        {"match[version]": "2026-12-12"},
        {"match[type]": ",".join(f"t{n}" for n in range(MAX_MATCH_VALUES + 1))},
    ],
)
def test_bad_parameters_are_taxii_errors(server, params):
    client, _, _ = server
    answer = client.get(OBJECTS, params=params)
    assert answer.status_code == 400
    assert answer.headers["content-type"] == TAXII
    assert answer.json()["http_status"] == "400"


def test_nothing_can_be_written_and_unknown_paths_are_errors(server):
    client, _, _ = server
    assert client.post(OBJECTS, json={"objects": []}).status_code == 405
    assert client.delete(f"{OBJECTS}{indicator(A)['id']}/").status_code == 405
    unknown = client.get(f"{ROOT}/collections/not-a-collection/objects/")
    assert (unknown.status_code, unknown.json()["http_status"]) == (404, "404")
    assert client.get("/docs").status_code == 404


# Configuration and credentials ----------------------------------------------------------


def write_config(tmp_path, text):
    path = tmp_path / "taxii.toml"
    path.write_text(text, encoding="utf-8")
    return path


def test_configuration_is_loaded(tmp_path):
    path = write_config(
        tmp_path,
        f"""
[taxii]
index = "var/high/taxii.sqlite3"
allow_list = "/etc/crossfeed/allow.txt"
[taxii.users]
analyst = "{PASSWORD_HASH}"
[taxii.tokens]
siem = "{hash_token(TOKEN)}"
""",
    )
    config = load_taxii_config(path)
    assert config.index == Path("var/high/taxii.sqlite3")
    assert (config.bind, config.port) == ("127.0.0.1", 9443)
    assert config.allow_list == Path("/etc/crossfeed/allow.txt")


@pytest.mark.parametrize(
    ("extra", "message"),
    [
        ('bind = "0.0.0.0"', "wildcard"),
        ('bind = "::"', "wildcard"),
        ('bind = "192.0.2.10"', "loopback"),
        ('bind = "localhost"', "IP address"),
        ("port = 0", "port"),
        ('api_root = "Bad Root"', "api_root"),
        ('tls_cert = "cert.pem"', "go together"),
        ("max_page_size = 100000", "max_page_size"),
        ("page_size = 5000", "page_size"),
        ("colour = 1", "unknown key"),
        ('port = "80"', "must be an integer"),
    ],
)
def test_bad_configuration_is_refused(tmp_path, extra, message):
    path = write_config(
        tmp_path,
        f'[taxii]\nindex = "i"\n{extra}\n[taxii.tokens]\nsiem = "{hash_token(TOKEN)}"\n',
    )
    with pytest.raises(TaxiiConfigError, match=message):
        load_taxii_config(path)


def test_a_non_loopback_address_needs_tls(tmp_path):
    path = write_config(
        tmp_path,
        '[taxii]\nindex = "i"\nbind = "192.0.2.10"\ntls_cert = "c.pem"\ntls_key = "k.pem"\n'
        f'[taxii.tokens]\nsiem = "{hash_token(TOKEN)}"\n',
    )
    assert load_taxii_config(path).tls_key == Path("k.pem")


@pytest.mark.parametrize(
    "credentials",
    ["", '[taxii.users]\nanalyst = "plain-text"\n', '[taxii.tokens]\nsiem = "not-a-hash"\n'],
)
def test_credentials_must_be_hashes_and_present(tmp_path, credentials):
    path = write_config(tmp_path, f'[taxii]\nindex = "i"\n{credentials}')
    with pytest.raises(TaxiiConfigError):
        load_taxii_config(path)


def test_password_hashes_and_remembered_logins():
    stored = hash_password("s3cret")
    assert stored != hash_password("s3cret")  # salted
    assert check_password(stored, "s3cret") and not check_password(stored, "S3cret")
    authenticator = Authenticator({"analyst": stored}, {})
    header = basic("analyst", "s3cret")
    assert authenticator.principal(header) == "analyst"
    assert authenticator.principal(header) == "analyst"
    assert authenticator.principal(basic("analyst", "nope")) is None
    # Remembered logins are bounded.
    authenticator._known = {str(n): "x" for n in range(Authenticator.REMEMBER)}
    assert authenticator.principal(header) == "analyst"
    assert len(authenticator._known) == Authenticator.REMEMBER


def test_credential_command_prints_a_token_and_its_hash(capsys):
    assert main(["taxii-credential", "--token", "siem"]) == 0
    lines = capsys.readouterr().out.splitlines()
    token = lines[0].rsplit(" ", 1)[1]
    assert lines[1:] == ["[taxii.tokens]", f'"siem" = "{hash_token(token)}"']


def test_credential_command_hashes_a_password(monkeypatch, capsys):
    monkeypatch.setattr("crossfeed.cli.getpass.getpass", lambda prompt: "pw")
    assert main(["taxii-credential", "--user", "analyst"]) == 0
    stored = capsys.readouterr().out.splitlines()[1].split('"')[3]
    assert check_password(stored, "pw")
