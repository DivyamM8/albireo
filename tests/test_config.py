import pytest

from albireo.config import load_config, parse_org_domain
from albireo.errors import ConfigError


def test_missing_default_config_is_empty(tmp_path, monkeypatch):
    monkeypatch.setenv("ALBIREO_CONFIG", str(tmp_path / "none.toml"))
    assert load_config().org_domains == ()


def test_explicit_missing_config_is_an_error(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "none.toml")


def test_loads_and_normalises(tmp_path):
    path = tmp_path / "c.toml"
    path.write_text(
        '[organisation]\ndomains = ["Northwind-Books.Example."]\n'
        '[authentication]\ntrusted_authserv_ids = ["MX.Example"]\n'
    )
    config = load_config(path)
    assert config.org_domains == ("northwind-books.example",)
    assert config.trusted_authserv_ids == ("mx.example",)
    assert config.source == str(path)


@pytest.mark.parametrize(
    "content",
    [
        "[organisation]\ndomain = []\n",  # typo in key
        "[org]\ndomains = []\n",  # unknown section
        '[organisation]\ndomains = "x.example"\n',  # not a list
        '[organisation]\ndomains = ["not a domain"]\n',
        "not toml at all [",
    ],
)
def test_invalid_config(tmp_path, content):
    path = tmp_path / "c.toml"
    path.write_text(content)
    with pytest.raises(ConfigError):
        load_config(path)


def test_parse_org_domain_idn():
    assert parse_org_domain("bücher.example") == "xn--bcher-kva.example"
