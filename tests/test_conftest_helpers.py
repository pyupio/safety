from types import SimpleNamespace

from tests import conftest


def test_installed_distributions_skip_invalid_names(monkeypatch):
    monkeypatch.setattr(
        conftest,
        "distributions",
        lambda: [
            SimpleNamespace(metadata={"Name": "Example_Package"}, version="1.0"),
            SimpleNamespace(metadata={}, version="2.0"),
            SimpleNamespace(metadata={"Name": ""}, version="3.0"),
            SimpleNamespace(metadata={"Name": "   "}, version="4.0"),
            SimpleNamespace(metadata={"Name": 123}, version="5.0"),
            SimpleNamespace(metadata=None, version="6.0"),
        ],
    )

    assert conftest.get_installed_distributions() == {
        "example-package": ("Example_Package", "1.0")
    }
