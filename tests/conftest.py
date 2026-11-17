from __future__ import annotations

from datetime import date, datetime, timezone
from pathlib import Path

import pytest

from phishtriage.config import ROOT, load_settings
from phishtriage.models import ParsedEmail

NOW = datetime(2026, 11, 13, 9, 0, tzinfo=timezone.utc)
SAMPLES = ROOT / "samples"


@pytest.fixture(scope="session")
def settings():
    return load_settings(date(2026, 11, 13))


@pytest.fixture
def samples() -> Path:
    return SAMPLES


def make_email(**overrides) -> ParsedEmail:
    base = dict(path="test.eml", raw_sha256="0" * 64, message_id="<t@example.test>", subject="Hello",
                date=None, from_name="Someone", from_addr="someone@sender.test", reply_to="", return_path="",
                to=["alice@example-corp.test"], auth={}, received_ips=[], body_text="", links=[], attachments=[])
    base.update(overrides)
    return ParsedEmail(**base)
