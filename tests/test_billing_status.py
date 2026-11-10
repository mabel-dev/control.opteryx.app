"""The rules that decide whether an account's queries are refused.

`billing_block_reason` is vendored into jobs, odata and flight; these cases are
the contract those copies are tested against too.
"""

import datetime

import pytest

from app.billing_accounts import billing_block_reason
from app.billing_accounts import billing_period
from app.billing_accounts import billing_status_from_invoices
from app.billing_accounts import spend_alerts_still_met

NOV = datetime.datetime(2026, 11, 9, 12, tzinfo=datetime.timezone.utc)


@pytest.mark.parametrize(
    "account_id, account, expected",
    [
        (None, None, None),
        ("acct", None, None),
        ("acct", {}, None),
        ("acct", {"billing_status": "active"}, None),
        ("acct", {"billing_status": "past_due"}, None),
        ("acct", {"billing_status": "suspended"}, "payment_failed"),
        ("acct", {"cap_reached_period": "202611"}, "spend_cap_reached"),
        ("acct", {"cap_reached_period": "202610"}, None),
        ("acct", {"billing_status": "suspended", "cap_reached_period": "202611"}, "payment_failed"),
        ("opteryx", {"billing_status": "suspended", "cap_reached_period": "202611"}, None),
    ],
)
def test_billing_block_reason(account_id, account, expected):
    assert billing_block_reason(account_id, account, now=NOV) == expected


def test_period_is_utc():
    late_in_utc_minus_5 = datetime.datetime(
        2026, 10, 31, 21, tzinfo=datetime.timezone(datetime.timedelta(hours=-5))
    )
    assert billing_period(late_in_utc_minus_5) == "202611"


@pytest.mark.parametrize(
    "invoices, expected",
    [
        ([], "active"),
        ([{"status": "paid"}, {"status": "open"}], "active"),
        ([{"status": "past_due", "retries_exhausted": False}], "past_due"),
        ([{"status": "past_due", "retries_exhausted": True}], "suspended"),
        ([{"status": "paid"}, {"status": "uncollectible"}], "suspended"),
        ([{"status": "void"}, {"status": "nothing_due"}], "active"),
    ],
)
def test_billing_status_from_invoices(invoices, expected):
    assert billing_status_from_invoices(invoices) == expected


@pytest.mark.parametrize(
    "notified, mtd, cap, expected",
    [
        ([50, 90], 9500, 10000, [50, 90]),
        ([50, 90, 100], 6000, 10000, [50]),
        ([50], 4000, 10000, []),
        ([50, 90], 9500, None, []),
    ],
)
def test_spend_alerts_still_met(notified, mtd, cap, expected):
    assert spend_alerts_still_met(notified, mtd, cap) == expected
