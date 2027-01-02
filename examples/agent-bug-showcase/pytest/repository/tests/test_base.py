from csv_utils import split_csv_row


def test_splits_simple_row() -> None:
    assert split_csv_row("a,b,c") == ["a", "b", "c"]
