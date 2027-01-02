def split_csv_row(line: str) -> list[str]:
    return [cell.strip() for cell in line.split(",")]
