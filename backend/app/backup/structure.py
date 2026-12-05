from __future__ import annotations

import csv
import io
import json
import zipfile


def validate_file_structure(ftype: str, data: bytes) -> tuple[bool | None, str]:
    """Perform deterministic per-format structural validation per Blueprint Section 8.7.

    Returns (True/False, reason) for known formats, or (None, 'unknown_type') when N/A.
    """
    kind = ftype.lower().lstrip(".")
    if kind in ("txt", "md"):
        try:
            data.decode("utf-8")
            return True, "valid_utf8"
        except UnicodeDecodeError:
            return False, "invalid_utf8"

    if kind == "json":
        try:
            json.loads(data.decode("utf-8"))
            return True, "valid_json"
        except (UnicodeDecodeError, json.JSONDecodeError):
            return False, "invalid_json"

    if kind == "csv":
        try:
            text = data.decode("utf-8")
            rows = list(csv.reader(io.StringIO(text)))
            if not rows:
                return False, "empty_csv"
            return True, "valid_csv"
        except (UnicodeDecodeError, csv.Error):
            return False, "invalid_csv"

    if kind == "docx":
        return _validate_ooxml_zip(data, required_part="word/document.xml")

    if kind == "xlsx":
        return _validate_ooxml_zip(data, required_part="xl/workbook.xml")

    if kind == "pdf":
        if not data.startswith(b"%PDF-"):
            return False, "missing_pdf_header"
        tail = data[-1024:]
        if b"%%EOF" not in tail:
            return False, "missing_pdf_eof"
        return True, "valid_pdf"

    if kind == "zip":
        try:
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                if zf.testzip() is not None:
                    return False, "corrupt_zip_crc"
            return True, "valid_zip"
        except zipfile.BadZipFile:
            return False, "invalid_zip"

    return None, "unknown_type"


def _validate_ooxml_zip(data: bytes, *, required_part: str) -> tuple[bool, str]:
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            if zf.testzip() is not None:
                return False, "corrupt_ooxml_crc"
            names = set(zf.namelist())
            if "[Content_Types].xml" not in names or required_part not in names:
                return False, f"missing_{required_part}"
        return True, "valid_ooxml"
    except zipfile.BadZipFile:
        return False, "invalid_ooxml_zip"
