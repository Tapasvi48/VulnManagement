import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, field_validator

from app.schemas.dashboard import CountBucket

HOST_ID_FIELDS = {"fqdn", "ip", "netbios"}


class InventoryImportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    lob_id: uuid.UUID
    filename: str
    file_format: str
    status: str
    detected_columns: list[str]
    column_mapping: dict
    row_count: int
    matched_count: int
    unmatched_count: int
    error_message: str | None
    uploaded_at: datetime


class InventoryUploadOut(InventoryImportOut):
    sample_rows: list[dict] = []


class ColumnMappingIn(BaseModel):
    host_id_column: str
    host_id_field: str
    # field_key -> spreadsheet column header (node_type / owner / custom field keys)
    field_map: dict[str, str] = {}
    # Where the table is (from the import preview): the sheet of a workbook and the 1-based
    # row of the column names. None = as detected at upload.
    sheet: str | None = None
    header_row: int | None = None

    @field_validator("host_id_field")
    @classmethod
    def _validate_host_id_field(cls, value: str) -> str:
        if value not in HOST_ID_FIELDS:
            raise ValueError(f"host_id_field must be one of {sorted(HOST_ID_FIELDS)}")
        return value


class InventoryRecordOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    host_identifier: str | None
    matched_host_asset_id: uuid.UUID | None
    row: dict
    mapped_fields: dict
    severity_counts: list[CountBucket] = []


class UnmatchedScanHostOut(BaseModel):
    """A host that appeared in this LOB's scans but was NOT matched by any inventory row -
    the reverse view of InventoryRecordOut's matched/unmatched flag."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    host_ip: str | None
    host_fqdn: str | None
    netbios_name: str | None
    severity_counts: list[CountBucket] = []
