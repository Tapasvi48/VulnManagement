import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, field_validator, model_validator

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
    # Job progress (app/ingestion/inventory_matcher._Progress): stage, percent, rows / rows_total,
    # scored / to_score, stage_seconds.
    progress: dict | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None


class InventoryUploadOut(InventoryImportOut):
    sheets: list[str] = []
    file_missing: bool = False
    sample_rows: list[dict] = []


class ColumnMappingIn(BaseModel):
    """Either the field-first shape `{"fields": {template field: column}}` (the seven inventory
    template fields, app/ingestion/import_mapping.INVENTORY_TEMPLATE) or the older one: one host
    identifier column and {field_key: column}."""

    host_id_column: str | None = None
    host_id_field: str | None = None
    # field_key -> spreadsheet column header (node_type / owner / custom field keys)
    field_map: dict[str, str] = {}
    fields: dict[str, str | None] | None = None
    # Where the table is (from the import preview): the sheet of a workbook and the 1-based
    # row of the column names. None = as detected at upload.
    sheet: str | None = None
    header_row: int | None = None

    @field_validator("host_id_field")
    @classmethod
    def _validate_host_id_field(cls, value: str | None) -> str | None:
        if value is not None and value not in HOST_ID_FIELDS:
            raise ValueError(f"host_id_field must be one of {sorted(HOST_ID_FIELDS)}")
        return value

    @model_validator(mode="after")
    def _one_shape(self) -> "ColumnMappingIn":
        if self.fields is None and (not self.host_id_column or not self.host_id_field):
            raise ValueError("Send fields ({template field: column}) or host_id_column with host_id_field.")
        return self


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
