import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, field_validator


class LineOfBusinessOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    description: str | None
    is_active: bool
    sort_order: int
    owner_email: str | None = None
    tenable_repository: str | None = None
    created_at: datetime


class LineOfBusinessCreate(BaseModel):
    name: str
    description: str | None = None
    sort_order: int = 0
    owner_email: str | None = None
    tenable_repository: str | None = None

    @field_validator("name")
    @classmethod
    def _name_not_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("name must not be blank")
        return stripped


class LineOfBusinessUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    is_active: bool | None = None
    sort_order: int | None = None
    owner_email: str | None = None
    tenable_repository: str | None = None
