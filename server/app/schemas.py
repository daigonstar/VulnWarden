from pydantic import BaseModel, Field, model_validator


class SeverityBandIn(BaseModel):
    name: str = Field(min_length=1, max_length=32)
    min_score: float = Field(ge=0, le=10)
    max_score: float = Field(ge=0, le=10)
    patch_days: int = Field(ge=0, le=3650)
    colour: str = Field(pattern=r"^#[0-9a-fA-F]{6}$")
    rank: int = Field(ge=1)

    @model_validator(mode="after")
    def check_range(self):
        if self.min_score > self.max_score:
            raise ValueError("min_score must not exceed max_score")
        return self


class SeverityBandOut(SeverityBandIn):
    id: int
