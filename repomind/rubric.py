"""Loads and validates the configurable evaluation rubric."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, Field, model_validator


class Parameter(BaseModel):
    key: str
    name: str
    method: str = ""
    applies_when: list[str] = Field(default_factory=list)


class Category(BaseModel):
    key: str
    name: str
    weight: float
    applies_when: list[str] = Field(default_factory=list)
    parameters: list[Parameter]

    def applies(self, traits: set[str]) -> bool:
        return not self.applies_when or bool(traits & set(self.applies_when))

    def active_parameters(self, traits: set[str]) -> list[Parameter]:
        return [p for p in self.parameters if not p.applies_when or traits & set(p.applies_when)]


class Rubric(BaseModel):
    categories: list[Category]

    @model_validator(mode="after")
    def _check(self) -> "Rubric":
        total = sum(c.weight for c in self.categories)
        if abs(total - 100) > 1e-6:
            raise ValueError(f"rubric weights must sum to 100, got {total}")
        keys = [c.key for c in self.categories]
        if len(keys) != len(set(keys)):
            raise ValueError("duplicate category keys in rubric")
        for c in self.categories:
            pk = [p.key for p in c.parameters]
            if len(pk) != len(set(pk)):
                raise ValueError(f"duplicate parameter keys in category {c.key}")
        return self

    def category(self, key: str) -> Category:
        for c in self.categories:
            if c.key == key:
                return c
        raise KeyError(key)


def load_rubric(path: Path) -> Rubric:
    with open(path, encoding="utf-8") as fh:
        return Rubric.model_validate(yaml.safe_load(fh))
