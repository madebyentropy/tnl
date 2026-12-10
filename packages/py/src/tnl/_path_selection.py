"""outgoing peer delivery preference."""

from typing import Literal

from ._protocol import TnlError

type PathSelection = Literal["auto", "prefer-direct"]


def validate_path_selection(value: object) -> None:
    if value is not None and value not in ("auto", "prefer-direct"):
        raise TnlError("sdk.configuration_invalid", "path_selection must be auto or prefer-direct")
