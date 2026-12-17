"""path preference stays with the selected connector or publisher owner."""

import asyncio
from typing import cast

import pytest

import tnl
from tnl import _connections


@pytest.mark.parametrize("mode", ["auto", "prefer-direct"])
def test_deployment_factories_capture_path_selection(
    mode: tnl.PathSelection, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TNL_PATH_SELECTION", "prefer-direct" if mode == "auto" else "auto")
    owners = [
        tnl.deployment("production", project="acme/shop", token="private", path_selection=mode),
        tnl.create_client(project="acme/shop", token="private", path_selection=mode).deployment(
            "production"
        ),
    ]
    for owner in owners:
        assert owner._scope.path_selection == mode
        assert owner._environment["TNL_PATH_SELECTION"] == mode
        asyncio.run(owner.aclose())


def test_scope_captures_environment_preference(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TNL_PATH_SELECTION", "prefer-direct")
    scope = _connections._Scope("/project", None)
    monkeypatch.setenv("TNL_PATH_SELECTION", "auto")
    assert scope.path_selection == "prefer-direct"
    assert _connections._Scope("/project", None).path_selection == "auto"


def test_native_path_conflict_keeps_its_configuration_classification() -> None:
    error = _connections._native_error("TNL_CLIENT_APP_CONFIGURATION_CONFLICT")
    assert error.code == "sdk.configuration_invalid"


def test_invalid_preferences_fail_before_native_start(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    invalid = cast(tnl.PathSelection, "direct-first")
    with pytest.raises(tnl.TnlError) as failure:
        tnl.deployment("production", project="acme/shop", token="private", path_selection=invalid)
    assert failure.value.code == "sdk.configuration_invalid"
    with pytest.raises(tnl.TnlError) as failure:
        asyncio.run(
            tnl.publisher(project="acme/shop", environment="production", path_selection=invalid)
        )
    assert failure.value.code == "sdk.configuration_invalid"
    monkeypatch.setenv("TNL_PATH_SELECTION", "invalid")
    with pytest.raises(tnl.TnlError) as failure:
        _connections._Scope("/project", None)
    assert failure.value.code == "sdk.configuration_invalid"
