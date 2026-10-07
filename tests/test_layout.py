import importlib
import pytest

MODULES = {"input_guard": "core", "policy": "core", "output_guard": "core", "approval": "core",
           "monitor": "monitoring", "audit": "monitoring", "killswitch": "monitoring"}


@pytest.mark.parametrize("name,pkg", MODULES.items())
def test_old_and_new_paths_match(name, pkg):
    old = importlib.import_module(f"agent_shield.{name}")
    new = importlib.import_module(f"agent_shield.{pkg}.{name}")
    public = [n for n in vars(new) if not n.startswith("_") and getattr(getattr(new, n), "__module__", None) == new.__name__]
    assert public
    for n in public:
        assert getattr(old, n) is getattr(new, n)


def test_default_policy_packaged():
    from importlib.resources import files
    assert files("agent_shield.policies").joinpath("default.yaml").is_file()
