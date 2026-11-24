"""Observe the frozen import boundary without loading os or receiving project input."""

import sys


def isolated_origin():
    if (len(sys.argv) != 1 or sys.implementation.name != "cpython"
            or not sys.flags.isolated or not sys.flags.no_site or not sys.flags.dont_write_bytecode
            or not sys.flags.safe_path or not sys.flags.ignore_environment or sys.flags.optimize
            or "os" in sys.modules or len(sys.meta_path) != 3 or sys.maxsize != 2**63 - 1):
        return None
    for finder, module, name in zip(
        sys.meta_path,
        ("_frozen_importlib", "_frozen_importlib", "_frozen_importlib_external"),
        ("BuiltinImporter", "FrozenImporter", "PathFinder"),
        strict=True,
    ):
        if finder is not getattr(sys.modules[module], name):
            return None
    built_in, frozen, _ = sys.meta_path
    if built_in.find_spec("os") is not None:
        return None
    spec = frozen.find_spec("os")
    if (spec is None or spec.loader is not frozen or spec.origin != "frozen"
            or spec.name != "os" or spec.submodule_search_locations is not None
            or spec.has_location or "os" in sys.modules):
        return None
    return {
        ("win32", (3, 13, 5)): b"fortress:python:environment-origin:1 windows/amd64 3.13.5 frozen\n",
        ("linux", (3, 12, 3)): b"fortress:python:environment-origin:1 linux/amd64 3.12.3 frozen\n",
    }.get((sys.platform, sys.version_info[:3]))


if __name__ == "__main__":
    origin = isolated_origin()
    if origin is None:
        raise SystemExit(3)
    sys.stdout.buffer.write(origin)
