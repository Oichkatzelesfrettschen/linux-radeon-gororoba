#!/usr/bin/env python3
"""Verify the Radeon call forms selected by target kernel header declarations."""

from __future__ import annotations

import argparse
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path


DRIVER_ROOT = Path("drivers/gpu/drm/radeon")
COMPAT_PATH = DRIVER_ROOT / "radeon_header_compat.mk"
MAKEFILE_PATH = DRIVER_ROOT / "Makefile"


class CompatibilityError(Exception):
    """A header-selected Radeon call form differs from its contract."""


@dataclass(frozen=True)
class Capability:
    """One compiler flag, the headers that decide it, and its source binding.

    ``declaring`` maps each header below include/ to text that carries the
    interface, and ``lacking`` maps the same headers to text without it. The
    flag is 1 only when every header declares its part. ``branches`` holds the
    exact conditional blocks that consume the flag in ``source``. ``requires``
    names a header whose declaration obliges the others: the probe stops with
    ``refusal`` when that header declares the interface alone.
    """

    flag: str
    declaring: dict[str, str]
    lacking: dict[str, str]
    source: str
    branches: tuple[str, ...]
    requires: str = ""
    refusal: str = ""


CAPABILITIES = (
    Capability(
        flag="RADEON_VGA_DECODE_DATA_ARG_PRESENT",
        declaring={
            "linux/vgaarb.h": (
                "int vga_client_register(struct pci_dev *pdev,\n"
                "\t\tunsigned int (*set_decode)(void *data, bool state),\n"
                "\t\tvoid *data);\n"
            ),
        },
        lacking={
            "linux/vgaarb.h": (
                "int vga_client_register(struct pci_dev *pdev,\n"
                "\t\tunsigned int (*set_decode)(struct pci_dev *pdev, bool state));\n"
            ),
        },
        source="radeon_device.c",
        branches=(
            "#ifndef RADEON_VGA_DECODE_DATA_ARG_PRESENT\n"
            '#error "Radeon VGA decode callback form was not resolved by Kbuild"\n'
            "#elif RADEON_VGA_DECODE_DATA_ARG_PRESENT\n",
            "static unsigned int radeon_vga_set_decode_data(void *data, bool state)\n"
            "{\n"
            "\treturn radeon_vga_set_decode(data, state);\n"
            "}\n"
            "#endif\n",
            "#if RADEON_VGA_DECODE_DATA_ARG_PRESENT\n"
            "\tr = vga_client_register(rdev->pdev, radeon_vga_set_decode_data,\n"
            "\t\t\t\trdev->pdev);\n"
            "#else\n"
            "\tr = vga_client_register(rdev->pdev, radeon_vga_set_decode);\n"
            "#endif\n",
        ),
    ),
    Capability(
        flag="RADEON_SWITCHEROO_PRE_SWITCH_PRESENT",
        declaring={
            "linux/vga_switcheroo.h": (
                "struct vga_switcheroo_client_ops {\n"
                "\tvoid (*pre_switch)(struct pci_dev *dev);\n"
                "};\n"
            ),
            "drm/drm_client_event.h": (
                "void drm_client_dev_acquire_outputs(struct drm_device *dev);\n"
            ),
        },
        lacking={
            "linux/vga_switcheroo.h": (
                "struct vga_switcheroo_client_ops {\n"
                "\tvoid (*reprobe)(struct pci_dev *dev);\n"
                "};\n"
            ),
            "drm/drm_client_event.h": (
                "void drm_client_dev_hotplug(struct drm_device *dev);\n"
            ),
        },
        source="radeon_device.c",
        branches=(
            "#ifndef RADEON_SWITCHEROO_PRE_SWITCH_PRESENT\n"
            '#error "Radeon switcheroo output takeover was not resolved by Kbuild"\n'
            "#elif RADEON_SWITCHEROO_PRE_SWITCH_PRESENT\n",
            "\tif (!dev || !dev->dev_private)\n"
            "\t\treturn;\n"
            "\trdev = dev->dev_private;\n",
            "\tif (radeon_rs4xx_hardware_transaction_begin(rdev))\n"
            "\t\treturn;\n"
            "\tdrm_client_dev_acquire_outputs(dev);\n"
            "\tradeon_rs4xx_hardware_transaction_end(rdev);\n",
            "#if RADEON_SWITCHEROO_PRE_SWITCH_PRESENT\n"
            "\t.pre_switch = radeon_switcheroo_pre_switch,\n"
            "#endif\n",
        ),
        requires="linux/vga_switcheroo.h",
        refusal="declares pre_switch without the DRM client output takeover",
    ),
    Capability(
        flag="RADEON_PCI_FW_SEC_BUSNR_PRESENT",
        declaring={
            "linux/pci.h": "struct pci_dev {\n\tunsigned char\tfw_sec_busnr;\n};\n",
        },
        lacking={
            "linux/pci.h": "struct pci_dev {\n\tunsigned int\tdevfn;\n};\n",
        },
        source="radeon_bios.c",
        branches=(
            "#ifndef RADEON_PCI_FW_SEC_BUSNR_PRESENT\n"
            '#error "Radeon firmware bus number source was not resolved by Kbuild"\n'
            "#elif RADEON_PCI_FW_SEC_BUSNR_PRESENT\n"
            "\tstruct pci_dev *bridge = pci_upstream_bridge(pdev);\n"
            "\tu8 bus = bridge ? bridge->fw_sec_busnr : pdev->bus->number;\n"
            "#else\n"
            "\tu8 bus = pdev->bus->number;\n"
            "#endif\n",
        ),
    ),
    Capability(
        flag="RADEON_DRM_CLIENT_FREE_PRESENT",
        declaring={
            "drm/drm_client.h": (
                "struct drm_client_funcs {\n"
                "\tvoid (*free)(struct drm_client_dev *client);\n"
                "};\n"
            ),
        },
        lacking={
            "drm/drm_client.h": (
                "struct drm_client_funcs {\n"
                "\tvoid (*unregister)(struct drm_client_dev *client);\n"
                "};\n"
                "void drm_client_modeset_free(struct drm_client_dev *client);\n"
            ),
        },
        source="radeon_fbdev.c",
        branches=(
            "#ifndef RADEON_DRM_CLIENT_FREE_PRESENT\n"
            '#error "Radeon framebuffer client ownership was not resolved by Kbuild"\n'
            "#elif RADEON_DRM_CLIENT_FREE_PRESENT\n"
            "\t/* The client core unprepares and frees fb_helper. */\n"
            "\tdrm_client_release(&fb_helper->client);\n"
            "#else\n"
            "\tdrm_client_release(&fb_helper->client);\n"
            "\tdrm_fb_helper_unprepare(fb_helper);\n"
            "\tkfree(fb_helper);\n"
            "#endif\n",
        ),
    ),
)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise CompatibilityError(message)


def merged_headers(overrides: dict[str, str]) -> dict[str, str]:
    """Return every probed header without its interface, then apply overrides."""
    headers = {
        path: text
        for capability in CAPABILITIES
        for path, text in capability.lacking.items()
    }
    headers.update(overrides)
    return headers


def probe(fragment: Path, headers: dict[str, str]) -> tuple[int, str, str]:
    with tempfile.TemporaryDirectory(prefix="radeon-header-compat.") as temp_name:
        temp_root = Path(temp_name)
        for path, text in headers.items():
            header = temp_root / "include" / path
            header.parent.mkdir(parents=True, exist_ok=True)
            header.write_text(text, encoding="utf-8")
        result = subprocess.run(
            [
                "make",
                "--no-print-directory",
                "-s",
                "-f",
                str(fragment),
                f"srctree={temp_root}",
                "RADEON_HEADER_COMPAT_QUERY=1",
                "radeon-header-compat-query",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            text=True,
        )
        return result.returncode, result.stdout, result.stderr


def require_flag(
    fragment: Path, headers: dict[str, str], capability: Capability, value: int
) -> None:
    code, out, err = probe(fragment, headers)
    require(code == 0, "header compatibility fragment failed: " + err.strip())
    for candidate in CAPABILITIES:
        expected = value if candidate is capability else 0
        require(
            f"-D{candidate.flag}={expected}" in out.split(),
            f"{candidate.flag} differs from {expected} while probing {capability.flag}",
        )


def validate(root: Path) -> None:
    fragment = root / COMPAT_PATH
    require(
        "include $(src)/radeon_header_compat.mk\n"
        in (root / MAKEFILE_PATH).read_text(encoding="utf-8"),
        "Radeon Makefile omits the header compatibility fragment",
    )
    for capability in CAPABILITIES:
        source = (root / DRIVER_ROOT / capability.source).read_text(encoding="utf-8")
        for branch in capability.branches:
            require(
                source.count(branch) == 1,
                f"{capability.source} does not bind {capability.flag} to its call form",
            )
        require(
            source.count(capability.flag)
            == sum(branch.count(capability.flag) for branch in capability.branches),
            f"{capability.source} tests {capability.flag} outside its contract",
        )

        require_flag(fragment, merged_headers({}), capability, 0)
        require_flag(fragment, merged_headers(capability.declaring), capability, 1)
        for path in capability.declaring:
            partial = dict(capability.declaring)
            partial[path] = capability.lacking[path]
            if capability.requires and path != capability.requires:
                code, _, err = probe(fragment, merged_headers(partial))
                require(code != 0, f"{capability.flag} accepts a partial interface")
                require(
                    capability.refusal in err,
                    f"{capability.flag} refuses without naming the mechanism",
                )
            else:
                require_flag(fragment, merged_headers(partial), capability, 0)

            absent = merged_headers(capability.declaring)
            del absent[path]
            code, _, err = probe(fragment, absent)
            require(code != 0, f"absent {path} is accepted")
            require(
                "missing target kernel header" in err,
                f"absent {path} fails without naming the mechanism",
            )


def selftest(root: Path) -> int:
    """Reject source bindings and probes that guess or invert a capability."""
    validate(root)
    count = 0
    with tempfile.TemporaryDirectory(prefix="radeon-header-mutants.") as temp_name:
        fixture = Path(temp_name)
        shutil.copytree(root / DRIVER_ROOT, fixture / DRIVER_ROOT)

        def reject(name: str, path: Path, old: str, new: str) -> None:
            canonical = path.read_text(encoding="utf-8")
            mutant = canonical.replace(old, new, 1)
            require(mutant != canonical, f"{name} mutant did not apply")
            path.write_text(mutant, encoding="utf-8")
            try:
                validate(fixture)
            except CompatibilityError:
                pass
            else:
                raise CompatibilityError(f"{name} mutant is accepted")
            finally:
                path.write_text(canonical, encoding="utf-8")

        fragment = fixture / COMPAT_PATH
        for capability in CAPABILITIES:
            flag = capability.flag
            source = fixture / DRIVER_ROOT / capability.source
            mutations = (
                ("unresolved", source, f"#ifndef {flag}", f"#if 0 /* {flag} */"),
                (
                    "version-guess",
                    source,
                    f"#elif {flag}",
                    "#elif LINUX_VERSION_CODE >= KERNEL_VERSION(7, 4, 0)",
                ),
                ("unbound-flag", fragment, f"-D{flag}=$(", f"-D{flag}=1 #$("),
            )
            for name, path, old, new in mutations:
                reject(f"{flag} {name}", path, old, new)
                count += 1
        reject(
            "inverted probe",
            fragment,
            "$(file <$(srctree)/include/$(1))),1,0)",
            "$(file <$(srctree)/include/$(1))),0,1)",
        )
        reject(
            "tolerated absent header",
            fragment,
            "$(error missing target kernel header: $(srctree)/include/$(1))",
            "0",
        )
        reject(
            "tolerated partial takeover",
            fragment,
            "$(radeon_switcheroo_pre_switch_declared)$(radeon_client_acquire_outputs_declared),10)",
            "$(radeon_switcheroo_pre_switch_declared)$(radeon_client_acquire_outputs_declared),xx)",
        )
        reject(
            "takeover without driver data",
            fixture / DRIVER_ROOT / "radeon_device.c",
            "\tif (!dev || !dev->dev_private)\n"
            "\t\treturn;\n"
            "\trdev = dev->dev_private;\n",
            "\trdev = dev->dev_private;\n",
        )
        count += 4
    return count


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--selftest", action="store_true")
    arguments = parser.parse_args()
    try:
        if arguments.selftest:
            count = selftest(arguments.root)
            print(f"Radeon header compatibility calibration: PASS ({count} mutants)")
        else:
            validate(arguments.root)
            print(f"Radeon header compatibility: PASS ({len(CAPABILITIES)} capabilities)")
    except (CompatibilityError, OSError, ValueError) as error:
        print(f"Radeon header compatibility: FAIL: {error}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
